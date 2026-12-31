#!/usr/bin/env bash
# Puts one deliberate bug at a time into a COPY of the Android app's checks (the Rust border, the shared Rust model,
# and the Kotlin shell) and checks that the intended test catches it. The tree is never changed.
#   bash scripts/mutate-app.sh           ONLY="name name" runs just those.
# Needs android/build/rust, which android/build.sh makes. What needs a device (the Keystore, the camera, the screen) is
# not covered here: see docs/APP.md.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
[ -f android/build/rust/host/libkeygate_app.so ] || { echo "mutate-app: run android/build.sh first" >&2; exit 2; }
mkdir -p .work/tmp; WORK="$(mktemp -d "$ROOT/.work/mutate.XXXXXX")"; export WORK ROOT
trap 'rm -rf "$WORK"' EXIT
export TMPDIR="$ROOT/.work/tmp" RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER= CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_INCREMENTAL=1  # each bug changes a line or two
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}" JAVA_HOME="${JAVA_HOME:-$HOME/Android/jdk}"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$ROOT/.work/gradle-home}"
export ANDROID_USER_HOME="${ANDROID_USER_HOME:-$ROOT/.work/android-home}"

# The tree as it is, without what is built.
git ls-files -z --cached --others --exclude-standard | xargs -0 cp --parents -t "$WORK"
mkdir -p "$WORK/android/build"
cp -r android/build/rust "$WORK/android/build/"

python3 -I - <<'PY'
import glob, os, shutil, subprocess, sys, xml.etree.ElementTree as ET

work, root = os.environ['WORK'], os.environ['ROOT']
R = 'crates/keygate-app/src/'
CHECK, LIST, NET, PAIR, LIB = (R + f for f in ['check.rs', 'list.rs', 'net.rs', 'pairing.rs', 'lib.rs'])
RMODEL, RGUARD, RNOTICE, RTEXTS, RLOOK = (
    R + f for f in ['model.rs', 'tap_guard.rs', 'notices.rs', 'texts.rs', 'look.rs']
)
K = 'android/app/src/main/java/org/universalsoftware/keygate/'
KMODEL, ONPUSH = K + 'model/Model.kt', K + 'model/OnPush.kt'
COLOURS = 'android/app/src/main/res/values/colors.xml'
BRIDGE, LINK = K + 'net/Bridge.kt', K + 'net/Link.kt'
LEVEL, QR = K + 'device/Level.kt', K + 'device/QrDecode.kt'

# name, the test that must fail ('file/test' or 'lib/test' for Rust, 'Class.test' for Kotlin), [(file, find, replace)]
BUGS = [
    # The Rust border: what a request is checked for.
    ('forwarded-shown', 'check/a_forwarded_connection_is_refused',
     [(CHECK, 'connection.handle(bind), Incoming::Reply', 'connection.handle(&[&bind[..bind.len() - 1], &[0u8][..]].concat()), Incoming::Reply')]),
    ('not-a-login-shown', 'check/what_is_not_an_ssh_login_is_refused',
     [(CHECK, 'Incoming::Sign(sign) if sign.is_login() => Ok(sign),', 'Incoming::Sign(sign) => Ok(sign),')]),
    ('bad-server-proof-ignored', 'check/a_server_proof_that_does_not_verify_is_refused',
     [(CHECK, 'return Err("The server\'s proof of who it is does not check out.");', '')]),
    ('unknown-key-shown', 'check/a_login_with_a_key_the_app_does_not_know_is_refused',
     [(CHECK, 'let ours = known.iter().find(|k| key_blob(&k.public) == login.key().blob());', 'let ours = known.iter().find(|k| key_blob(&k.public) == login.key().blob()).or(known.first());')]),
    ('unknown-server-offered-window', 'check/a_server_that_is_not_on_the_apps_list_is_unknown_and_once_only',
     [(CHECK, 'let allowed = named.is_some() && proof.is_some();', 'let allowed = proof.is_some();')]),
    ('server-of-any-key', 'check/a_server_of_another_key_is_unknown_for_this_one',
     [(CHECK, 'ours.servers.iter().find(|s| s.key == h.blob())', 'known.iter().flat_map(|k| &k.servers).find(|s| s.key == h.blob())')]),
    ('window-without-session', 'check/a_window_that_the_pc_offers_without_a_session_proof_is_not_offered',
     [(CHECK, 'let allowed = named.is_some() && proof.is_some();', 'let allowed = named.is_some();')]),
    ('proof-aged-from-now', 'check/a_proof_is_judged_at_the_time_the_request_arrived',
     [(CHECK, 'let arrived = clock.wall.saturating_sub(age);', 'let arrived = clock.wall;\n    let _ = age;')]),
    ('old-proof-taken', 'check/an_expired_proof_is_no_session',
     [(CHECK, 'const CLOCK_SLACK_S: u64 = 30;', 'const CLOCK_SLACK_S: u64 = 60;')]),
    ('bad-proof-signed-without', 'check/a_proof_keygate_took_but_the_app_cannot_is_refused',
     [(CHECK, 'None if request.window.is_some() =>', 'None if false =>')]),
    ('row-time-believed', 'check/a_time_left_beyond_the_rows_100_seconds_is_not_believed',
     [(CHECK, 'let seconds = u64::from(request.seconds_left).min(ROW_TIMEOUT.as_secs());', 'let seconds = u64::from(request.seconds_left);')]),
    ('unoffered-choice-signed', 'check/a_choice_that_was_not_offered_is_not_signed',
     [(CHECK, 'if !self.view.choices.contains(&choice) {', 'if false {')]),
    ('late-request-signed', 'check/nothing_is_signed_once_the_request_has_run_out',
     [(CHECK, 'if now_ms >= checked.deadline_ms {', 'if false {')]),
    ('signature-not-verified', 'check/a_signature_for_another_choice_or_of_another_key_is_not_sent',
     [(CHECK, '.map_err(|_| "The signature is not for this request and choice.")?;', '.ok();')]),
    ('other-bytes-signed', 'check/what_is_signed_for_every_choice_is_what_keygate_accepts',
     [(CHECK, 'Ok(checked.request().signed_bytes(choice))', 'let mut request = checked.request();\n    request.session = None;\n    Ok(request.signed_bytes(choice))')]),
    ('changed-request-same-handle', 'check/the_same_request_keeps_its_handle_and_a_changed_one_gets_another',
     [(CHECK, 'fields(self) == fields(other)', '(self.id == other.id || fields(self) == fields(other))')]),
    ('text-not-cleaned', 'check/reported_text_cannot_disguise_itself',
     [(CHECK, 'command: clean(&request.command, MAX_COMMAND),', 'command: request.command.clone(),')]),
    ('longer-by-asking-again', 'check/a_request_that_the_pc_sends_again_gets_no_more_time',
     [(CHECK, 'old.deadline_ms = old.deadline_ms.min(checked.deadline_ms);', 'old.deadline_ms = checked.deadline_ms;')]),
    ('other-pairing-signed', 'check/what_is_signed_for_every_choice_is_what_keygate_accepts',
     [(CHECK, 'pairing: self.pairing,', 'pairing: [0; 16],')]),
    ('unproven-server-named', 'check/a_server_the_bridge_names_but_the_apps_list_does_not_is_unknown',
     [(CHECK, 'one(r, &kept, phone, clock)', 'one(r, if kept.is_empty() { &kept } else { &keys }, phone, clock)')]),
    ('unknown-server-without-fingerprint', 'check/a_server_that_is_not_on_the_apps_list_is_unknown_and_once_only',
     [(CHECK, 'fingerprint: server.as_ref().map(|h| fingerprint(h.blob())),', 'fingerprint: named.map(|s| fingerprint(&s.key)),')]),
    ('short-id-taken', 'check/ids_of_a_wrong_length_are_refused',
     [(CHECK, 'if request.id.len() != 16 {', 'if false {')]),
    # The list, the QR code and the frames.
    ('server-change-not-told', 'pairing/a_changed_server_key_under_the_same_name_is_told_with_its_fingerprint',
     [(LIST, 'lines.push(format!("{name} → server {server_name} ({})", fingerprint(&server.key)));', 'lines.push(format!("{name} → server {server_name}"));')]),
    ('removal-not-told', 'pairing/changes_to_keys_and_servers_are_told',
     [(LIST, 'added.chain(removed).collect()', 'let _ = removed;\n    added.collect()')]),
    ('bad-list-is-empty', 'pairing/a_stored_list_that_cannot_be_read_is_not_an_empty_one',
     [(LIST, 'serde_json::from_str(text).map_err(|_| "The stored list of keys cannot be read.")', 'Ok(serde_json::from_str(text).unwrap_or_default())')]),
    ('code-of-other-address', 'pairing/the_pairing_code_is_the_documented_one',
     [(PAIR, 'address: address.into(),', 'address: address.to_lowercase() + " ",')]),
    ('long-name-sent', 'pairing/a_phone_name_over_256_bytes_and_a_point_of_another_length_are_refused',
     [(PAIR, 'if name.len() > MAX_NAME {', 'if false {')]),
    ('unconfirmed-pairing', 'pairing/a_confirmation_without_a_pairing_id_is_not_one',
     [(NET, '|| (state == PairState::Confirmed) != pairing.is_some()', '')]),

    # Shared Rust model: cross-epoch callback rejection (required by formal/APP_SPEC.md).
    ('stale-epoch-finger', 'lib/model::tests::cross_epoch_finger_answer_and_confirm_callbacks_are_dropped',
     [(RMODEL, '    fn finger_done(\n        &mut self,\n        cb_epoch: u64,\n        attempt: u64,\n        signature: Option<String>,\n        keys_usable: bool,\n        now_ms: u64,\n        effects: &mut Vec<Effect>,\n    ) {\n        if cb_epoch != self.epoch {\n            return;\n        }',
       '    fn finger_done(\n        &mut self,\n        _cb_epoch: u64,\n        attempt: u64,\n        signature: Option<String>,\n        keys_usable: bool,\n        now_ms: u64,\n        effects: &mut Vec<Effect>,\n    ) {')]),
    ('stale-epoch-answer', 'lib/model::tests::cross_epoch_finger_answer_and_confirm_callbacks_are_dropped',
     [(RMODEL, '    fn answer_done(\n        &mut self,\n        cb_epoch: u64,\n        attempt: u64,\n        outcome: Option<Outcome>,\n        trouble: Option<Trouble>,\n        error: Option<String>,\n        now_ms: u64,\n        effects: &mut Vec<Effect>,\n    ) {\n        if cb_epoch != self.epoch {\n            return;\n        }',
       '    fn answer_done(\n        &mut self,\n        _cb_epoch: u64,\n        attempt: u64,\n        outcome: Option<Outcome>,\n        trouble: Option<Trouble>,\n        error: Option<String>,\n        now_ms: u64,\n        effects: &mut Vec<Effect>,\n    ) {')]),
    ('stale-epoch-confirm', 'lib/model::tests::cross_epoch_finger_answer_and_confirm_callbacks_are_dropped',
     [(RMODEL, '    fn confirm_list_done(\n        &mut self,\n        cb_epoch: u64,\n        attempt: u64,\n        list: String,\n        yes: bool,\n        now_ms: u64,\n        effects: &mut Vec<Effect>,\n    ) {\n        if cb_epoch != self.epoch {\n            return;\n        }',
       '    fn confirm_list_done(\n        &mut self,\n        _cb_epoch: u64,\n        attempt: u64,\n        list: String,\n        yes: bool,\n        now_ms: u64,\n        effects: &mut Vec<Effect>,\n    ) {')]),
    ('late-answer-taken', 'lib/model::tests::cross_epoch_finger_answer_and_confirm_callbacks_are_dropped',
     [(RMODEL, '    fn pair_done(\n        &mut self,\n        cb_epoch: u64,\n        invite: Invite,\n        approval: Option<String>,\n        code: Option<String>,\n        note: Option<String>,\n        trouble: Option<Trouble>,\n        error: Option<String>,\n        now_ms: u64,\n        effects: &mut Vec<Effect>,\n    ) {\n        if cb_epoch != self.epoch {\n            return;\n        }',
       '    fn pair_done(\n        &mut self,\n        _cb_epoch: u64,\n        invite: Invite,\n        approval: Option<String>,\n        code: Option<String>,\n        note: Option<String>,\n        trouble: Option<Trouble>,\n        error: Option<String>,\n        now_ms: u64,\n        effects: &mut Vec<Effect>,\n    ) {')]),

    # Shared Rust model: screens, tap guard, approval, list confirmation, notices, look, texts.
    ('push-address-sent-once', 'ModelTest.aPairedAppGivesThePcItsPushAddressEachTimeItIsOpened',
     [(RMODEL, '            effects.push(Effect::RegisterPush);\n            self.refresh(now_ms, effects);', '            self.refresh(now_ms, effects);')]),
    ('tap-guard-off', 'ApprovalTest.tapsInTheFirstHalfSecondDoNotCount',
     [(RGUARD, 'now_ms.saturating_sub(self.since) >= WAIT_MS', 'true')]),
    ('tap-guard-not-reset', 'ApprovalTest.tapsDoNotCountWhenWhatIsUnderThemHasJustChanged',
     [(RMODEL, 'Event::Shown => self.guard.changed(now_ms),', 'Event::Shown => {},')]),
    ('outcome-assumed', 'ApprovalTest.nothingIsCalledSignedBeforeThePcSaysSo',
     [(RMODEL, '                reading.busy = true;\n                reading.status = Some("Sending to the PC…".into());', '                reading.busy = true;\n                reading.status = Some("Signed.".into());')]),
    ('every-outcome-signed', 'ApprovalTest.eachOutcomeIsSaidInItsOwnWords',
     [(RMODEL, 'texts::outcome(out, approving, choice, &server)', 'texts::outcome(Outcome::Signed, approving, choice, &server)')]),
    ('late-finger-sent', 'ApprovalTest.aFingerAfterTheTimeRanOutSendsNothing',
     [(RMODEL, 'Some(_) if now_ms >= reading.until => {', 'Some(_) if false => {')]),
    ('changed-request-signed', 'ApprovalTest.aRequestThatThePcChangedIsNotSigned',
     [(RMODEL, 'Some(s) if s.handle != reading.request.handle || s.invalid != reading.request.invalid => {', 'Some(s) if false => {')]),
    ('gone-request-offered', 'ApprovalTest.aRequestThatIsGoneIsNoLongerOffered',
     [(RMODEL, '                None => {\n                    close_open(\n                        reading,\n                        Ending { title: texts::NOT_WAITING_TITLE.into(), text: texts::NOT_WAITING.into() },\n                        &mut self.guard,\n                        now_ms,\n                        effects,\n                    );\n                }', '                None => {}')]),
    ('invalid-approved', 'ApprovalTest.aRequestThatDidNotPassTheCheckCannotBeApprovedOnlyDenied',
     [(RMODEL, 'if req.invalid.is_some() || !req.choices.contains(&choice) || (choice != 0 && req.server.is_none()) {', 'if false {')]),
    ('choice-not-checked', 'ApprovalTest.aChoiceThatIsNotOfferedDoesNothing',
     [(RMODEL, 'if req.invalid.is_some() || !req.choices.contains(&choice) || (choice != 0 && req.server.is_none()) {', 'if req.invalid.is_some() {')]),
    ('expiry-leaves-open', 'ApprovalTest.theCountdownRunsAndAtZeroNothingCanBeChosen',
     [(RMODEL, 'if !reading.closed && !reading.busy && now_ms >= reading.until {', 'if false {')]),
    ('dead-key-not-said', 'ApprovalTest.aKeyThatStoppedWorkingIsSaid',
     [(RMODEL, '            None => {\n                self.gone = !keys_usable;', '            None => {\n                self.gone = false;')]),
    ('left-while-sending', 'ApprovalTest.theRequestCannotBeLeftWhileItsAnswerIsOnItsWay',
     [(RMODEL, '                if self.open.as_ref().is_some_and(|o| o.busy) {\n                    return;\n                }', '')]),
    ('list-without-finger', 'ModelTest.aChangedListIsShownAndTakenOnlyWithTheFinger',
     [(RMODEL, '        if !yes {\n            prompt.message = Some("Not taken.".into());', '        if false {\n            prompt.message = Some("Not taken.".into());')]),
    ('later-list-taken', 'ModelTest.aListThatChangedAgainWhileBeingReadIsNotTaken',
     [(RMODEL, '        if self.snapshot.as_ref().map(|s| s.list.as_str()) != Some(list.as_str()) {\n            self.guard.changed(now_ms);\n            self.render_home(now_ms);\n            return;\n        }\n        let updated = Pairing { list, ..paired };', '        let updated = Pairing { list, ..paired };')]),
    ('list-tap-through', 'ModelTest.aTapOnAListThatHasJustAppearedDoesNotCount',
     [(RMODEL, '        prompt.seen = true;\n        self.guard.changed(now_ms);', '        prompt.seen = true;')]),
    ('until-too-late', 'ModelTest.theUnlockTimeCountsFromWhenThePcWasAsked',
     [(KMODEL, 'val untilText = snap.unlockedSeconds?.let { clock.timeOfDay(askedMs + it * 1000L) }', 'val untilText = snap.unlockedSeconds?.let { clock.timeOfDay(clock.now() + it * 1000L) }')]),
    ('danger-stays', 'ModelTest.aDangerIsOverWhenThePcAnswersAsItShould',
     [(RMODEL, '        self.until_text = until_text;\n        self.problem = None;\n        self.danger = false;', '        self.until_text = until_text;\n        self.problem = None;')]),
    ('time-explained-without-one', 'LookTest.whatATimeIsForIsSaidOnlyWhereOneIsOffered',
     [(RLOOK, 'let has_other_times = buttons(request, false).iter().any(|b| b.press == Press::OtherTimes);', 'let has_other_times = true;')]),
    ('times-move-buttons', 'LookTest.otherTimesComeAboveAndMoveNoButton',
     [(RLOOK, '    if others {\n        out.extend(more);\n        out.extend(there);', '    if others {\n        out.extend(there);\n        out.extend(more);')]),
    ('list-unread', 'ModelTest.aListIsNotTakenBeforeItsEndWasOnTheScreen',
     [(RMODEL, 'if !prompt.seen || prompt.confirm_pending || !self.guard.counts(now_ms) {', 'if prompt.confirm_pending || !self.guard.counts(now_ms) {')]),
    ('request-tap-through', 'ApprovalTest.aTapOnARequestThatHasJustOpenedDoesNotCount',
     [(RMODEL, '        self.guard.changed(now_ms);\n        self.render_approval(now_ms);', '        self.render_approval(now_ms);')]),
    ('second-answer', 'ApprovalTest.whileOneAnswerIsOnItsWayThereIsNoOther',
     [(RMODEL, '.is_some_and(|o| !o.closed && !o.busy && now_ms < o.until && self.guard.counts(now_ms))', '.is_some_and(|o| !o.closed && now_ms < o.until && self.guard.counts(now_ms))')]),
    ('closed-answered', 'ApprovalTest.aRequestThatThePcChangedIsNotSigned',
     [(RMODEL, '.is_some_and(|o| !o.closed && !o.busy && now_ms < o.until && self.guard.counts(now_ms))', '.is_some_and(|o| !o.busy && now_ms < o.until && self.guard.counts(now_ms))')]),
    ('late-id-kept', 'ModelTest.aRefusedOrLateOrAbandonedPairingLeavesNoKeys',
     [(RMODEL, 'if now_ms >= waiting.until {', 'if false {')]),
    ('removed-on-one-tap', 'ModelTest.removingNeedsASecondTapAndDeletesEverything',
     [(RMODEL, 'if !matches!(self.screen, Screen::Remove { .. }) || !self.guard.counts(now_ms) {', 'if !matches!(self.screen, Screen::Remove { .. }) {')]),
    ('keys-kept-on-removal', 'ModelTest.removingNeedsASecondTapAndDeletesEverything',
     [(RMODEL, '        effects.push(Effect::DeleteKeys);\n        effects.push(Effect::SavePairing { pairing: None });', '        effects.push(Effect::SavePairing { pairing: None });')]),
    ('abandoned-keys-kept', 'ModelTest.aRefusedOrLateOrAbandonedPairingLeavesNoKeys',
     [(RMODEL, '    fn failed_pairing(&mut self, why: String, effects: &mut Vec<Effect>) {\n        self.pairing0 = None;\n        effects.push(Effect::DeleteKeys);', '    fn failed_pairing(&mut self, why: String, _effects: &mut Vec<Effect>) {\n        self.pairing0 = None;')]),

    # Notifications (Rust + Kotlin OnPush).
    ('lock-screen-detailed', 'NoticeTest.aWaitingRequestIsNamedOnlyWhenUnlocked',
     [(RNOTICE, '                title: if locked { WAITING.into() } else { title.clone() },\n                detail: if locked { None } else { Some(detail.clone()) },', '                title: if locked { WAITING.into() } else { title.clone() },\n                detail: Some(detail.clone()),')]),
    ('push-believed', 'NoticeTest.aPushWithNothingWaitingShowsNothing',
     [(ONPUSH, 'return Notice.of(snapshot)', 'return Notice.of(snapshot).let { if (it == Notice.None) Notice.Unknown else it }')]),
    ('old-refusal-told', 'NoticeTest.aFreshRefusalIsToldAndAnOldOneIsNot',
     [(RNOTICE, 'pub const FRESH_S: u32 = 180;', 'pub const FRESH_S: u32 = 1_000_000;')]),
    ('invalid-named', 'NoticeTest.aRequestThatFailedTheCheckIsNotNamed',
     [(RNOTICE, '            if one.invalid.is_some() {\n                return Self::Waiting { title: WAITING.into(), detail: line(one), seconds_left: last };\n            }', '')]),

    # Which buttons a request has, and which is coloured.
    ('unknown-colours-allow', 'LookTest.anUnknownServerColoursDenyAndOffersNoTime',
     [(RLOOK, 'return vec![deny(Tone::Main), allow(0, Tone::Plain)];', 'return vec![allow(0, Tone::Main), deny(Tone::Plain)];')]),
    ('unknown-offered-a-time', 'LookTest.anUnknownServerColoursDenyAndOffersNoTime',
     [(RLOOK, '    if request.server.is_none() {\n        return vec![deny(Tone::Main), allow(0, Tone::Plain)];\n    }', '')]),
    ('time-not-coloured', 'LookTest.theKeysTimeIsTheColouredButtonWithOnceBesideIt',
     [(RLOOK, 'let there = vec![allow(window, Tone::Main), allow(0, Tone::Second)];', 'let there = vec![allow(window, Tone::Second), allow(0, Tone::Main)];')]),
    ('time-not-among-choices', 'LookTest.withoutATimeOnceIsTheColouredButton',
     [(RLOOK, 'let Some(window) = request.window.filter(|w| request.choices.contains(w)) else {', 'let Some(window) = request.window else {')]),
    ('other-times-not-shown', 'LookTest.otherTimesComeAboveAndMoveNoButton',
     [(RLOOK, '    let more: Vec<Act> = if others {', '    let more: Vec<Act> = if false {')]),
    ('invalid-offered-buttons', 'LookTest.aRequestThatDidNotPassTheCheckHasOnlyDeny',
     [(RLOOK, '    if request.invalid.is_some() {\n        return vec![deny(Tone::Main)];\n    }', '')]),
    ('buttons-while-busy', 'LookTest.whileAnAnswerIsMadeThereAreNoButtonsAndAfterItOnlyDone',
     [(RMODEL, '        } else if reading.busy {\n            Vec::new()', '        } else if reading.busy {\n            look::buttons(request, reading.others)')]),
    ('buttons-after-the-end', 'LookTest.whileAnAnswerIsMadeThereAreNoButtonsAndAfterItOnlyDone',
     [(RMODEL, '        let buttons = if reading.closed {\n            look::done()', '        let buttons = if reading.closed {\n            look::buttons(request, reading.others)')]),

    # What the screens say.
    ('other-keys-server-unknown', 'LookTest.aServerOfAnotherKeyIsNotTheServerForThisKey',
     [(RLOOK, '    if elsewhere {\n        return Some(Warning {', '    if false {\n        return Some(Warning {')]),
    ('any-line-is-a-server', 'LookTest.aKeysFingerprintOrAShorterOneIsNotAServerOnTheList',
     [(RMODEL, 'self.known_lines.iter().any(|l| l.contains("→ server ") && l.ends_with(&suffix))', 'self.known_lines.iter().any(|l| l.ends_with(&suffix))')]),
    ('part-of-a-fingerprint', 'LookTest.aKeysFingerprintOrAShorterOneIsNotAServerOnTheList',
     [(RMODEL, 'l.ends_with(&suffix)', 'l.contains(&suffix[..suffix.len()-1])')]),
    ('unproven-said-unlisted', 'LookTest.aServerThatDidNotProveItselfIsSaidSo',
     [(RLOOK, '    if request.fingerprint.is_none() {', '    if false {')]),
    ('reordering-kept', 'LookTest.reportedTextIsOneLineAndCannotReorderOrPushAway',
     [(RTEXTS, '                | GeneralCategory::Format\n', '')]),
    ('line-breaks-kept', 'LookTest.reportedTextIsOneLineAndCannotReorderOrPushAway',
     [(RTEXTS, "if matches!(c, '\\n' | '\\r' | '\\u{85}' | '\\u{2028}' | '\\u{2029}') {", "if matches!(c, '\\n' | '\\r' | '\\u{85}') {")]),
    ('marks-piled', 'LookTest.marksStackedOnALetterAreCut',
     [(RTEXTS, 'const MARKS: usize = 2;', 'const MARKS: usize = 99;')]),
    ('long-name-kept', 'LookTest.aLongSessionNameIsCutAndKeepsItsKey',
     [(RTEXTS, 'if count <= head + tail + 8 {', 'if count <= usize::MAX {')]),
    ('title-on-a-locked-phone', 'NoticeTest.aWaitingRequestIsNamedOnlyWhenUnlocked',
     [(RNOTICE, 'title: if locked { WAITING.into() } else { title.clone() },', 'title: title.clone(),')]),
    ('unproven-named-in-notice', 'NoticeTest.aServerThatIsNotKnownForTheKeyIsNotNamedAsOne',
     [(RNOTICE, '            let Some(server) = &one.server else {', '            let server = one.server.as_deref().unwrap_or("an unknown server"); if false {')]),
    ('allowed-time-wrong', 'ApprovalTest.theChosenTimeIsWhatIsSignedAndSent',
     [(RTEXTS, 'if choice == 0 { "Allowed once.".into() }', 'if choice < u32::MAX { "Allowed once.".into() }')]),
    ('lost-called-signed', 'LookTest.aLostAnswerIsNotKnown',
     [(RTEXTS, '    Ending {\n        title: NOT_KNOWN_TITLE.into(),', '    Ending {\n        title: "Signed".into(),')]),
    ('unlock-over-still-open', 'LookTest.anUnlockThatIsOverAndKeysThatAreNotInItAreSaid',
     [(RMODEL, 'Some(secs) if now_ms >= self.fetched.saturating_add(u64::from(secs) * 1000) => {', 'Some(_) if false => {')]),
    ('unknown-said-as-nothing', 'LookTest.aProblemLeavesWhatWaitsUnknownAndOnlyADangerIsRed',
     [(RMODEL, '            "Can’t check for requests".into()', '            texts::waiting(0)')]),
    ('every-problem-red', 'LookTest.aProblemLeavesWhatWaitsUnknownAndOnlyADangerIsRed',
     [(RMODEL, 'danger: self.gone || self.danger,', 'danger: true,')]),
    ('border-too-faint', 'ContrastTest.everyPairOfColoursCanBeRead',
     [(COLOURS, '#7B8189', '#DADDE1')]),

    # The wait for the unlock, and what ends elsewhere.
    ('unlock-ask-dropped', 'check/the_ask_to_unlock_is_passed_on_and_never_longer_than_a_row',
     [(CHECK, 'unlock_seconds: unlock_seconds.map(row_seconds),', 'unlock_seconds: None,')]),
    ('unlock-time-believed', 'check/the_ask_to_unlock_is_passed_on_and_never_longer_than_a_row',
     [(CHECK, 'unlock_seconds: unlock_seconds.map(row_seconds),', 'unlock_seconds,')]),
    ('asked-again-is-the-old', 'check/a_request_that_is_asked_again_under_a_new_name_is_shown_and_signed_anew',
     [(CHECK, 'fields(self) == fields(other)', '(self.nonce == other.nonce && self.data == other.data || fields(self) == fields(other))')]),
    ('unlock-not-on-home', 'ModelTest.aRequestThatWaitsForTheUnlockIsSaidWhileItLasts',
     [(RMODEL, '        let unlock = waiting.is_empty()\n            && self', '        let unlock = false && waiting.is_empty()\n            && self')]),
    ('unlock-stays-on-home', 'ModelTest.aRequestThatWaitsForTheUnlockIsSaidWhileItLasts',
     [(RMODEL, '.is_some_and(|secs| now_ms < self.fetched.saturating_add(u64::from(secs) * 1000))', '.is_some_and(|secs| secs > 0)')]),
    ('unlock-beside-the-request', 'ModelTest.aRequestThatIsHereNeedsNoUnlock',
     [(RMODEL, '        let unlock = waiting.is_empty()\n            && self', '        let unlock = self')]),
    ('unlock-not-noticed', 'NoticeTest.aWaitForTheUnlockSaysOnlyThatAlsoOnALockedPhone',
     [(RNOTICE, '        if let Some(secs) = snapshot.unlock_asked.filter(|&s| s > 0) {\n            return Self::Unlock { seconds_left: secs };\n        }', '')]),
    ('unlock-notice-detailed', 'NoticeTest.aWaitForTheUnlockSaysOnlyThatAlsoOnALockedPhone',
     [(RNOTICE, '            Self::Unlock { seconds_left } => Some(NoticeText {\n                title: texts::UNLOCK_TITLE.into(),\n                detail: None,', '            Self::Unlock { seconds_left } => Some(NoticeText {\n                title: texts::UNLOCK_TITLE.into(),\n                detail: Some("a request".into()),')]),
    ('quiet-push-brings-back', 'NoticeTest.aQuietPushOnlyChangesANotificationThatIsUp',
     [(RNOTICE, '!quiet || (up && *self != Self::Unknown)', '!quiet || *self != Self::Unknown')]),
    ('quiet-failure-shown', 'NoticeTest.aQuietPushOnlyChangesANotificationThatIsUp',
     [(RNOTICE, '!quiet || (up && *self != Self::Unknown)', '!quiet || up')]),
    ('unlock-notice-left', 'NoticeTest.aNotificationThatIsNoLongerTrueIsOutdated',
     [(RNOTICE, '*self == Self::None || (title == Some(texts::UNLOCK_TITLE) && !matches!(self, Self::Unlock { .. }))', '*self == Self::None')]),
    ('withdrawn-called-denied', 'ApprovalTest.denyNeedsNoFingerAndSaysDenied',
     [(RTEXTS, 'title: "Denial sent".into(),\n                    text: "Your denial was sent. The PC signed nothing for this request.".into(),',
       'title: "Denied".into(),\n                    text: "Denied. Nothing was signed.".into(),')]),
    ('wrong-refusal-reason', 'ModelTest.aKeyThatTheUnlockedVaultLacksIsSaid',
     [(RTEXTS, 'let why = if r.locked {', 'let why = if true {')]),
    ('prompt-outlives-request', 'ApprovalTest.aRequestThatEndsWhileTheFingerIsAskedForTakesThePromptAway',
     [(RMODEL, 'effects.push(Effect::AbandonFinger);', '')]),
    ('ended-request-signing', 'ApprovalTest.aRequestThatEndsWhileTheFingerIsAskedForTakesThePromptAway',
     [(RMODEL, 'if !reading.closed && (!reading.busy || reading.finger_active) {', 'if !reading.closed && !reading.busy {')]),
    ('abandoned-finger-sends', 'ApprovalTest.aRequestThatEndsWhileTheFingerIsAskedForTakesThePromptAway',
     [(RMODEL, '        if reading.closed || !reading.finger_active || reading.attempt != attempt {\n            return;\n        }\n        reading.finger_active = false;\n        match signature {', '        if reading.attempt != attempt {\n            return;\n        }\n        reading.finger_active = false;\n        match signature {')]),

    # Kotlin: the connection, the key's level and the decoder.
    ('pin-ignored', 'LinkTest.anotherCertificateIsNotTalkedTo',
     [(BRIDGE, 'if (!MessageDigest.isEqual(got, fingerprint)) throw WrongCertificate()', '')]),
    ('old-tls-spoken', 'LinkTest.olderTlsIsNotSpoken',
     [(BRIDGE, 'SSLContext.getInstance("TLSv1.3")', 'SSLContext.getInstance("TLS")'),
      (BRIDGE, 'socket.enabledProtocols = arrayOf("TLSv1.3")', '')]),
    ('no-deadline', 'LinkTest.aSilentPcIsGivenUpAtTheDeadline',
     [(BRIDGE, 'timer.schedule({ plain.close() }, totalMs.toLong(), TimeUnit.MILLISECONDS)', 'timer.schedule({ }, totalMs.toLong(), TimeUnit.MILLISECONDS)'),
      (BRIDGE, 'plain.soTimeout = totalMs', 'plain.soTimeout = 0')]),
    ('huge-frame-read', 'FrameTest.aFrameThatIsCutOffOrTooLargeOrNegativeIsAnError',
     [(BRIDGE, 'if (length < 0 || length > MAX_FROM_PC) throw', 'if (length < 0) throw')]),
    ('zero-length-read', 'FrameTest.aFrameIsReadWithoutAskingForNothing',
     [(BRIDGE, 'while (payload.size() < length) {', 'while (payload.size() < length || input.read(chunk, 0, 0) != 0) {')]),
    ('denial-not-removal', 'LinkTest.aDenialMeansThePhoneIsRemoved',
     [(LINK, 'if (json.getString("type") == "denied") throw PcException(Trouble.REMOVED)', '')]),
    ('software-key-paired', 'PlainTest.aKeyOutsideSecureHardwareIsRefusedExceptInADebugBuildWhichSaysSo',
     [(LEVEL, 'if (!debug) throw', 'if (false) throw')]),
    ('software-level-secure', 'PlainTest.onlySecureHardwareLevelsAreSecure',
     [(LEVEL, 'level == TRUSTED_ENVIRONMENT ||', 'level == 0 || level == TRUSTED_ENVIRONMENT ||')]),
    ('inverted-not-read', 'QrTest.theCodeOnThePcsScreenIsReadHoweverItIsHeldAndLit',
     [(QR, 'return read(straight) ?: read(BinaryBitmap(HybridBinarizer(source.invert())))', 'return read(straight)')]),
    ('stride-ignored', 'QrTest.rowsLongerThanThePictureAreSkippedOver',
     [(QR, 'PlanarYUVLuminanceSource(luma, stride, height,', 'PlanarYUVLuminanceSource(luma, width, height,')]),
]

only = os.environ.get('ONLY', '').split()
mutate_target = root + '/.work/target-mutate'
orig_host_so = work + '/android/build/rust/host/libkeygate_app.so.orig'
shutil.copy2(work + '/android/build/rust/host/libkeygate_app.so', orig_host_so)

def rust(test):
    target, name = test.split('/', 1)
    cmd = ['nice', 'cargo', 'test', '--locked', '-q', '-p', 'keygate-app']
    cmd += ['--lib'] if target == 'lib' else ['--test', target]
    run = subprocess.run(cmd, cwd=work, capture_output=True, text=True,
                         env={**os.environ, 'CARGO_TARGET_DIR': mutate_target})
    out = run.stdout + run.stderr
    if 'error[' in out or 'could not compile' in out:
        return 'does not compile', out
    return ('caught' if f'    {name}\n' in out else 'MISSED'), out

def kotlin(test, touches_rust):
    if touches_rust:
        build = subprocess.run(
            ['nice', 'cargo', 'build', '--locked', '-q', '--profile', 'app', '-p', 'keygate-app'],
            cwd=work, capture_output=True, text=True,
            env={**os.environ, 'CARGO_TARGET_DIR': mutate_target,
                 'CARGO_PROFILE_APP_LTO': 'false', 'CARGO_PROFILE_APP_CODEGEN_UNITS': '16'})
        if build.returncode != 0:
            return 'does not compile', build.stdout + build.stderr
        shutil.copy2(mutate_target + '/app/libkeygate_app.so', work + '/android/build/rust/host/libkeygate_app.so')
    else:
        shutil.copy2(orig_host_so, work + '/android/build/rust/host/libkeygate_app.so')
    cls, name = test.split('.')
    results = work + '/android/app/build/test-results/testDebugUnitTest'
    shutil.rmtree(results, ignore_errors=True)
    run = subprocess.run(['nice', './gradlew', '--no-daemon', '--max-workers=4', '-q', 'testDebugUnitTest',
                          '--tests', f'*.{cls}'], cwd=work + '/android', capture_output=True, text=True, timeout=600)
    out = run.stdout + run.stderr
    reports = glob.glob(results + '/*.xml')
    if not reports:
        return 'does not compile', out
    failed = {case.get('name') for r in reports for case in ET.parse(r).getroot().iter('testcase')
              if case.find('failure') is not None}
    return ('caught' if name in failed else 'MISSED'), out + f'failed: {sorted(failed)}'

bad = ran = 0
for name, test, edits in BUGS:
    if only and name not in only:
        continue
    ran += 1
    before = {}
    touches_rust = any(path.endswith('.rs') for path, _, _ in edits)
    for path, find, replace in edits:
        full = os.path.join(work, path)
        text = open(full).read()
        before.setdefault(full, text)
        if text.count(find) != 1:
            print(f'{name}: STALE, {text.count(find)} matches in {path} for {find[:60]!r}', flush=True)
            verdict = 'stale'
            break
        open(full, 'w').write(text.replace(find, replace))
    else:
        try:
            verdict, out = (rust(test) if '/' in test else kotlin(test, touches_rust))
        except subprocess.TimeoutExpired:
            verdict, out = 'hung', 'no answer within ten minutes'
        print(f'{name}: {verdict} ({test})', flush=True)
        if verdict != 'caught':
            print(out[-1500:], flush=True)
    for full, text in before.items():
        open(full, 'w').write(text)
    bad += verdict != 'caught'
print(f'mutate-app: {ran - bad} of {ran} caught')
sys.exit(1 if bad else 0)
PY
