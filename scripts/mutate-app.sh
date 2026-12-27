#!/usr/bin/env bash
# Puts one deliberate bug at a time into a COPY of the Android app's checks (the Rust border and the Kotlin logic) and
# checks that the intended test catches it. The tree is never changed.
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
K = 'android/app/src/main/java/org/universalsoftware/keygate/'
MODEL, GUARD, NOTICE, DATA = (K + 'model/' + f for f in ['Model.kt', 'TapGuard.kt', 'Notices.kt', 'Data.kt'])
TEXTS, ONPUSH = K + 'model/Texts.kt', K + 'model/OnPush.kt'
LOOK, COLOURS = K + 'model/Look.kt', 'android/app/src/main/res/values/colors.xml'
BRIDGE, LINK = K + 'net/Bridge.kt', K + 'net/Link.kt'
LEVEL, QR = K + 'device/Level.kt', K + 'device/QrDecode.kt'

# name, the test that must fail ('file/test' for Rust, 'Class.test' for Kotlin), [(file, find, replace)]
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

    # Kotlin: the screens and their buttons.
    ('push-address-sent-once', 'ModelTest.aPairedAppGivesThePcItsPushAddressEachTimeItIsOpened',
     [(MODEL, 'push.register()\n            refresh()', 'refresh()')]),
    ('tap-guard-off', 'ApprovalTest.tapsInTheFirstHalfSecondDoNotCount',
     [(GUARD, 'fun counts(): Boolean = now() - since >= WAIT_MS', 'fun counts(): Boolean = true')]),
    ('tap-guard-not-reset', 'ApprovalTest.tapsDoNotCountWhenWhatIsUnderThemHasJustChanged',
     [(MODEL, 'fun shown() = guard.changed()', 'fun shown() {}')]),
    ('outcome-assumed', 'ApprovalTest.nothingIsCalledSignedBeforeThePcSaysSo',
     [(MODEL, 'reading.status = "Sending to the PC…"', 'reading.status = if (choice != null) "Signed." else "Sending to the PC…"')]),
    ('every-outcome-signed', 'ApprovalTest.eachOutcomeIsSaidInItsOwnWords',
     [(MODEL, '{ Texts.outcome(it, choice != null, choice ?: 0, server) },', '{ Texts.outcome(Outcome.SIGNED, choice != null, choice ?: 0, server) },')]),
    ('late-finger-sent', 'ApprovalTest.aFingerAfterTheTimeRanOutSendsNothing',
     [(MODEL, 'clock.now() >= reading.until -> {', 'false -> {')]),
    ('changed-request-signed', 'ApprovalTest.aRequestThatThePcChangedIsNotSigned',
     [(MODEL, 'same.handle != reading.request.handle || same.invalid != reading.request.invalid ->', 'false ->')]),
    ('gone-request-offered', 'ApprovalTest.aRequestThatIsGoneIsNoLongerOffered',
     [(MODEL, 'same == null -> close(reading, Ending(Texts.NOT_WAITING_TITLE, Texts.NOT_WAITING))', 'same == null -> {}')]),
    ('request-replaced', 'ApprovalTest.aNewRequestDoesNotReplaceTheOneBeingRead',
     [(MODEL, 'reading != null -> if (now != null) follow(reading, now)', 'reading != null -> if (now != null) { open = null; home(); openRequest(now.requests.first().id) }')]),
    ('invalid-approved', 'ApprovalTest.aRequestThatDidNotPassTheCheckCannotBeApprovedOnlyDenied',
     [(MODEL, 'if (request.invalid != null || choice !in request.choices) return', 'if (false) return')]),
    ('choice-not-checked', 'ApprovalTest.aChoiceThatIsNotOfferedDoesNothing',
     [(MODEL, 'if (request.invalid != null || choice !in request.choices) return', 'if (request.invalid != null) return')]),
    ('expiry-leaves-open', 'ApprovalTest.theCountdownRunsAndAtZeroNothingCanBeChosen',
     [(MODEL, 'close(reading, Ending("Time ran out", "The time ran out. Nothing was signed."))', '')]),
    ('dead-key-not-said', 'ApprovalTest.aKeyThatStoppedWorkingIsSaid',
     [(MODEL, 'gone = !keys.usable()\n                    idle', 'gone = false\n                    idle')]),
    ('left-while-sending', 'ApprovalTest.theRequestCannotBeLeftWhileItsAnswerIsOnItsWay',
     [(MODEL, 'is Screen.Approval -> if (open?.busy != true) {', 'is Screen.Approval -> {')]),
    ('list-taken-silently', 'ModelTest.aChangedListIsNotTakenByItself',
     [(MODEL, 'snapshot = it\n                fetched = asked', 'snapshot = it\n                if (it.changes.isNotEmpty()) store.pairing = paired.copy(list = it.list)\n                fetched = asked')]),
    ('list-without-finger', 'ModelTest.aChangedListIsShownAndTakenOnlyWithTheFinger',
     [(MODEL, 'if (!yes) return@confirm show(shown.copy(message = "Not taken."))', '')]),
    ('later-list-taken', 'ModelTest.aListThatChangedAgainWhileBeingReadIsNotTaken',
     [(MODEL, 'if (snapshot?.list != list) return@confirm home()', '')]),
    ('unseen-list-taken', 'ModelTest.aListThatChangedBeforeTheButtonWasPressedIsNotTaken',
     [(MODEL, 'val list = shown.list', 'val list = snapshot?.list ?: return')]),
    ('older-list-asked', 'ModelTest.aListThatChangedBeforeTheButtonWasPressedIsNotTaken',
     [(MODEL, 'if (snapshot?.list != list) return home()', '')]),
    ('list-tap-through', 'ModelTest.aTapOnAListThatHasJustAppearedDoesNotCount',
     [(MODEL, 'guard.changed()\n        show(shown.copy(seen = true))', 'show(shown.copy(seen = true))')]),
    ('until-too-late', 'ModelTest.theUnlockTimeCountsFromWhenThePcWasAsked',
     [(MODEL, 'clock.timeOfDay(asked + seconds * 1000L)', 'clock.timeOfDay(clock.now() + seconds * 1000L)')]),
    ('danger-stays', 'ModelTest.aDangerIsOverWhenThePcAnswersAsItShould',
     [(MODEL, 'problem = null\n                danger = false\n                heard(it)', 'problem = null\n                heard(it)')]),
    ('time-explained-without-one', 'LookTest.whatATimeIsForIsSaidOnlyWhereOneIsOffered',
     [(LOOK, 'COVERS.takeIf { buttons(request, false).any { it.press == Press.OtherTimes } }', 'COVERS')]),
    ('times-move-buttons', 'LookTest.otherTimesComeAboveAndMoveNoButton',
     [(LOOK, 'if (others) more + there', 'if (others) there + more')]),
    ('list-unread', 'ModelTest.aListIsNotTakenBeforeItsEndWasOnTheScreen',
     [(MODEL, 'if (!shown.seen || !guard.counts()) return', 'if (!guard.counts()) return')]),
    ('request-tap-through', 'ApprovalTest.aTapOnARequestThatHasJustOpenedDoesNotCount',
     [(MODEL, 'open = reading\n        guard.changed()', 'open = reading')]),
    ('second-answer', 'ApprovalTest.whileOneAnswerIsOnItsWayThereIsNoOther',
     [(MODEL, 'open?.takeIf { !it.closed && !it.busy &&', 'open?.takeIf { !it.closed &&')]),
    ('closed-answered', 'ApprovalTest.aRequestThatThePcChangedIsNotSigned',
     [(MODEL, 'open?.takeIf { !it.closed && !it.busy &&', 'open?.takeIf { !it.busy &&')]),
    ('time-out-answered', 'ApprovalTest.theCountdownRunsAndAtZeroNothingCanBeChosen',
     [(MODEL, '&& clock.now() < it.until && guard.counts()', '&& guard.counts()'),
      (MODEL, 'if (!reading.closed && !reading.busy && clock.now() >= reading.until) {', 'if (false) {')]),
    ('late-id-kept', 'ModelTest.aRefusedOrLateOrAbandonedPairingLeavesNoKeys',
     [(MODEL, 'if (clock.now() >= waiting.until) return failedPairing(', 'if (false) return failedPairing(')]),
    ('removed-on-one-tap', 'ModelTest.removingNeedsASecondTapAndDeletesEverything',
     [(MODEL, 'if (screen !is Screen.Remove || !guard.counts()) return', 'if (screen !is Screen.Remove) return')]),
    ('keys-kept-on-removal', 'ModelTest.removingNeedsASecondTapAndDeletesEverything',
     [(MODEL, 'keys.delete()\n        store.pairing = null', 'store.pairing = null')]),
    ('abandoned-keys-kept', 'ModelTest.aRefusedOrLateOrAbandonedPairingLeavesNoKeys',
     [(MODEL, 'private fun failedPairing(why: String) {\n        pairing = null\n        keys.delete()', 'private fun failedPairing(why: String) {\n        pairing = null')]),
    ('late-answer-taken', 'ModelTest.anAnswerThatComesAfterCancellingIsDropped',
     [(MODEL, 'main.run { if (asked == epoch) done(result) }', 'main.run { done(result) }')]),

    # Kotlin: notifications.
    ('lock-screen-detailed', 'NoticeTest.aWaitingRequestIsNamedOnlyWhenUnlocked',
     [(NOTICE, 'notice.detail.takeUnless { locked }, Notice.WAITING,', 'notice.detail, notice.detail ?: "",')]),
    ('push-believed', 'NoticeTest.aPushWithNothingWaitingShowsNothing',
     [(ONPUSH, 'return Notice.of(snapshot)', 'return Notice.of(snapshot).let { if (it == Notice.None) Notice.Unknown else it }')]),
    ('old-refusal-told', 'NoticeTest.aFreshRefusalIsToldAndAnOldOneIsNot',
     [(NOTICE, 'const val FRESH_S = 180', 'const val FRESH_S = 1_000_000')]),
    ('invalid-named', 'NoticeTest.aRequestThatFailedTheCheckIsNotNamed',
     [(NOTICE, 'if (request.invalid != null) "A request that did not pass the check"\n            else ', ''),
      (NOTICE, 'if (one.invalid != null) return Waiting(WAITING, line(one), last)', '')]),

    # Which buttons a request has, and which is coloured.
    ('unknown-colours-allow', 'LookTest.anUnknownServerColoursDenyAndOffersNoTime',
     [(LOOK, 'return listOf(deny(Tone.MAIN), allow(0, Tone.PLAIN))', 'return listOf(allow(0, Tone.MAIN), deny(Tone.PLAIN))')]),
    ('unknown-offered-a-time', 'LookTest.anUnknownServerColoursDenyAndOffersNoTime',
     [(LOOK, 'if (request.server == null) return listOf(deny(Tone.MAIN), allow(0, Tone.PLAIN))', '')]),
    ('time-not-coloured', 'LookTest.theKeysTimeIsTheColouredButtonWithOnceBesideIt',
     [(LOOK, 'listOf(allow(window, Tone.MAIN), allow(0, Tone.SECOND))', 'listOf(allow(window, Tone.SECOND), allow(0, Tone.MAIN))')]),
    ('time-not-among-choices', 'LookTest.withoutATimeOnceIsTheColouredButton',
     [(LOOK, 'request.window?.takeIf { it in request.choices }', 'request.window')]),
    ('other-times-not-shown', 'LookTest.otherTimesComeAboveAndMoveNoButton',
     [(LOOK, 'if (others) request.choices', 'if (false) request.choices')]),
    ('invalid-offered-buttons', 'LookTest.aRequestThatDidNotPassTheCheckHasOnlyDeny',
     [(LOOK, 'if (request.invalid != null) return listOf(deny(Tone.MAIN))', '')]),
    ('buttons-while-busy', 'LookTest.whileAnAnswerIsMadeThereAreNoButtonsAndAfterItOnlyDone',
     [(MODEL, 'reading.busy -> emptyList()', 'reading.busy -> Look.buttons(request, reading.others)')]),
    ('buttons-after-the-end', 'LookTest.whileAnAnswerIsMadeThereAreNoButtonsAndAfterItOnlyDone',
     [(MODEL, 'reading.closed -> Look.done', 'reading.closed -> Look.buttons(request, reading.others)')]),

    # What the screens say.
    ('other-keys-server-unknown', 'LookTest.aServerOfAnotherKeyIsNotTheServerForThisKey',
     [(LOOK, 'elsewhere -> Warning(', 'false -> Warning(')]),
    ('any-line-is-a-server', 'LookTest.aKeysFingerprintOrAShorterOneIsNotAServerOnTheList',
     [(MODEL, 'lines.any { "→ server " in it && ', 'lines.any { ')]),
    ('part-of-a-fingerprint', 'LookTest.aKeysFingerprintOrAShorterOneIsNotAServerOnTheList',
     [(MODEL, 'it.endsWith("(${request.fingerprint})")', 'it.contains("(${request.fingerprint}")')]),
    ('unproven-said-unlisted', 'LookTest.aServerThatDidNotProveItselfIsSaidSo',
     [(LOOK, 'request.fingerprint == null -> Warning', 'false -> Warning')]),
    ('reordering-kept', 'LookTest.reportedTextIsOneLineAndCannotReorderOrPushAway',
     [(TEXTS, 'type == Character.CONTROL || type == Character.FORMAT ||', 'type == Character.CONTROL ||')]),
    ('line-breaks-kept', 'LookTest.reportedTextIsOneLineAndCannotReorderOrPushAway',
     [(TEXTS, """c == 0x2029 -> broken = true""", """c == 0x2029 -> out.appendCodePoint(c)""")]),
    ('marks-piled', 'LookTest.marksStackedOnALetterAreCut',
     [(TEXTS, 'const val MARKS = 2', 'const val MARKS = 99')]),
    ('long-name-kept', 'LookTest.aLongSessionNameIsCutAndKeepsItsKey',
     [(TEXTS, 'if (length <= head + tail + 8) return text', 'if (length >= 0) return text')]),
    ('raw-prompt-title', 'LookTest.reportedTextIsOneLineAndCannotReorderOrPushAway',
     [(MODEL, 'val server = request.server?.let(Texts::oneLine) ?: "unknown server"', 'val server = request.server ?: "unknown server"')]),
    ('raw-notification', 'NoticeTest.aNotificationCannotBeGivenMoreLinesByAName',
     [(NOTICE, 'val key = Texts.oneLine(one.key)', 'val key = one.key')]),
    ('title-on-a-locked-phone', 'NoticeTest.aWaitingRequestIsNamedOnlyWhenUnlocked',
     [(NOTICE, 'if (locked) Notice.WAITING else notice.title', 'notice.title')]),
    ('unproven-named-in-notice', 'NoticeTest.aServerThatIsNotKnownForTheKeyIsNotNamedAsOne',
     [(NOTICE, 'val server = one.server\n                    ?: return', 'val server = one.server ?: "an unknown server"\n                if (false) return')]),
    ('allowed-time-wrong', 'ApprovalTest.theChosenTimeIsWhatIsSignedAndSent',
     [(TEXTS, 'if (choice == 0) "Allowed once." else', 'if (choice >= 0) "Allowed once." else')]),
    ('lost-called-signed', 'LookTest.aLostAnswerIsNotKnown',
     [(TEXTS, 'fun lost(trouble: Trouble): Ending = Ending(\n        NOT_KNOWN_TITLE,', 'fun lost(trouble: Trouble): Ending = Ending(\n        "Signed",')]),
    ('unlock-over-still-open', 'LookTest.anUnlockThatIsOverAndKeysThatAreNotInItAreSaid',
     [(MODEL, 'clock.now() >= fetched + now.unlockedSeconds * 1000L -> Texts.UNLOCK_OVER', 'false -> Texts.UNLOCK_OVER')]),
    ('unknown-said-as-nothing', 'LookTest.aProblemLeavesWhatWaitsUnknownAndOnlyADangerIsRed',
     [(MODEL, 'else -> "Can’t check for requests"', 'else -> Texts.waiting(0)')]),
    ('every-problem-red', 'LookTest.aProblemLeavesWhatWaitsUnknownAndOnlyADangerIsRed',
     [(MODEL, 'danger = gone || danger,', 'danger = true,')]),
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
     [(MODEL, 'unlock = waiting.isEmpty() &&', 'unlock = false &&')]),
    ('unlock-stays-on-home', 'ModelTest.aRequestThatWaitsForTheUnlockIsSaidWhileItLasts',
     [(MODEL, 'clock.now() < fetched + it * 1000L', 'it > 0')]),
    ('unlock-beside-the-request', 'ModelTest.aRequestThatIsHereNeedsNoUnlock',
     [(MODEL, 'unlock = waiting.isEmpty() &&', 'unlock =')]),
    ('unlock-not-noticed', 'NoticeTest.aWaitForTheUnlockSaysOnlyThatAlsoOnALockedPhone',
     [(NOTICE, 'snapshot.unlockAsked?.takeIf { it > 0 }?.let { return Unlock(it) }', '')]),
    ('unlock-notice-detailed', 'NoticeTest.aWaitForTheUnlockSaysOnlyThatAlsoOnALockedPhone',
     [(NOTICE, 'NoticeText(Texts.UNLOCK_TITLE, null, Texts.UNLOCK_TITLE,', 'NoticeText(Texts.UNLOCK_TITLE, "a request", Texts.UNLOCK_TITLE,')]),
    ('quiet-push-brings-back', 'NoticeTest.aQuietPushOnlyChangesANotificationThatIsUp',
     [(NOTICE, '!quiet || (up && this != Unknown)', '!quiet || this != Unknown')]),
    ('quiet-failure-shown', 'NoticeTest.aQuietPushOnlyChangesANotificationThatIsUp',
     [(NOTICE, '!quiet || (up && this != Unknown)', '!quiet || up')]),
    ('unlock-notice-left', 'NoticeTest.aNotificationThatIsNoLongerTrueIsOutdated',
     [(NOTICE, 'this == None || (title == Texts.UNLOCK_TITLE && this !is Unlock)', 'this == None')]),
    ('withdrawn-called-denied', 'ApprovalTest.denyNeedsNoFingerAndSaysDenied',
     [(TEXTS, 'else Ending("Denial sent", "Your denial was sent. The PC signed nothing for this request.")',
      'else Ending("Denied", "Denied. Nothing was signed.")')]),
    ('wrong-refusal-reason', 'ModelTest.aKeyThatTheUnlockedVaultLacksIsSaid',
     [(TEXTS, 'val why = if (refused.locked)', 'val why = if (true)')]),
    ('prompt-outlives-request', 'ApprovalTest.aRequestThatEndsWhileTheFingerIsAskedForTakesThePromptAway',
     [(MODEL, 'it.abandon()', '')]),
    ('ended-request-signing', 'ApprovalTest.aRequestThatEndsWhileTheFingerIsAskedForTakesThePromptAway',
     [(MODEL, '(!reading.busy || reading.finger != null)', '!reading.busy')]),
    ('abandoned-finger-sends', 'ApprovalTest.aRequestThatEndsWhileTheFingerIsAskedForTakesThePromptAway',
     [(MODEL, '|| reading.closed) return@sign', ') return@sign')]),
    ('tap-stays-on-ended', 'ApprovalTest.aRequestAskedAgainAfterAnUnlockIsApprovedAsANewOne',
     [(MODEL, 'if (wanted && now != null && open?.closed == true) home()', '')]),
    ('ended-request-replaced', 'ApprovalTest.aClosedRequestStaysUntilANotificationIsTapped',
     [(MODEL, 'if (wanted && now != null && open?.closed == true) home()', 'if (now != null && open?.closed == true) { home(); now.requests.firstOrNull()?.let { openRequest(it.id) } }')]),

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

def rust(test):
    target, name = test.split('/')
    run = subprocess.run(['nice', 'cargo', 'test', '--locked', '-q', '-p', 'keygate-app', '--test', target],
                         cwd=work, capture_output=True, text=True,
                         env={**os.environ, 'CARGO_TARGET_DIR': root + '/.work/target-mutate'})
    out = run.stdout + run.stderr
    if 'error[' in out or 'could not compile' in out:
        return 'does not compile', out
    return ('caught' if f'    {name}\n' in out else 'MISSED'), out

def kotlin(test):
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
            verdict, out = (rust if '/' in test else kotlin)(test)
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
