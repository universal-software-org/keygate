#!/usr/bin/env bash
# Puts one deliberate bug at a time into a COPY of the phone approval (keygate.exe's part, the bridge and the formats
# between them) and checks that the intended test catches it.
# The tree is never changed.
#   bash scripts/mutate-win.sh           JOBS=2 sets how many run at once.
#                                        ONLY="name name" runs just those.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
mkdir -p .work/tmp; WORK="$(mktemp -d "$ROOT/.work/mutate.XXXXXX")"; export WORK ROOT
trap 'rm -rf "$WORK"' EXIT
export TMPDIR="$ROOT/.work/tmp" RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=
export CARGO_INCREMENTAL=1  # each bug changes a line or two
JOBS="${JOBS:-2}"

python3 -I - "$JOBS" <<'PY'
import concurrent.futures, os, queue, shutil, subprocess, sys

root, work, jobs = os.environ['ROOT'], os.environ['WORK'], int(sys.argv[1])
SRC = 'crates/keygate-host/src/'
V, F, C = SRC + 'vault.rs', SRC + 'files.rs', 'crates/keygate-core/src/pairing.rs'
P, B = SRC + 'broker/phone.rs', SRC + 'broker.rs'
W, O = SRC + 'waiting.rs', SRC + 'forms.rs'
MW = SRC + 'main_window.rs'
K, L = SRC + 'broker/keys.rs', SRC + 'client.rs'
A, X = SRC + 'bridge.rs', SRC + 'text.rs'
BRIDGE = 'crates/keygate-bridge/src/'
BS, BT, BP, BN = BRIDGE + 'serve.rs', BRIDGE + 'state.rs', BRIDGE + 'push.rs', BRIDGE + 'tailscale.rs'
WI, WP = 'crates/keygate-wire/src/ipc.rs', 'crates/keygate-wire/src/phone.rs'

SAME = 'let same = job.old'
TELL = 'self.event(Event::VaultUnlocked { keys: keys.iter().map(|(e, _)| key_id(&e.public)).collect(), time: job.time });'
WRITE_NEW = '''        self.write_vault(Some(&phone), challenge, &keys, signature)?;
'''
PAIR = '''        self.event_at(now, Event::Pair(machine_phone));
'''

# name, test file (with the package's short name, unless it is keygate-win's), the test that must fail,
# [(source file, find, replace)]
BUGS = [
    # the vault file and the pairing code
    ('late-touch-changes-files', 'keys', 'a_touch_after_the_vaults_time_changes_nothing', [(K, 'let late = self.not_allowed(step.needs_vault());', 'let late = self.not_allowed(false);')]),
    ('header-not-authenticated', 'vault', 'every_changed_byte_is_refused', [(V, 'let aad = vault.header();', 'let aad = MAGIC.to_vec();'), (V, 'let aad = self.header();\n        let plain', 'let aad = MAGIC.to_vec();\n        let plain')]),
    ('key-file-domain', 'vault', 'a_wrong_signature_opens_nothing', [(V, '[CHALLENGE_DOMAIN, challenge].concat()', 'let _ = CHALLENGE_DOMAIN;\n    crate::store::hello_message(challenge)')]),
    ('seed-not-checked', 'vault', 'a_seed_that_is_not_its_entrys_is_refused', [(V, 'mine.then_some(seed).ok_or(VaultError::Decrypt)', 'let _ = mine;\n            Ok::<_, VaultError>(seed)')]),
    ('oversized-written', 'vault', 'a_cut_extended_or_oversized_file_is_refused', [(V, 'if aad.len() + vault.sealed.len() > MAX_VAULT {', 'if false {')]),
    ('nonce-reused', 'vault', 'a_new_nonce_at_every_write', [(V, 'getrandom::fill(&mut nonce).map_err(|_| VaultError::Random)?;', 'nonce[0] = 0;')]),
    ('removed-mark-ignored', 'vault', 'a_removed_pairing_stays_removed_when_the_file_comes_back', [(F, 'Ok((!removed).then_some(vault))', 'let _ = removed;\n    Ok(Some(vault))')]),
    ('stuck-vault-taken-up', 'vault', 'a_vault_that_cannot_be_deleted_is_not_taken_up_again', [(F, 'let stopped = emptied.or_else(|_| mark_removed(dir, pairing));', 'let stopped: io::Result<()> = Ok(());\n    let _ = (emptied, pairing);')]),
    ('code-without-fingerprint', 'vault', 'every_field_changes_the_pairing_code', [(C, '&a.fingerprint, ', '')]),
    # unlocking and approving
    ('approval-during-a-job', 'phone', 'nothing_is_approved_while_a_job_waits_and_no_job_starts_while_a_click_does', [(P, 'if self.managing.is_some() {\n            return;\n        }\n        self.event(Event::Tick);', 'self.event(Event::Tick);')]),
    ('approval-file-unchecked', 'phone', 'a_key_changed_after_the_unlock_does_not_sign_for_the_phone', [(P, 'if unchanged.is_none_or(|hash| self.records.get(&key).and_then(|r| self.present(r)) != Some(hash)) {', 'if unchanged.is_none() {')]),
    ('vault-phone-unchecked', 'phone', 'nothing_opens_without_the_vaults_own_touch', [(P, 'if old.phone != self.phone {', 'if false {')]),
    ('old-copy-of-changed-file', 'phone', 'a_cancelled_touch_for_a_changed_key_does_not_keep_the_old_copy', [(P, 'entries.iter().position(|e| *e == entry)', 'entries.iter().position(|e| e.public == entry.public)')]),
    ('open-before-written', 'phone', 'a_vault_that_cannot_be_written_opens_nothing', [(P, SAME, TELL + '\n        ' + SAME)]),
    ('pair-before-written', 'phone', 'nothing_is_written_unless_the_user_confirms_in_time', [(P, WRITE_NEW + PAIR, PAIR + WRITE_NEW)]),
    ('changed-file-copied', 'phone', 'a_key_changed_while_the_first_vault_is_made_is_not_copied', [(P, 'let Some(file_hash) = self.present(record) else { continue };', 'let file_hash = self.present(record).unwrap_or_default();'), (P, '.find(|(e, _)| *e == entry)', '.find(|(e, _)| e.public == entry.public)')]),
    ('quit-keeps-vault-keys', 'phone', 'a_quit_or_clock_fault_forgets_every_key', [(B, 'self.event(Event::EndAll);\n                self.event(Event::LockVault);', 'self.event(Event::EndAll);'), (B, 'self.vault_keys.clear();\n                (self.scan, self.offer)', '(self.scan, self.offer)')]),
    ('wipe-vault-ignored', 'phone', 'unlocking_takes_one_touch_and_keeps_the_offered_keys_for_twenty_hours', [(P, 'pub(super) fn vault_closed(&mut self) {\n        self.vault_keys.clear();', 'pub(super) fn vault_closed(&mut self) {')]),
    ('wipe-key-ignored', 'phone', 'managing_a_key_takes_it_out_of_the_vault_until_the_next_touch', [(B, 'self.vault_keys.remove(&key);\n                }', 'let _ = key;\n                }')]),
    ('phone-window-not-kept', 'phone', 'a_window_from_the_phone_ends_when_the_vaults_time_is_up', [(B, '(Approval::NewWindow | Approval::PhoneNewWindow, Some(signer))', '(Approval::NewWindow, Some(signer))')]),
    ('lock-now-leaves-job', 'phone', 'an_unlock_that_is_interrupted_opens_nothing', [(P, 'if self.managing_vault() {', 'if false {')]),
    # pairing, removing, telling
    ('offer-never-expires', 'phone', 'nothing_is_written_unless_the_user_confirms_in_time', [(P, 'if self.offer.as_ref().is_some_and(|o| over(o.until)) {', 'if self.offer.as_ref().is_some_and(|_| locked) {')]),
    ('cancel-keeps-offer', 'phone', 'nothing_is_written_unless_the_user_confirms_in_time', [(P, 'self.offer = None;\n        }\n    }\n\n    pub(super) fn check_offer', '}\n    }\n\n    pub(super) fn check_offer')]),
    ('second-phone-offered', 'phone', 'only_one_phone_is_paired_and_only_with_real_keys', [(P, 'self.phone.is_some() || self.offer', 'self.offer'), (P, 'self.phone.is_some() || self.scan.is_some()', 'self.scan.is_some()')]),
    ('connection-key-unchecked', 'phone', 'only_one_phone_is_paired_and_only_with_real_keys', [(P, ' || !real(&phone.connection)', '')]),
    ('phone-name-raw', 'phone', 'only_one_phone_is_paired_and_only_with_real_keys', [(P, 'clean(&attempt.name).trim()', 'attempt.name.trim()')]),
    ('code-logged', 'phone', 'the_log_holds_no_codes_secrets_or_command_lines', [(P, 'self.desktop.pairing(Some(view));', 'self.log_phone("phone offered", &view.code);\n        self.desktop.pairing(Some(view));')]),
    ('unpair-keeps-phone', 'phone', 'removing_the_phone_takes_a_touch_and_leaves_the_vault_as_it_is', [(P, 'if self.write_vault(None, old.challenge, &keys, signature).is_ok() {', 'if true {')]),
    ('unpair-deletes-vault', 'phone', 'removing_the_phone_takes_a_touch_and_leaves_the_vault_as_it_is', [(P, 'if let Some(old) = found', 'if false\n            && let Some(old) = found')]),
    ('unpair-damaged-stays', 'phone', 'removing_the_phone_deletes_a_vault_file_that_cannot_be_read', [(P, 'files::remove_vault(&self.dir, &phone.pairing)', 'Ok::<(), String>(())')]),
    ('phone-denies-pc-rows', 'phone', 'with_no_phone_the_vault_still_has_to_be_unlocked', [(P, 'r.id == row && r.phone', 'r.id == row')]),
    ('morning-every-unlock', 'phone', 'the_morning_notice_comes_once_at_the_first_unlock_of_the_day', [(P, 'if self.morning_day.replace(day) == Some(day) {', 'if self.morning_day.replace(day) == Some(u64::MAX) {')]),
    ('late-answer-counts', 'phone', 'an_unlock_that_is_interrupted_opens_nothing', [(K, '(now >= until).then_some(', '(false && now >= until).then_some(')]),
    ('unlock-makes-credential', 'phone', 'unlocking_takes_one_touch_and_keeps_the_offered_keys_for_twenty_hours', [(P, '(vault::hello_message(&self.challenge), self.old.is_none())', '(vault::hello_message(&self.challenge), true)')]),
    ('screen-not-looked-at', 'phone', 'a_lock_that_was_not_reported_still_keeps_the_phone_from_opening_a_window', [(P, 'self.look_at_lock();\n        let (Some(phone)', 'let (Some(phone)')]),
    ('offer-while-locked', 'phone', 'nothing_is_offered_while_the_screen_is_locked', [(P, 'if busy || !self.pairable() {\n            return;\n        }\n        // Only what', 'if busy {\n            return;\n        }\n        // Only what')]),
    ('refused-message-as-bind', 'client', 'the_phone_gets_the_accepted_bind_and_the_request_as_they_came', [(L, 'if bytes == success() {', 'if true || bytes == success() {')]),
    ('bind-lost', 'client', 'the_phone_gets_the_accepted_bind_and_the_request_as_they_came', [(L, 'bind: bind.clone()', 'bind: None')]),
    # the window
    ('phone-buttons-not-deaf', 'waiting', 'the_main_windows_buttons_wait_like_the_others', [(W, '!self.main.deaf(now) && !self.blocked()', '!self.blocked()')]),
    # the pairing secret and the QR code, in keygate
    ('secret-unchecked', 'phone', 'only_a_phone_that_scanned_the_code_that_is_shown_is_offered', [(P, 'same(&attempt.secret, &self.secret) && ', '')]),
    ('fingerprint-unchecked', 'phone', 'only_a_phone_that_scanned_the_code_that_is_shown_is_offered', [(P, ' && attempt.fingerprint == *fingerprint', ' && { let _ = fingerprint; true }')]),
    ('address-unchecked', 'phone', 'only_a_phone_that_scanned_the_code_that_is_shown_is_offered', [(P, ' && attempt.address == *address', ' && { let _ = address; true }')]),
    ('secret-late', 'phone', 'the_secret_counts_for_two_minutes_and_not_on_a_locked_screen', [(P, 'now < s.until && ', ''), (P, 'if self.scan.as_ref().is_some_and(|s| over(s.until)) {', 'if self.scan.as_ref().is_some_and(|_| locked) {')]),
    ('pairing-end-not-told', 'phone', 'the_bridge_is_told_when_a_pairing_ends_however_it_does', [(P, 'self.link.end_pairing();', '')]),
    # what the phone is told
    ('not-accepted-not-told', 'phone', 'the_phone_is_told_what_became_of_its_approval', [(P, 'self.link.not_accepted(row);', '')]),
    ('signed-not-told', 'phone', 'the_phone_is_told_what_became_of_its_approval', [(B, 'self.close_on_phone(id, answer.is_some());', 'self.close_on_phone(id, false);')]),
    ('refused-told-as-signed', 'phone', 'the_phone_is_told_what_became_of_its_approval', [(B, 'self.close_on_phone(id, false);', 'self.close_on_phone(id, true);')]),
    ('refusal-not-told', 'phone', 'the_phone_is_told_what_became_of_its_approval', [(B, 'self.close_on_phone(id, false);', '')]),
    ('refresh-called-unlock', 'text', 'the_button_names_the_time_it_will_use', [(X, '"Refresh" } else { "Unlock" }', '"Unlock" } else { "Unlock" }')]),
    ('button-names-another-time', 'text', 'the_button_names_the_time_it_will_use', [(X, 'vault_time(view.time))', 'vault_time(keygate_core::machine::VaultTime::Hours20))')]),
    ('closing-today-not-said', 'phone', 'the_morning_notice_comes_once_at_the_first_unlock_of_the_day', [(P, 'Some(until) if until < day_ends =>', 'Some(until) if until < day_ends && false =>')]),
    ('always-closes-today', 'phone', 'the_morning_notice_comes_once_at_the_first_unlock_of_the_day', [(P, 'Some(until) if until < day_ends =>', 'Some(until) if until < day_ends || true =>')]),
    ('old-bridge-heard', 'bridge', 'a_bridge_that_was_replaced_is_not_heard_any_more', [(A, 'if state.generation != generation || !state.connected {', 'if false && state.generation != generation {')]),
    ('used-proof-sent', 'phone', 'a_proof_that_keygate_did_not_take_is_not_sent_to_the_phone', [(P, 'waiting.tag.clone().filter(|_| request.session.is_some())', 'waiting.tag.clone()')]),
    # keygate's end of the pipes
    ('choice-becomes-once', 'bridge', 'a_time_that_is_none_is_not_taken_for_once', [(A, 'if choice != 0 && time.is_none() {', 'if false {')]),
    ('any-id-counts', 'bridge', 'requests_go_by_random_names_and_answers_find_their_row', [(A, '.find(|o| o.ask.id == id).map', '.find(|o| o.ask.id == id || true).map')]),
    ('ids-not-random', 'bridge', 'requests_go_by_random_names_and_answers_find_their_row', [(A, 'if getrandom::fill(&mut id).is_err() {', 'if id != [0; 16] {')]),
    ('queue-unbounded', 'bridge', 'a_bridge_that_does_not_read_holds_nothing_up_and_is_replaced', [(A, '} else if self.queue.len() >= QUEUE {', '} else if self.queue.len() >= usize::MAX {')]),
    ('flood-not-slowed', 'bridge', 'a_bridge_that_floods_is_slowed_down', [(A, 'std::thread::sleep(Duration::from_secs_f64((1.0 - budget) / f64::from(per_second)));', '')]),
    ('garbage-ignored', 'bridge', 'a_bridge_that_breaks_the_protocol_is_ended', [(A, 'let Ok(message) = FromBridge::decode(&payload) else { break };', 'let Ok(message) = FromBridge::decode(&payload) else { continue };')]),
    ('no-backoff', 'bridge', 'the_wait_before_a_restart_grows', [(A, '_ => longer,', '_ => self.timing.retry,')]),
    ('token-file-left', 'bridge', 'removing_the_phone_stops_the_bridge_and_deletes_its_files', [(A, 'self.delete(ipc::TOKEN_FILE);', '')]),
    ('runs-without-phone', 'bridge', 'nothing_runs_without_a_phone_or_a_pairing', [(A, 'self.phone.is_some() || self.pairing', 'self.phone.is_none() || self.pairing')]),
    ('no-linger', 'bridge', 'a_phone_that_had_scanned_has_time_to_hear_that_it_was_refused', [(A, '(unpaired && state.offered)', '(unpaired && false)')]),
    # the bridge's listener
    ('auth-unverified', 'bridge/connection', 'only_the_paired_phones_signature_over_this_connections_challenge_counts', [(BS, 'verified(&p.connection, &signed, &signature)', '!signature.is_empty() || verified(&p.connection, &signed, &signature)')]),
    ('challenge-fixed', 'bridge/connection', 'only_the_paired_phones_signature_over_this_connections_challenge_counts', [(BS, 'if getrandom::fill(&mut challenge).is_err() || ', 'if ')]),
    ('removed-phone-served', 'bridge/connection', 'a_removed_phone_is_not_answered_any_more_also_on_a_connection_it_has', [(BS, 'if shared.state().phone.as_ref().is_none_or(|p| p.pairing != *pairing) {', 'if pairing.is_empty() {')]),
    ('requests-unlimited', 'bridge/connection', 'a_connection_asks_a_few_things_and_no_more', [(BS, 'for _ in 0..REQUESTS {', 'for _ in 0..REQUESTS * 100 {')]),
    ('strangers-not-evicted', 'bridge/connection', 'many_idle_connections_do_not_keep_the_phone_out', [(BS, 'table.make_room(false);', 'if table.slots.len() >= STRANGERS {\n            let _ = stream.shutdown(Shutdown::Both);\n        }')]),
    ('failures-not-slowed', 'bridge/connection', 'failures_are_slowed_down_and_the_phone_is_not', [(BS, 'std::thread::sleep(penalty);', 'let _ = penalty;')]),
    ('no-deadline', 'bridge/connection', 'silent_and_slow_connections_are_closed_at_the_deadline', [(BS, 'if left.is_zero() { Err(io::ErrorKind::TimedOut.into()) } else { Ok(left) }', 'let _ = left;\n        Ok(Duration::from_secs(60))')]),
    ('status-unverified', 'bridge/pairing', 'the_phone_learns_whether_the_user_confirmed', [(BS, 'verified(&c.connection, &signed, &signature).then_some', '(!signature.is_empty() || verified(&c.connection, &signed, &signature)).then_some')]),
    ('bridge-secret-unchecked', 'bridge/pairing', 'the_secret_pairs_once_and_only_while_the_pairing_is_open', [(BS, ' && same(&p.secret, &secret)', '')]),
    ('bridge-secret-reused', 'bridge/pairing', 'the_secret_pairs_once_and_only_while_the_pairing_is_open', [(BS, '!p.used && ', '')]),
    ('bridge-secret-late', 'bridge/pairing', 'a_secret_after_its_time_or_after_the_end_pairs_nothing', [(BS, 'Instant::now() < p.until && ', '')]),
    ('pairing-not-ended', 'bridge/pairing', 'a_secret_after_its_time_or_after_the_end_pairs_nothing', [(BT, 'state.pairing = None;\n        if let Some(candidate)', 'if let Some(candidate)')]),
    ('refused-not-said', 'bridge/pairing', 'the_phone_learns_whether_the_user_confirmed', [(BT, 'candidate.state = PairState::Refused;', 'candidate.state = PairState::Waiting;')]),
    ('certificate-kept', 'bridge/pairing', 'each_pairing_has_a_certificate_of_its_own_which_a_restart_keeps', [(BT, 'let identity = self.make_identity();', 'let identity = self.load_identity().or_else(|| self.make_identity());'), (BT, 'if state.phone.is_none() {\n            files::delete(&self.dir, CERTIFICATE);', 'if state.phone.is_none() {')]),
    ('outcome-flag-wrong', 'bridge/requests', 'the_phone_learns_what_became_of_its_approval', [(BT, 'Some((_, true)) => Outcome::Signed,', 'Some((_, _)) => Outcome::Signed,')]),
    ('rejection-not-counted', 'bridge/requests', 'the_phone_learns_what_became_of_its_approval', [(BT, 'waiting.rejected = waiting.rejected.wrapping_add(1);', 'let _ = waiting;')]),
    ('expired-listed', 'bridge/requests', 'a_request_whose_time_is_over_is_not_listed', [(BS, '.filter(|w| w.until > now)', '')]),
    ('old-tls', 'bridge/connection', 'only_tls_1_3_is_spoken', [(BT, '&[&rustls::version::TLS13]', '&[&rustls::version::TLS12, &rustls::version::TLS13]')]),
    ('phones-unlimited', 'bridge/connection', 'a_fifth_connection_of_the_phone_closes_its_oldest', [(BS, 'table.make_room(true);', '')]),
    ('unlock-ask-ignored', 'bridge/requests', 'a_phone_that_connects_later_hears_that_a_request_waits_for_the_unlock', [(BT, 'ToBridge::AskUnlock => self.ask_unlock(),', 'ToBridge::AskUnlock => {}')]),
    ('unlock-ask-not-listed', 'bridge/requests', 'a_phone_that_connects_later_hears_that_a_request_waits_for_the_unlock', [(BS, 'unlock_seconds: state.unlock.filter(|&until| until > now).map(seconds),', 'unlock_seconds: None,')]),
    ('unlock-ask-stays-after-unlock', 'bridge/requests', 'a_phone_that_connects_later_hears_that_a_request_waits_for_the_unlock', [(BT, 'if open_secs.is_some() {\n                    self.end_unlock(&mut state);', 'if false {\n                    self.end_unlock(&mut state);')]),
    ('unlock-ask-never-ends', 'bridge/requests', 'the_ask_to_unlock_ends_after_its_time', [(BS, 'state.unlock.filter(|&until| until > now)', 'state.unlock')]),
    ('unlock-ask-for-the-next-phone', 'bridge/requests', 'the_ask_to_unlock_is_for_the_phone_that_was_paired_then', [(BT, 'if state.phone != phone {\n            state.unlock = None;', 'if false {\n            state.unlock = None;')]),
    ('unlock-ask-after-refusal', 'bridge/requests', 'a_refusal_with_the_vault_and_the_screen_locked_ends_the_ask_to_unlock', [(BT, 'if locked {\n            self.end_unlock(&mut state);', 'if false {\n            self.end_unlock(&mut state);')]),
    ('unlock-not-pushed', 'bridge/push', 'an_ask_to_unlock_sends_the_push_of_a_request_each_time', [(BT, 'self.push(&state, until, false);\n        }\n    }\n\n    fn end_unlock', 'let _ = until;\n        }\n    }\n\n    fn end_unlock')]),
    ('answered-elsewhere-not-pushed', 'bridge/push', 'a_request_that_is_answered_elsewhere_sends_a_quiet_push', [(BT, 'self.push(&state, waiting.until, true);', 'let _ = waiting.until;')]),
    ('ended-push-urgent', 'bridge/push', 'a_request_that_is_answered_elsewhere_sends_a_quiet_push', [(BP, 'if quiet { "NORMAL" } else { "HIGH" }', 'if quiet { "HIGH" } else { "HIGH" }')]),
    ('own-answer-pushed', 'bridge/push', 'what_the_phone_answered_itself_sends_no_second_push', [(BT, 'if !waiting.by_phone {', 'if true {')]),
    ('rejected-answer-counts', 'bridge/push', 'what_the_phone_answered_itself_sends_no_second_push', [(BT, 'waiting.by_phone = false;\n                }\n            }\n            ToBridge::NotInVault', '}\n            }\n            ToBridge::NotInVault')]),
    ('unlocked-and-silent', 'bridge/push', 'an_unlock_that_leaves_nothing_for_the_phone_sends_a_quiet_push', [(BT, 'self.push(state, until, true);', 'let _ = until;')]),
    ('unlocked-pushes-twice', 'bridge/push', 'an_unlock_that_leaves_nothing_for_the_phone_sends_a_quiet_push', [(BT, '&& state.requests.is_empty()', '&& !state.requests.is_empty() | true')]),
    ('unpaired-requests-stay', 'bridge/connection', 'the_next_phone_does_not_see_what_waited_for_the_last', [(BT, 'state.requests.clear();', '')]),
    # pushes and Tailscale
    ('newer-token-dropped', 'bridge/push', 'a_token_registered_while_the_old_one_is_reported_gone_stays', [(BT, 'if state.token.as_deref() == Some(token) {\n            state.token = None;', 'if state.token.is_some() || token.is_empty() {\n            state.token = None;')]),
    ('redirect-followed', 'bridge/push', 'a_redirect_is_not_followed', [(BP, '.max_redirects(0)', '.max_redirects(5)')]),
    ('any-token-taken', 'bridge/push', 'a_token_that_cannot_be_one_is_not_taken', [(BP, 'if env.is_some() || !plausible_token(token) {', 'if env.is_some() {')]),
    ('push-says-more', 'bridge/push', 'a_request_sends_a_push_that_says_only_that_something_waits', [(BP, '"data": {"keygate": "waiting"}', '"data": {"keygate": token}')]),
    ('push-outlives-request', 'bridge/push', 'a_request_sends_a_push_that_says_only_that_something_waits', [(BP, 'format!("{}s", ttl.as_secs())', 'format!("{}s", ttl.as_secs() + 60)')]),
    ('everything-retried', 'bridge/push', 'a_send_is_tried_again_only_on_errors_that_pass', [(BP, '// 429 asks for a minute or more, which is longer than a request waits.\n            (500 | 502 | 503 | 504, _) => Err(Failed::Retry),\n            _ => Err(Failed::Fatal),', '// 429 asks for a minute or more, which is longer than a request waits.\n            (500 | 502 | 503 | 504, _) => Err(Failed::Retry),\n            _ => Err(Failed::Retry),')]),
    ('access-token-kept', 'bridge/push', 'an_access_token_that_is_not_taken_is_replaced', [(BP, 'self.access = None;\n                Err', 'Err')]),
    ('gone-token-kept', 'bridge/push', 'a_token_that_fcm_reports_as_gone_is_dropped', [(BP, 'shared.forget(&token);', '')]),
    ('refusal-pushes-unlimited', 'bridge/push', 'a_refusal_for_the_vault_sends_the_same_push_once_in_a_while', [(BT, 'now >= at + REFUSAL_GAP', 'now >= at')]),
    ('token-of-another-pairing', 'bridge/push', 'the_token_is_kept_for_this_pairing_only', [(BT, '.filter(|_| of == pairing)', '.filter(|_| !of.is_empty() || of == pairing)')]),
    ('tls-taken-off', 'bridge/tailscale', 'a_tcp_forward_to_this_port_counts_and_nothing_else_does', [(BN, ' && handler["TerminateTLS"].as_str().unwrap_or_default().is_empty()', '')]),
    ('any-address', 'bridge/tailscale', 'only_a_tailnet_address_is_taken', [(BN, '(first == 100 && second & 0xc0 == 64)', '(first == 100 || second & 0xc0 == 64)')]),
    # the formats
    ('trailing-bytes-read', 'wire/ipc', 'every_truncation_and_extension_is_refused', [(WI, 'if self.0.is_empty() { Ok(message) } else { Err(WireError::Format) }', 'Ok(message)')]),
    ('any-phone-version', 'wire/phone', 'every_truncation_unknown_version_field_or_type_is_refused', [(WP, 'Some(version) if version.as_u64() == Some(VERSION) => {}', 'Some(_) => {}')]),
    ('fingerprint-not-signed', 'wire/phone', 'the_signed_bytes_are_as_documented', [(WP, '[CONNECT_DOMAIN, challenge, pairing, fingerprint].concat()', 'let _ = fingerprint;\n    [CONNECT_DOMAIN, challenge, pairing].concat()')]),
    # the window
    ('closing-qr-keeps-pairing', 'forms', 'the_qr_code_shows_as_the_bridge_reports_and_closing_it_ends_the_pairing', [(O, 'Cancel::StopPairing\n', 'Cancel::Closed\n')]),
    ('command-not-given', 'text', 'the_qr_page_says_what_is_missing_and_gives_the_one_command_to_run', [(X, 'Some(command()))', 'None)')]),
    ('ended-form-blocks-pairing', 'forms', 'a_new_pairing_starts_unless_a_form_is_still_in_use', [(O, 'self.sheet.as_ref().is_none_or(Sheet::over)', 'self.sheet.is_none()')]),
    ('pairing-over-a-form', 'forms', 'a_new_pairing_starts_unless_a_form_is_still_in_use', [(O, 'self.sheet.as_ref().is_none_or(Sheet::over)', 'true')]),
    ('dead-code-stays', 'phone', 'a_phone_with_unusable_keys_uses_up_the_code_and_the_window_says_so', [(P, 'self.offer_phone(attempt, now + PAIR_WAIT);\n        self.desktop.scan(None);', 'self.offer_phone(attempt, now + PAIR_WAIT);')]),
    ('cancel-does-not-refuse', 'forms', 'a_pairing_that_is_not_confirmed_is_refused', [(O, 'Cancel::Refuse(offer)\n', 'let _ = offer;\n                Cancel::Closed\n')]),
    # one vault, locked or unlocked
    ('version-1-not-read', 'vault', 'a_version_1_file_is_still_read_with_its_phone', [(V, 'version != VERSION && version != PHONE_ALWAYS', 'version != VERSION')]),
    ('version-1-kept', 'phone', 'a_version_1_vault_is_written_as_version_2_at_the_next_unlock_and_no_key_file_changes', [(P, 'job.old.as_ref().is_some_and(|old| !old.outdated())', 'job.old.is_some()')]),
    ('any-presence-byte', 'vault', 'a_vault_without_a_phone_comes_back_and_no_byte_of_it_can_be_changed', [(V, '[0] => None,', '[0] | [2..=255] => None,')]),
    ('time-not-checked', 'vault', 'the_remembered_time_is_20_unless_the_file_says_one_of_the_others', [(F, 'f.take(8)', 'f.take(2)')]),
    ('emptied-file-damaged', 'vault', 'an_emptied_file_is_no_vault_and_a_damaged_one_is_refused', [(F, 'if bytes.is_empty() {', 'if false {')]),
    ('time-not-saved', 'phone', 'the_picked_time_is_how_long_it_stays_unlocked_and_is_remembered', [(P, 'files::save_time(&self.dir, job.time)', 'Ok::<(), std::io::Error>(())')]),
    ('time-not-read', 'phone', 'the_picked_time_is_how_long_it_stays_unlocked_and_is_remembered', [(B, 'let time = files::load_time(&dir);', 'let time = VaultTime::Hours20;')]),
    ('picked-time-ignored', 'phone', 'the_picked_time_is_how_long_it_stays_unlocked_and_is_remembered', [(P, 'time: job.time });', 'time: VaultTime::Hours20 });')]),
    ('planted-phone-sealed', 'phone', 'a_phone_known_from_a_file_that_is_gone_is_not_written_into_a_new_one', [(P, 'None if self.phone.is_some() => return', 'None if false => return')]),
    ('pairing-on-locked-vault', 'phone', 'pairing_needs_the_unlocked_vault', [(P, 'self.machine.vault().is_some() && !self.suspended', '!self.suspended')]),
    ('offer-outlives-vault', 'phone', 'nothing_is_written_unless_the_user_confirms_in_time', [(P, 'self.desktop.locked() || self.machine.vault().is_none()', 'self.desktop.locked()')]),
    ('key-job-on-locked-vault', 'phone', 'keys_cannot_be_changed_while_the_vault_is_locked', [(K, '() if needs_vault && !self.machine.can_manage()', '() if false && needs_vault')]),
    ('unpair-needs-vault', 'phone', 'removing_the_phone_also_works_on_a_locked_vault_which_stays_locked', [(K, 'Step::Vault(_) | Step::Unpair { .. })', 'Step::Vault(_))')]),
    ('set-key-after-lock', 'phone', 'the_vault_cannot_lock_between_the_check_and_the_change_of_a_key', [(K, 'self.event_at(now, Event::SetKey', 'self.event(Event::SetKey')]),
    ('lock-now-silent-to-phone', 'phone', 'lock_now_ends_the_vault_and_the_windows_and_leaves_rows_on_the_pc', [(P, 'if !self.quitting {', 'if !self.quiet {')]),
    ('quit-asks-unlock', 'phone', 'a_quit_or_clock_fault_forgets_every_key', [(P, 'if !self.quitting {', 'if true {')]),
    ('refused-locked-not-told', 'phone', 'a_request_while_the_vault_and_the_screen_are_locked_is_refused_and_both_are_told', [(P, 'self.tell_refused(key, true);', 'let _ = key;')]),
    ('unlock-not-asked', 'phone', 'a_request_while_the_vault_is_locked_waits_to_be_unlocked_and_unlocking_approves_nothing', [(B, 'Action::AskUnlock => self.ask_unlock(),', 'Action::AskUnlock => {}')]),
    ('ask-unlock-not-sent', 'bridge', 'a_request_that_waits_for_the_vault_asks_the_phone_to_unlock', [(A, 'state.unlock = true;\n            state.push(ToBridge::AskUnlock);', 'state.unlock = true;')]),
    ('unlock-over-not-said', 'phone', 'the_phone_hears_when_nothing_waits_for_the_unlock_any_more', [(P, 'self.link.unlock_over();', '')]),
    ('unlock-over-too-soon', 'phone', 'the_phone_hears_when_nothing_waits_for_the_unlock_any_more', [(P, 'self.machine.rows().next().is_none())', 'true)')]),
    ('unlock-over-repeated', 'phone', 'the_phone_hears_when_nothing_waits_for_the_unlock_any_more', [(P, 'self.unlock_asked = false;', '')]),
    ('unlock-over-after-unlock', 'phone', 'the_phone_hears_when_nothing_waits_for_the_unlock_any_more', [(P, '(!locked || self.machine', '(self.machine'), (P, 'if locked {\n                self.link', 'if true {\n                self.link')]),
    ('unlock-not-asked-again', 'bridge', 'a_bridge_that_is_started_again_hears_whether_something_waits_for_the_unlock', [(A, 'if self.unlock {', 'if false {')]),
    ('unlock-asked-again-when-over', 'bridge', 'a_bridge_that_is_started_again_hears_whether_something_waits_for_the_unlock', [(A, 'state.unlock = false;', '')]),
    ('unlock-asked-again-when-open', 'bridge', 'a_bridge_started_after_the_unlock_is_not_asked_for_it', [(A, 'state.unlock &= until.is_none();', '')]),
    ('unlock-over-ignored', 'bridge/requests', 'a_request_that_is_denied_at_the_locked_pc_ends_the_ask_to_unlock', [(BT, 'ToBridge::UnlockOver => self.end_unlock(&mut self.state()),', 'ToBridge::UnlockOver => {}')]),
    ('hello-left-open', 'phone', 'the_phones_approval_closes_the_prompt_of_that_row_and_a_touch_that_comes_anyway_signs_nothing', [(B, 'self.cancel_hello();\n                    }\n                }\n                Action::AskUnlock', '}\n                }\n                Action::AskUnlock')]),
    ('row-left-on-locked-screen', 'phone', 'unlocking_the_screen_brings_the_phones_rows_to_the_pc_and_locking_takes_them_off', [(B, 'Action::HideRow(id) => self.desktop.close_row(id),', 'Action::HideRow(_) => {}')]),
    ('row-left-on-phone', 'phone', 'lock_now_ends_the_vault_and_the_windows_and_leaves_rows_on_the_pc', [(B, 'Action::WithdrawRow(id) => self.close_on_phone(id, false),', 'Action::WithdrawRow(_) => {}')]),
    ('locked-row-approvable', 'waiting', 'while_the_vault_is_locked_rows_can_only_be_denied', [(W, 'self.large(id, now).filter(|_| !self.blocked() && !self.locked)', 'self.large(id, now).filter(|_| !self.blocked())')]),
    ('locked-ticked-approved', 'waiting', 'while_the_vault_is_locked_rows_can_only_be_denied', [(W, 'self.blocked() || self.locked || self.layout()', 'self.blocked() || self.layout()'), (W, 'self.list(now).filter(|_| !self.blocked() && !self.locked)?', 'self.list(now).filter(|_| !self.blocked())?')]),
    ('unlock-click-approves', 'waiting', 'unlocking_does_not_turn_a_click_into_an_approval', [(W, 'self.locked = locked;\n        self.moved = Some(now);', 'self.locked = locked;')]),
    ('locked-shows-keys', 'waiting', 'the_locked_main_window_is_only_the_locked_page', [(MW, 'match self.locked {\n            true => &[Page::Locked', 'match false {\n            true => &[Page::Locked')]),
    ('locked-shows-history', 'waiting', 'the_locked_main_window_is_only_the_locked_page', [(MW, 'true => &[Page::Locked],', 'true => &[Page::Locked, Page::History],')]),
    ('row-listed-twice', 'waiting', 'a_row_that_is_said_twice_is_listed_once', [(W, 'if self.item(view.id).is_some() {', 'if false {')]),
    ('locked-form-stays', 'forms', 'a_locked_vault_closes_the_forms_about_keys_and_pairing_and_opens_none', [(O, 'if locked && self.sheet', 'if false && self.sheet')]),
    ('locked-form-opens', 'forms', 'a_locked_vault_closes_the_forms_about_keys_and_pairing_and_opens_none', [(O, ' || self.locked && !matches!(open, Open::Unpair { .. })', '')]),
    ('lock-closes-unpair', 'forms', 'a_locked_vault_closes_the_forms_about_keys_and_pairing_and_opens_none', [(O, 'matches!(self.kind, Kind::Unpair | Kind::Result)', 'matches!(self.kind, Kind::Result)')]),
    # what the prompt and the main window decide
    ('prompt-unlock-not-deaf', 'waiting', 'the_prompts_unlock_button_waits_like_the_others', [(W, 'self.locked && !self.deaf(now) && !self.blocked()', 'self.locked && !self.blocked()')]),
    ('new-row-moves-nothing', 'waiting', 'every_row_that_appears_makes_all_buttons_deaf', [(W, '        self.moved = Some(now);\n        self.main.shifted(now);\n        let ticked', '        self.main.shifted(now);\n        let ticked')]),
    ('open-row-not-deaf', 'waiting', 'the_list_ignores_everything_for_500_ms_too', [(W, 'if self.list(now).is_some() && self.item(id).is_some() {', 'if self.item(id).is_some() {')]),
    ('opened-row-not-deaf', 'waiting', 'a_change_of_layout_is_deaf_for_a_moment', [(W, 'self.picked = Some(id);\n            self.moved = Some(now);', 'self.picked = Some(id);')]),
    ('back-not-deaf', 'waiting', 'a_change_of_layout_is_deaf_for_a_moment', [(W, '!self.deaf(now) && self.picked.take().is_some()', 'self.picked.take().is_some()')]),
    ('row-not-shown-acted-on', 'waiting', 'large_has_all_buttons_and_the_list_has_none_per_row', [(W, 'shown && !self.deaf(now)', '!self.deaf(now)')]),
    ('list-button-on-a-large-row', 'waiting', 'large_has_all_buttons_and_the_list_has_none_per_row', [(W, '(!self.deaf(now) && self.layout() == Layout::List)', '(!self.deaf(now))')]),
    ('unticked-allowed', 'waiting', 'a_row_that_was_just_unticked_is_not_allowed_whatever_the_button_still_says', [(W, '|r: &&Item| r.ticked && self.offered', '|r: &&Item| self.offered')]),
    ('opened-row-remembered', 'waiting', 'a_row_that_was_opened_does_not_come_back_large_after_it_was_the_only_one', [(W, 'if self.picked == Some(id) || self.rows.len() < 2 {', 'if self.picked == Some(id) {')]),
    ('unlock-main-not-deaf', 'waiting', 'the_main_windows_buttons_wait_like_the_others', [(MW, 'self.locked = locked;\n        self.moved = Some(now);', 'self.locked = locked;')]),
    ('x-not-deaf', 'waiting', 'everything_is_ignored_for_500_ms_after_the_prompt_appears', [(W, 'if self.deaf(now) {\n            return None;\n        }\n        let rows = self.rows.drain', 'if false {\n            return None;\n        }\n        let rows = self.rows.drain')]),
    ('listed-deny-while-unlocked', 'waiting', 'a_waiting_row_is_denied_from_the_locked_main_window_after_500_ms', [(W, 'if !self.locked || self.main.deaf(now) {', 'if self.main.deaf(now) {')]),
    ('listed-deny-not-deaf', 'waiting', 'a_waiting_row_is_denied_from_the_locked_main_window_after_500_ms', [(W, 'if !self.locked || self.main.deaf(now) {', 'if !self.locked {')]),
    ('lock-now-not-deaf', 'waiting', 'the_main_windows_buttons_wait_like_the_others', [(W, '        !self.main.deaf(now)\n    }', '        true\n    }')]),
    ('page-change-not-deaf', 'waiting', 'the_main_windows_buttons_wait_like_the_others', [(MW, 'self.page = page;\n            self.moved = Some(now);', 'self.page = page;')]),
    ('request-opens-main-window', 'waiting', 'a_request_leaves_the_main_window_where_it_is', [(W, 'self.main.shifted(now);\n        let ticked', 'self.main.open(now);\n        let ticked')]),
    ('log-words-as-they-are', 'text', 'history_says_in_words_what_the_log_recorded', [(X, '"denied from the phone" => "Denied on the phone",', '"denied from the phone" => "Denied",')]),
    ('time-offered-with-warning', 'text', 'warnings', [(X, 'view.window.filter(|_| warning.is_none())', 'view.window')]),
]

only = os.environ.get('ONLY', '').split()
BUGS = [b for b in BUGS if not only or b[0] in only]

def copy(dst):
    os.makedirs(dst, exist_ok=True)
    for f in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy(os.path.join(root, f), dst)
    shutil.copytree(os.path.join(root, 'crates'), os.path.join(dst, 'crates'), dirs_exist_ok=True)

def place(test):
    package, _, name = test.rpartition('/')
    if not package:
        # keygate-host's own, `bridge` among them.
        return 'keygate-host', name
    return 'keygate-' + package, name

def cargo(tree, package, tests):
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(tree, 'target'))
    args = [a for t in tests for a in ('--test', t)]
    return subprocess.run(['cargo', 'test', '-q', '--locked', '-p', package, '-j', str(max(1, 6 // jobs)), *args],
                          cwd=tree, env=env, capture_output=True, text=True)

trees = queue.Queue()
for i in range(jobs):
    tree = os.path.join(work, f'tree{i}')
    copy(tree)
    trees.put(tree)

# Build once, check the unchanged copy passes, then clone the build.
first = os.path.join(work, 'tree0')
for package in sorted({place(b[1])[0] for b in BUGS}):
    base = cargo(first, package, sorted({place(b[1])[1] for b in BUGS if place(b[1])[0] == package}))
    if base.returncode:
        sys.exit('the unchanged code fails:\n' + base.stdout[-3000:] + base.stderr[-3000:])
for i in range(1, jobs):
    shutil.copytree(os.path.join(first, 'target'), os.path.join(work, f'tree{i}', 'target'))

def one(bug):
    name, test, want, edits = bug
    tree = trees.get()
    try:
        copy(tree)
        for path, find, replace in edits:
            p = os.path.join(tree, path)
            src = open(p, encoding='utf-8').read()
            if src.count(find) != 1:
                return False, f'FAIL {name}: text to change is not there exactly once: {find!r}'
            open(p, 'w', encoding='utf-8').write(src.replace(find, replace))
        package, file = place(test)
        run = cargo(tree, package, [file])
        out = run.stdout + run.stderr
        if run.returncode and f'---- {want} ' in out and 'could not compile' not in out:
            return True, f'PASS {name}: {want}'
        return False, f'FAIL {name}: wanted {want} to fail\n{out[-2000:]}'
    finally:
        # restore, with a new timestamp so that cargo rebuilds
        for path, _, _ in edits:
            shutil.copyfile(os.path.join(root, path), os.path.join(tree, path))
        trees.put(tree)

with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
    results = list(pool.map(one, BUGS))
for _, line in results:
    print(line)
bad = sum(not ok for ok, _ in results)
print(f'{len(BUGS) - bad} of {len(BUGS)} bugs caught')
sys.exit(1 if bad else 0)
PY
