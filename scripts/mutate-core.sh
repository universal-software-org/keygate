#!/usr/bin/env bash
# Puts one deliberate bug at a time into a COPY of the code and checks that the right test catches it, so that every rule
# check is known to be able to fail. The tree is never changed.
#   bash scripts/mutate-core.sh          JOBS=3 sets how many run at once.
#                                        ONLY="name name" runs just those.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
mkdir -p .work/tmp; WORK="$(mktemp -d "$ROOT/.work/mutate.XXXXXX")"; export WORK ROOT
trap 'rm -rf "$WORK"' EXIT
export TMPDIR="$ROOT/.work/tmp" RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=
# Each bug changes a line or two: without this every one of them compiles its crate from nothing.
export CARGO_INCREMENTAL=1
JOBS="${JOBS:-3}"

python3 -I - "$JOBS" <<'PY'
import concurrent.futures, os, queue, shutil, subprocess, sys

root, work, jobs = os.environ['ROOT'], os.environ['WORK'], int(sys.argv[1])
M, A = 'crates/keygate-core/src/machine.rs', 'crates/keygate-core/src/agent.rs'
F = 'crates/keygate-core/src/approval.rs'

# pieces of machine.rs that several bugs change
TAKE_PHONE_ROW = '''for pending in self.take_rows(|r| r.id == id) {
            actions.extend([sign(pending, how), Action::CloseRow(id)]);
        }'''
VAULT_GUARD = 'genuine && self.offers(&r.key)'
VAULT_END = '''if self.vault.as_ref().is_some_and(|v| now >= v.until) {
            self.lock_vault(actions);
        }'''
LOCK_NOW = 'Event::LockVault => self.lock_vault(actions),'
VAULT_WINDOWS = '''actions.push(Action::WipeVault);
        self.windows.clear();'''
VAULT_CLICK = '''self.windows.clear();
        self.picked.clear();'''
HELLO_GUARD = '''if self.locked || self.vault.is_none() {
            return;'''
CLICK_GUARD = 'self.locked || self.vault.is_none() || !self.picked.is_empty()'
UNPAIR = '''self.phone = None;
                    self.withdraw_rows(actions, |_| true);
                    self.windows.clear();'''
LOCK_REFUSE = 'self.refuse_unreachable(actions, |r| !r.phone);'
END_REFUSE = 'self.refuse_unreachable(actions, |r| !r.pc);'
ARRIVE = 'let phone = self.phone.is_some() && self.offers(pending.request.key());'
APPROVE = 'let approved = |r: &Row| r.key == *key && picked.contains(&r.id);'
# the row is signed, and stays
def signs_and_stays(how):
    return '''if let Some((p, _)) = self.rows.iter().find(|(p, _)| p.id == id) {
            let r = &p.request;
            actions.push(Action::Sign { id, key: r.key().clone(), data: r.data().to_vec(), flags: r.flags(), how: ''' + how + ''' });
        }'''
TAKE_APPROVED = '''for pending in self.take_rows(approved) {
            let id = pending.id;
            actions.extend([sign(pending, how), Action::CloseRow(id)]);
        }'''
KEEP_APPROVED = '''let ids: Vec<_> = self.rows().filter(|r| approved(r)).map(|r| r.id).collect();
        for id in ids {
            ''' + signs_and_stays('how') + '''
        }'''

# name, test file, text the failure must contain (a|b: either), [(source file, find, replace)]. A bug that is to be caught by a rule
# runs with only the rules checked.
RULES = 'rules'
BUGS = [
    ('signs-rows-not-ticked', RULES, 'rule 1', [(M, APPROVE, 'let approved = |r: &Row| r.key == *key && !picked.is_empty();')]),
    ('one-touch-signs-all-keys', RULES, 'rule 1', [(M, APPROVE, 'let _ = key;\n        let approved = |r: &Row| picked.contains(&r.id);')]),
    ('new-row-joins-the-click', RULES, 'rule 1', [(M, 'self.rows.push((pending, row));', 'if !self.picked.is_empty() { self.picked.insert(row.id); }\n        self.rows.push((pending, row));')]),
    ('cancel-keeps-the-click', RULES, 'rule 1', [(M, '''refuse_rows(actions, |r| r.key == key && picked.contains(&r.id));
                    self.picked.clear();''', 'refuse_rows(actions, |r| r.key == key && picked.contains(&r.id));')]),
    ('second-click-adds-rows', RULES, 'rule 1', [(M, '|| !self.picked.is_empty() ||', '||'), (M, 'self.picked = picked;', 'self.picked.extend(picked);')]),
    ('denied-row-is-signed', RULES, 'rule 1', [(M, 'Event::Deny(ids) => self.refuse_rows(actions, |r| ids.contains(&r.id)),', 'Event::Deny(ids) => actions.extend(ids.into_iter().map(Action::Refuse)),')]),
    ('signs-other-bytes', RULES, 'rule 1', [(M, 'data: r.data().to_vec()', 'data: r.data()[1..].to_vec()')]),
    ('approved-row-stays', RULES, 'rule 1', [(M, TAKE_APPROVED, KEEP_APPROVED)]),
    ('ignores-session', RULES, 'rule 2', [(M, '*session == w.session', 'session.as_bytes() != &[0; 32]')]),
    ('shares-every-key', RULES, 'rule 2', [(M, 'policy.shared ||', 'true ||')]),
    ('ignores-key', RULES, 'rule 2', [(M, '&& w.key == *r.key()', '')]),
    ('ignores-server', RULES, 'rule 2', [(M, '&& Some(&w.host) == r.server()', '')]),
    ('ignores-expiry', RULES, 'rule 2', [(M, '&& self.now < w.until', ''), (M, 'self.windows.retain(|w| now < w.until);', '')]),
    ('end-all-keeps-windows', RULES, 'rule 2', [(M, 'Event::EndAll => self.windows.clear(),', 'Event::EndAll => {}')]),
    ('lock-setting-ignored', RULES, 'rule 2', [(M, '!k.end_on_lock', 'k.end_on_lock || true')]),
    ('vault-lock-keeps-windows', RULES, 'rule 2', [(M, VAULT_WINDOWS, 'actions.push(Action::WipeVault);')]),
    ('removed-phone-keeps-windows', RULES, 'rule 2', [(M, UNPAIR, UNPAIR.replace('self.windows.clear();', ''))]),
    ('key-never-dropped', RULES, 'rule 2', [(M, 'actions.extend(before.difference(&after).cloned().map(Action::DropKey));', 'let _ = (before, after);')]),
    ('window-too-long', RULES, 'rule 3', [(M, 'self.now.saturating_add(time.duration()) });', 'self.now.saturating_add(time.duration() + Duration::from_millis(1)) });')]),
    ('key-time-instead-of-picked', RULES, 'rule 3', [(M, 'if let Some(time) = self.picked_window\n', 'if let Some(time) = self.picked_window.and(row.as_ref().and_then(|r| r.offer_window))\n')]),
    ('use-extends-window', RULES, 'rule 3', [(M, 'actions.push(sign(pending, Approval::Window));',
        'let n = self.now;\n            self.windows.iter_mut().for_each(|w| w.until = n + Duration::from_secs(3600));\n            actions.push(sign(pending, Approval::Window));')]),
    ('window-for-unpinned-server', RULES, 'rule 4', [(M, 'let trusted = pinned &&', 'let trusted = server.is_some() &&')]),
    ('forwarded-signed', RULES, 'rule 5', [(A, 'if self.forwarded { None } else { self.login(key, data) }', 'self.login(key, data)')]),
    ('non-login-queued', RULES, 'rule 5', [(M, '!request.is_login() ||', '')]),
    ('session-id-unchecked', RULES, 'rule 5', [(A, 'session_id == bound && ', '')]),
    ('proof-replay', RULES, 'rule 6', [(M, '|| self.seen.contains_key(&id) ', '')]),
    ('clock-set-back-revives-proof', RULES, 'rule 6', [(M, '&& proof.last_valid() > self.floor', '')]),
    ('rows-survive-lock', RULES, 'rule 7', [(M, 'row.pc = false;\n                        actions.push(Action::HideRow(row.id));', 'let _ = row;')]),
    ('row-while-locked', RULES, 'rule 7', [(M, 'let pc = !self.locked;', 'let pc = true;')]),
    ('unlocked-screen-misses-rows', RULES, 'rule 7', [(M, 'row.pc = true;\n                        actions.push(Action::ShowRow(row.clone()));', 'let _ = row;')]),
    ('ticked-rows-open-windows', RULES, 'rule 8', [(M, 'if let Some(time) = self.picked_window\n', 'if let Some(time) = self.picked_window.or(Some(WindowTime::Hour))\n')]),
    ('window-for-several-rows', RULES, 'rule 1', [(M, 'ids.len() == 1 && ', '')]),
    ('late-hello-signs', RULES, 'rule 9', [(M, 'self.refuse_rows(actions, |r| now >= r.until);', 'let picked = self.picked.clone();\n        self.refuse_rows(actions, |r| now >= r.until && !picked.contains(&r.id));')]),
    ('row-waits-too-long', RULES, 'rule 9', [(M, 'self.now.saturating_add(ROW_TIMEOUT)', 'self.now.saturating_add(ROW_TIMEOUT + Duration::from_millis(1))')]),
    ('unlock-gives-rows-more-time', RULES, 'rule 9', [(M, 'row.phone = true;\n', 'row.phone = true;\n                row.until = self.now.saturating_add(ROW_TIMEOUT);\n')]),
    ('removal-keeps-windows', RULES, 'rule 2 (windowBacked): a window the user never opened|rule 10', [(M, 'self.windows.retain(|w| w.key != key);', '')]),
    ('change-keeps-rows', RULES, 'rule 10', [(M, 'self.refuse_rows(actions, |r| r.key == key);', '')]),
    ('change-keeps-queue', RULES, 'rule 10', [(M, 'actions.extend(self.queue.iter().filter(|p| mine(p)).map(|p| Action::Refuse(p.id)));\n        self.queue.retain(|p| !mine(p));', 'let _ = mine;')]),
    ('managing-signs', RULES, 'rule 10', [(M, 'self.refuse_rows(actions, |r| r.key == key);', 'for p in self.take_rows(|r| r.key == key) {\n            actions.push(sign(p, Approval::Once));\n        }')]),
    ('removed-key-stays', RULES, 'rule 10', [(M, 'None => self.keys.remove(&key),', 'None => None,')]),
    ('change-keeps-vault-key', RULES, 'rule 10', [(M, 'is_some_and(|v| v.keys.remove(&key))', 'is_some_and(|v| v.keys.contains(&key) && false)')]),
    ('cancelled-request-stays', RULES, 'rule 1', [(M, 'self.queue.remove(at);', '')]),
    ('backwards-clock-accepted', RULES, 'time went backwards', [(M, 'if now < self.now {', 'if false {')]),
    # the vault
    ('vault-end-noticed-late', RULES, 'rule 11', [(M, VAULT_END, ''), (M, 'let answered = step(self, &mut actions);', 'let answered = step(self, &mut actions);\n        ' + VAULT_END.replace('now >=', 'self.now >=').replace('self.lock_vault(actions)', 'self.lock_vault(&mut actions)'))]),
    # the click stays, and so does the last look at the vault before signing
    ('vault-lock-keeps-click', RULES, 'rule 12', [(M, VAULT_CLICK, 'self.windows.clear();'), (M, HELLO_GUARD, 'if self.locked {\n            return;')]),
    ('click-while-vault-locked', RULES, 'rule 12', [(M, CLICK_GUARD, 'self.locked || !self.picked.is_empty()'), (M, HELLO_GUARD, 'if self.locked {\n            return;')]),
    ('window-signs-while-locked', RULES, 'rule 2', [(M, VAULT_WINDOWS, 'actions.push(Action::WipeVault);'), (M, 'if self.vault.is_none() {\n            return false;', 'if false {\n            return false;')]),
    # the row stays on the phone, and so does the last look at the vault before signing
    ('phone-while-vault-locked', RULES, 'rule 12', [(M, END_REFUSE, ''), (M, 'self.withdraw_rows(actions, |_| true);\n        if', 'if'), (M, VAULT_GUARD, 'genuine')]),
    ('vault-open-too-long', RULES, 'rule 12', [(M, 'self.now.saturating_add(time.duration()), keys', 'self.now.saturating_add(time.duration() + Duration::from_millis(1)), keys')]),
    ('vault-longer-than-picked', RULES, 'rule 12', [(M, 'self.now.saturating_add(time.duration()), keys', 'self.now.saturating_add(VaultTime::Hours20.duration()), keys')]),
    ('use-extends-vault', RULES, 'rule 12', [(M, TAKE_PHONE_ROW, 'let n = self.now;\n        self.vault.iter_mut().for_each(|v| v.until = n + VaultTime::Hours20.duration());\n        ' + TAKE_PHONE_ROW)]),
    ('lock-now-ignored', RULES, 'rule 12', [(M, LOCK_NOW, 'Event::LockVault => {}')]),
    ('vault-end-ignored', RULES, 'rule 12', [(M, VAULT_END, '')]),
    ('wipe-not-told', RULES, 'rule 12', [(M, VAULT_WINDOWS, 'self.windows.clear();')]),
    ('unlock-with-the-screen-locked', RULES, 'rule 12', [(M, '!self.failed && !self.locked && self.picked.is_empty()', '!self.failed && self.picked.is_empty()')]),
    # approval from the phone
    ('phone-key-unchecked', RULES, 'rule 1', [(M, 'p.key == *approval.key()', 'p.key == p.key')]),
    ('phone-request-unchecked', RULES, 'rule 1', [(M, '&& self.phone_request(id).is_some_and(|r| r.signed_bytes(approval.choice()) == approval.signed());', '&& self.phone_request(id).is_some();')]),
    ('phone-row-stays', RULES, 'rule 1', [(M, TAKE_PHONE_ROW, signs_and_stays('how'))]),
    ('vault-alone-signs', RULES, 'rule 1', [(M, 'let server = pending.request.server();', 'if phone {\n            actions.push(sign(pending, Approval::PhoneOnce));\n            return;\n        }\n        let server = pending.request.server();')]),
    ('unlocking-signs', RULES, 'rule 1', [(M, 'keys.retain(|k| self.keys.contains_key(k));', 'keys.retain(|k| self.keys.contains_key(k));\n        for p in self.take_rows(|_| true) {\n            actions.push(sign(p, Approval::Once));\n        }')]),
    ('phone-choice-not-signed', RULES, 'rule 3', [(F, 'let seconds = choice.map_or(0, |time| time.duration().as_secs() as u32);', 'let seconds = u32::from(choice.is_some());')]),
    ('phone-window-too-long', RULES, 'rule 3', [(M, 'self.open_window(row, time) => Approval::PhoneNewWindow', 'self.open_window(row, WindowTime::Hours20) => Approval::PhoneNewWindow')]),
    ('phone-window-for-untrusted', RULES, 'rule 4', [(M, 'row.offer_window.filter(|_| !ended)', 'Some(WindowTime::Hour).filter(|_| !ended)'), (M, '(row.offer_window, row.session, row.server)', '(Some(time), row.session, row.server)')]),
    ('phone-once-opens-window', RULES, 'rule 8', [(M, 'None => Approval::PhoneOnce,', 'None if self.open_window(row.clone(), WindowTime::Hour) => Approval::PhoneNewWindow,\n            None => Approval::PhoneOnce,')]),
    ('phone-window-despite-lock-setting', RULES, 'rule 7', [(M, 'row.offer_window.filter(|_| !ended)', 'row.offer_window.filter(|_| true || !ended)')]),
    ('removed-phone-still-asked', RULES, 'rule 13', [(M, 'self.phone = None;\n', '')]),
    ('removed-phone-keeps-rows', RULES, 'rule 13', [(M, UNPAIR, UNPAIR.replace('self.withdraw_rows(actions, |_| true);', ''))]),
    # a row that waits can be answered somewhere
    ('unseen-row-after-lock', RULES, 'rule 14', [(M, LOCK_REFUSE, '')]),
    ('unseen-row-after-vault-end', RULES, 'rule 14', [(M, END_REFUSE, '')]),
    ('unseen-new-row', RULES, 'rule 14', [(M, 'let seen = pc || phone;', 'let seen = true;')]),
    # what the caller is told, and where rows are: the rule checker, with everything checked
    ('new-row-not-on-the-phone', RULES, 'model:', [(M, ARRIVE, 'let phone = self.phone.is_some() && self.offers(pending.request.key()) && !pc;')]),
    ('unlock-not-on-the-phone', RULES, 'model:', [(M, 'if self.phone.is_some() {\n            for', 'if false {\n            for')]),
    ('refresh-keeps-the-old-end', RULES, 'model: the vault|rule 12 (vaultBounded): open longer', [(M, 'self.vault = Some(Vault { until: self.now.saturating_add(time.duration()), keys });', 'let until = self.vault.as_ref().map_or(self.now.saturating_add(time.duration()), |v| v.until);\n        self.vault = Some(Vault { until, keys });')]),
    ('prompt-not-called-off', RULES, 'caller:', [(M, 'actions.extend(unwanted.cloned().map(Action::CancelHello));', 'let _ = unwanted;')]),
    ('answered-prompt-called-off', 'machine', 'panicked', [(M, 'Some(k) != answered.as_ref()', 'Some(k) != answered.as_ref() || true')]),
    ('unlock-not-asked-for', RULES, 'caller:', [(M, 'if self.vault.is_none() && self.phone.is_some() {\n            actions.push(Action::AskUnlock);', 'if false {\n            actions.push(Action::AskUnlock);')]),
    ('unlock-not-asked-for-after-the-end', RULES, 'caller:', [(M, 'if self.phone.is_some() && !self.rows.is_empty() {', 'if false {')]),
    ('locked-refusal-not-told', RULES, 'caller:', [(M, 'let key = pending.request.key().clone();\n            actions.push(match', 'let key = pending.request.key().clone();\n            let _ = (match')]),
    ('waiting-refusal-not-told', RULES, 'caller:', [(M, 'actions.push(Action::RefusedLocked(pending.request.key().clone()));', '')]),
    ('hidden-row-not-told', RULES, 'rule 7', [(M, 'actions.push(Action::HideRow(row.id));', '')]),
    ('withdrawn-row-not-told', RULES, 'rule 12', [(M, 'actions.push(Action::WithdrawRow(row.id));', '')]),
    # behaviour the model does not have, or that its search does not reach, caught by the examples
    ('managed-during-an-approval', 'machine', 'panicked', [(M, '!self.failed && !self.locked && self.picked.is_empty()', '!self.failed && !self.locked')]),
    ('unlock-after-a-clock-failure', 'machine', 'panicked', [(M, '!self.failed && !self.locked && self.picked.is_empty()', '!self.locked && self.picked.is_empty()')]),
    ('managed-with-the-vault-locked', 'machine', 'panicked', [(M, 'self.can_unlock() && self.vault.is_some()', 'self.can_unlock()')]),
    ('unpair-needs-the-vault', 'machine', 'panicked', [(M, 'if self.can_unlock() && self.phone.is_some() {', 'if self.can_manage() && self.phone.is_some() {')]),
    ('refresh-ends-windows', 'machine', 'panicked', [(M, 'keys.retain(|k| self.keys.contains_key(k));', 'keys.retain(|k| self.keys.contains_key(k));\n        self.windows.clear();')]),
    ('unlock-takes-unknown-keys', 'machine', 'panicked', [(M, 'keys.retain(|k| self.keys.contains_key(k));', '')]),
    # the approval format, caught by its example tests
    ('approval-signature-unchecked', 'approval', 'panicked', [(F, '.find(|signed| key.0.verify(signed, &signature).is_ok())', '.find(|_| true)')]),
    ('old-app-for-shared', 'approval', 'panicked', [(F, '(!self.shared).then(', '(true).then(')]),
    ('approval-without-shared', 'approval', 'panicked', [(F, 'out.push(self.shared.into());', '')]),
    ('approval-without-pairing', 'approval', 'panicked', [(F, 'out.extend(self.pairing);', '')]),
    ('approval-without-nonce', 'approval', 'panicked', [(F, 'out.extend(self.nonce);', '')]),
    ('approval-without-data', 'approval', 'panicked', [(F, 'out.extend(Sha256::digest(self.data));', '')]),
    ('approval-without-server-flag', 'approval', 'panicked', [(F, 'out.push(self.server.is_some().into());', '')]),
    ('approval-without-session', 'approval', 'panicked', [(F, 'out.extend(self.session.iter().flatten());', '')]),
    # the parser and proof checks, caught by their example tests
    ('bind-signature-unchecked', 'agent', 'panicked', [(A, '|| !verify(host, session_id, sig)', '')]),
    ('second-bind-accepted', 'agent', 'panicked', [(A, '!first || ', '')]),
    ('hostbound-host-unchecked', 'agent', 'panicked', [(A, '&& host_inside.is_none_or(|h| h == host.blob())', '')]),
    ('other-key-in-data', 'agent', 'panicked', [(A, '&& key_inside == key;', ';\n        let _ = key_inside;')]),
    ('proof-never-expires', 'proof', 'panicked', [(M.replace('machine', 'proof'), '|| wall > proof.last_valid()', '')]),
]

only = os.environ.get('ONLY', '').split()
BUGS = [b for b in BUGS if not only or b[0] in only]

def copy(dst):
    for f in ('Cargo.toml', 'Cargo.lock'):
        os.makedirs(dst, exist_ok=True)
        shutil.copy(os.path.join(root, f), dst)
    shutil.copytree(os.path.join(root, 'crates'), os.path.join(dst, 'crates'), dirs_exist_ok=True)

def cargo(tree, args, env):
    return subprocess.run(['cargo', 'test', '-q', '--locked', '-p', 'keygate-core', '-j', str(max(1, 6 // jobs)), *args],
                          cwd=tree, env=env, capture_output=True, text=True)

trees = queue.Queue()
for i in range(jobs):
    tree = os.path.join(work, f'tree{i}')
    copy(tree)
    trees.put(tree)

def env(tree, rules_only=False):
    out = dict(os.environ, CARGO_TARGET_DIR=os.path.join(tree, 'target'), KEYGATE_SHRINK='0')
    out.pop('KEYGATE_RULES_ONLY', None)
    if rules_only:
        out['KEYGATE_RULES_ONLY'] = '1'
    return out

# Build the dependencies once, check the unchanged copy passes, then clone the build.
first = os.path.join(work, 'tree0')
base = cargo(first, [], env(first))
if base.returncode:
    sys.exit('the unchanged code fails:\n' + base.stdout[-3000:] + base.stderr[-3000:])
for i in range(1, jobs):
    shutil.copytree(os.path.join(first, 'target'), os.path.join(work, f'tree{i}', 'target'))

# what the rule checker found, which stands before a long list of steps
def said(out):
    return next((l for l in out.splitlines() if 'Test failed: ' in l), '')[:300]

def one(bug):
    name, test, want, edits = bug
    if want.startswith('rule '):
        want += ' ('  # so that rule 1 is not also rules 10 to 13
    tree = trees.get()
    try:
        copy(tree)
        for path, find, replace in edits:
            p = os.path.join(tree, path)
            src = open(p, encoding='utf-8').read()
            if src.count(find) != 1:
                return False, f'FAIL {name}: text to change is not there exactly once: {find!r}'
            open(p, 'w', encoding='utf-8').write(src.replace(find, replace))
        run = cargo(tree, ['--test', test], env(tree, rules_only=want.startswith(('rule ', 'time '))))
        out = run.stdout + run.stderr
        found = next((w for w in want.split('|') if w in out), None)
        if run.returncode and found and 'could not compile' not in out:
            line = next(l for l in out.splitlines() if found in l)
            return True, f'PASS {name}: {line.strip()[:150]}'
        return False, f'FAIL {name}: wanted a failure with {want!r}\n{said(out)}\n{out[-2000:]}'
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
