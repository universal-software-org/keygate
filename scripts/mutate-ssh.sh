#!/usr/bin/env bash
# Takes one check at a time out of a COPY of keygate-ssh and shows that the named test then fails. The tree is never
# changed. The copies sit in .work/m, a short path, because a socket path has about 100 bytes.
#   bash scripts/mutate-ssh.sh          JOBS=3 sets how many run at once.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
mkdir -p .work/tmp .work/m
export ROOT TMPDIR="$ROOT/.work/tmp" RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=
export CARGO_INCREMENTAL=1  # each bug changes a line or two
trap 'rm -rf "$ROOT/.work/m"' EXIT
JOBS="${JOBS:-3}"

python3 -I - "$JOBS" <<'PY'
import concurrent.futures, os, queue, shutil, subprocess, sys

root, jobs = os.environ['ROOT'], int(sys.argv[1])
work = os.path.join(root, '.work/m')
src = 'crates/keygate-ssh/src/'

# name, test that must fail, file, find, replace
BUGS = [
    ('any-user', 'who_is_admitted', 'helper', 'if uid != sys::uid() {', 'if false {'),
    ('any-process', 'only_processes_of_the_session_are_served', 'helper',
     'if found != Some((self.leader.pid, self.leader.start)) {', 'if false {'),
    ('leader-start-ignored', 'who_is_admitted', 'helper',
     'if found != Some((self.leader.pid, self.leader.start)) {', 'if found.map(|f| f.0) != Some(self.leader.pid) {'),
    ('any-thread', 'a_thread_cannot_use_another_threads_helper', 'helper',
     '.or_else(|| session::thread_of(self.leader.pid)) != self.thread {', '.or_else(|| self.thread.clone()) == Some("x".into()) {'),
    ('ended-caller-admitted', 'who_is_admitted', 'helper', 'Some(Ok([false])) | None => Ok(()),', 'Some(Ok(_)) | None => Ok(()),'),
    ('helper-for-a-reused-pid', 'a_helper_does_not_start_for_a_leader_that_is_not_there', 'helper',
     '.filter(|s| s.start == start)?', '.filter(|_| start > 0)?'),
    ('dumpable', 'the_helper_cannot_be_read', 'sys', 'check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0).into())?;', ''),
    ('core-dumps', 'the_helper_cannot_be_read', 'sys', 'check(libc::setrlimit(libc::RLIMIT_CORE, &none).into())?;', 'let _ = none;'),
    ('key-not-locked', 'the_helper_cannot_be_read', 'helper', 'sys::lock_memory(&*key);', ''),
    ('keeps-descriptors', 'the_helper_keeps_nothing_of_the_callers_open', 'helper', 'sys::close_inherited().ok()?;', ''),
    ('keeps-stderr', 'the_helper_keeps_nothing_of_the_callers_open', 'client', '.stderr(Stdio::null())', '.stderr(Stdio::inherit())'),
    ('stays-attached', 'the_helper_keeps_nothing_of_the_callers_open', 'helper', 'sys::detach().ok()?;', ''),
    ('outlives-leader', 'the_helper_leaves_with_its_leader_and_takes_its_files', 'helper', 'if over {', 'if over && false {'),
    ('many-helpers', 'calls_that_start_at_once_get_one_helper_and_one_key', 'helper', 'file.try_lock().ok()?;', ''),
    ('stale-socket-kept', 'a_killed_helper_is_replaced_and_its_leftovers_swept', 'helper',
     'let _ = fs::remove_file(&socket);\n    let listener', 'let listener'),
    ('no-sweep', 'a_killed_helper_is_replaced_and_its_leftovers_swept', 'helper', '    sweep(&folder);\n', ''),
    ('no-time-limit', 'a_frozen_helper_costs_a_second_and_the_proof', 'wrapper',
     'receive.recv_timeout(LIMIT)', 'receive.recv()'),
    ('any-reply-passed-on', 'a_reply_that_is_no_proof_is_not_passed_on', 'client', 'if shaped { Ok(reply) }', 'if shaped || true { Ok(reply) }'),
    ('open-folder-used', 'the_runtime_folder_must_be_private_and_not_a_link', 'place', '|| found.mode() & 0o077 != 0', ''),
    ('other-owner-used', 'another_users_folder_is_not_private', 'place', '|| found.uid() != sys::uid() ', ''),
    ('linked-folder-used', 'the_runtime_folder_must_be_private_and_not_a_link', 'place',
     'fs::symlink_metadata(path)', 'fs::metadata(path)'),
    ('relative-folder-used', 'the_runtime_folder_must_be_private_and_not_a_link', 'place', '.filter(|p| p.is_absolute())', ''),
    ('no-t3-boundary', 'what_is_above_the_t3_server_is_not_part_of_the_session', 'session',
     'if starts_sessions(&parent) {', 'if false {'),
    ('reused-parent-pid', 'a_parent_younger_than_its_child', 'session', 'if parent.start > last.start {', 'if false {'),
    ('nearest-agent', 'the_topmost_agent_wins', 'session', 'chain.iter().rev().find_map', 'chain.iter().find_map'),
    ('no-terminal-needed', 'a_new_session_without_a_terminal', 'session', '.filter(|_| me.tty != 0)', ''),
    ('leader-not-ancestor', 'a_process_reparented_out_of_a_terminal', 'session',
     'let leads = chain.iter().find(|p| p.pid == me.session).filter(|_| me.tty != 0)?;\n    Some(found(leads,',
     'let leads = stat(me.session).filter(|_| me.tty != 0)?;\n    Some(found(&leads,'),
    ('version-file-unknown', 'claude_started_by_its_version_file', 'session', '.or(version)', '.or(version.filter(|_| false))'),
    ('threads-share-a-key', 'each_thread_of_one_agent', 'place', 'thread.unwrap_or("").bytes()', '"".bytes()'),
    ('users-tag-replaced', 'a_tag_of_the_users_own_is_left_alone', 'wrapper', 'if !tag::given_tag(name, &args[1..]) {', 'if true {'),
    ('runs-itself', 'a_program_folder_that_leads_back_here', 'wrapper', 'if same(&program).is_some_and(', 'if false && same(&program).is_some_and('),
    ('sigpipe-changed', 'signal_settings_are_the_callers', 'sys', 'libc::signal(libc::SIGPIPE, pipe);', 'let _ = pipe;'),
]

def copy(tree):
    os.makedirs(tree, exist_ok=True)
    for f in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy(os.path.join(root, f), tree)
    shutil.copytree(os.path.join(root, 'crates'), os.path.join(tree, 'crates'), dirs_exist_ok=True)

def cargo(tree, args):
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(tree, 'target'))
    command = ['timeout', '250', 'cargo', 'test', '-q', '--locked', '--no-fail-fast', '-p', 'keygate-ssh',
               '-j', str(max(1, 6 // jobs)), *args]
    return subprocess.run(command, cwd=tree, env=env, capture_output=True, text=True, errors='replace')

trees = queue.Queue()
for i in range(jobs):
    tree = os.path.join(work, str(i))
    copy(tree)
    trees.put(tree)

# Check that the unchanged copies pass. Each builds for itself: a cloned build would keep test programs that run the
# wrapper of the copy it came from.
def check(tree):
    base = cargo(tree, [])
    if base.returncode:
        sys.exit('the unchanged code fails:\n' + base.stdout[-3000:] + base.stderr[-3000:])

with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
    list(pool.map(check, [os.path.join(work, str(i)) for i in range(jobs)]))

def one(bug):
    name, test, file, find, replace = bug
    path = f'{src}{file}.rs'
    tree = trees.get()
    try:
        target = os.path.join(tree, path)
        code = open(os.path.join(root, path), encoding='utf-8').read()
        if code.count(find) != 1:
            return False, f'FAIL {name}: text to change is not there exactly once: {find!r}'
        open(target, 'w', encoding='utf-8').write(code.replace(find, replace))
        run = cargo(tree, [test])
        out = run.stdout + run.stderr
        if run.returncode and 'could not compile' not in out and test in out and 'panicked' in out:
            return True, f'PASS {name}: {test} fails'
        return False, f'FAIL {name}: wanted {test} to fail\n{out[-2000:]}'
    finally:
        # restore, with a new timestamp so that cargo rebuilds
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
