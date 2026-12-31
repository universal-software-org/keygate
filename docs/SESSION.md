# Sessions and `keygate-ssh`

`keygate-ssh` is the WSL side: one small program, called through symlinks named `ssh.exe`, `scp.exe` and `sftp.exe`. It gets a
session proof (`PROOF.md`) and then becomes the real program in `/mnt/c/Program Files/OpenSSH/`, with `-o Tag=<proof>` before
the caller's arguments. Code: `crates/keygate-ssh`.

## Getting a proof

1. If the arguments already set a `Tag` (`-o Tag=…`, or `ssh -P`), the program is run unchanged.
2. The wrapper finds its **session leader** from `/proc` (below). No leader: no proof.
3. It opens `$XDG_RUNTIME_DIR/keygate/`. Both folders must be real folders of this user, closed to everyone else, and the path
   absolute. There is no fallback to `/tmp`.
4. It connects to `<leader pid>-<leader start time>-<hash of thread>.sock`. If nothing listens there, it starts
   `keygate-ssh helper` and tries again.
5. The helper detaches (own session, cwd `/`, empty environment, stdio on `/dev/null`, every other descriptor closed), forbids
   core dumps and memory reads, takes a lock file so that there is only one per session, makes an Ed25519 key in memory and
   listens.
6. For each connection the helper checks the caller (below), builds the display name and signs one proof. It reads nothing
   from the caller. It answers with the proof, or `!` and a reason.
7. The wrapper passes on only text shaped like a proof, and `exec`s the real program.

All of this has one second. After that, or on any failure, the real program runs without a proof and keygate offers Once only.
Nothing is printed unless `KEYGATE_DEBUG` is set. `KEYGATE_SSH_DIR` (absolute) replaces the folder of the real programs.

The helper exits when its leader exits; dropping the key wipes it. A helper that was killed leaves a socket and lock, which the
next helper removes.

## What a session is

Looking from the caller up its ancestors, and stopping at a T3 server process (`t3 serve`, `t3 __process-launcher`,
`t3 __service-launcher`) or `systemd`:

1. the **topmost agent** process: `claude`, `codex`, `agy`, `gemini` or `opencode`, by process name, program name, a script of
   that name run by `node` or `bun`, or a `claude/versions/…` program path;
2. otherwise the **leader of the terminal session**, if the caller has a controlling terminal and that leader is still the
   caller itself or one of its ancestors;
3. otherwise none: detached, reparented and timer-started processes.

A leader is a pid together with its start time.

**Threads.** A session is also separated by `T3CODE_THREAD_ID`: the caller's, or if it has none, the leader's. On the machine
this was written for (2026-12-24, T3 0.1.17) every thread has its own `claude` or `agy` process under `t3 __process-launcher`,
so the leader alone tells threads apart. The thread is used as well for an agent that serves several threads in one process
(`codex app-server` can). A command can set the variable to anything, which gives it one more session of its own, never
another session's key. If it differs from the thread the leader was started for, the name shows both.

A T3 built-in terminal is a terminal session of its own, not part of the thread's agent session.

**Name.** `claude T3 1c552e3d` (the start of the thread's own UUID, which in a nested id is the last one), or without a
thread the program, terminal and the leader's folder, such as `bash pts/1 keygate`. keygate adds the start of the public key.

## Who the helper serves

The caller as the kernel reports it (`SO_PEERCRED`) must:

- be this user;
- have, by the walk above, this helper's leader — which also means it descends from it;
- belong to this helper's thread;
- still be running after those were read (`SO_PEERPIDFD`, kernel 6.5 or later), so that a reused pid cannot stand in for it.
  Older kernels do not have it and skip this.

## What this protects against

- A command line or label copied from another session: there is nothing to copy but a single-use proof.
- Another agent, terminal or unrelated program of this user asking a session's helper to sign, even knowing the socket path.
- A program that was reparented away, or a timer job, borrowing a session.
- Other programs of this user reading the helper's memory, at any `ptrace_scope`: it is not dumpable.
- The key reaching a disk: it is never written, core dumps are off and the key's memory is locked against swapping (copies the
  signing code makes on the stack are wiped, but not locked).

## What it does not protect against

- **Root in WSL**, which can read the helper's memory, and which any Windows program of the user can get
  (`wsl.exe -u root` needs no password).
- **Code running inside the approved session**: every process below the leader gets proofs, including a test suite, a build
  script or a package's install hook that the agent runs. During an open window it can log in without asking.
- **Making a session run something**: writing into files the agent or shell executes (hooks, build files, shell profiles), or
  asking the agent through T3 or its own control socket.
- **Taking the helper's place.** Any program of this user can start a program of its own on a session's socket before the real
  helper does (or after removing it). The session would then use a key the other program knows, and a window the user opens
  for that session would serve that program too. The wrapper cannot tell, as both run as the same user. The same program
  could as well replace the `ssh.exe` symlinks or edit `PATH`.
- **A proof before its first use.** It is on the command line of `ssh.exe`, which other processes, also other users of this
  WSL machine, can read in `/proc`. It works once; the command it was taken from then gets a prompt.
- **`ptrace_scope`** (1 here) decides who may attach to an *agent* or shell, not the helper. It stops a program from attaching
  to a session it did not start and running code in it. At 0 any program of this user can do that, and so use the session.
- **A new session of one's own.** A program that renames itself `claude`, or opens its own terminal, is a session with its own
  key. It gets no other session's window, but its prompt offers a time window where "Once only" might be expected.
- **A shared key** (`keygate policy KEY --shared yes`, or "Let every session on this PC use a time allowed" in its settings)
  gives this up on purpose: a time allowed for it covers every session on the PC that logs in to the same server with a valid
  proof. Only a key with a pinned server can be shared; changing the setting needs Windows Hello and ends the key's windows.
- Starting `tmux`, `screen` or anything else that detaches from an agent leaves the agent's session: the panes are terminal
  sessions of their own, which last as long as their shells.
- **Denial**: the user's programs can stop or kill the helper. A frozen helper costs one second and the proof on every call.

## Cost and limits

- A first call starts the helper: a few milliseconds. Later calls add about a millisecond.
- The helper uses about 1.7 MB resident, about 170 kB of it its own.
- A new helper means a new key, so open windows of that session no longer apply (helper killed, or `XDG_RUNTIME_DIR` changed).
- If only a helper's socket file is deleted while it runs, that session gets no proofs until the helper is stopped.
- The socket path must fit in 108 bytes; under a very long `XDG_RUNTIME_DIR` there is no proof.

## Tests

`cargo test -p keygate-ssh` runs real process trees: stand-ins for `t3 serve`, agents and terminals, with a stub for the real
programs. `scripts/mutate-ssh.sh` takes out one check at a time and shows which test fails; its list is the map from check to
test. `scripts/e2e-ssh-windows.sh` runs the wrapper with the real `ssh.exe`, `scp.exe`, `sftp.exe` and the built keygate with a
stand-in for Windows Hello.

Not covered by a test: a real second Linux user (the rule is tested with a made-up user id), real pid reuse (simulated), a
kernel without `SO_PEERPIDFD`, and `codex`, `gemini` and `opencode` themselves, which are not installed here.
