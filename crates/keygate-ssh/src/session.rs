//! Which session a process belongs to, read from `/proc`, and what to call that session.

use std::path::Path;

use keygate_core::proof::MAX_NAME_BYTES;

/// Programs that are agent sessions. Only claude and agy run on the machine this was written for.
const AGENTS: [&str; 5] = ["claude", "codex", "agy", "gemini", "opencode"];
/// Runtimes under which an agent is a script.
const RUNTIMES: [&str; 3] = ["node", "nodejs", "bun"];
/// What a T3 server process has as its first argument.
const T3_SERVER: [&str; 3] = ["serve", "__process-launcher", "__service-launcher"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Agent(&'static str),
    Terminal,
}

/// The process whose descendants are one session. A pid can be used again, its start time cannot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leader {
    pub pid: i32,
    pub start: u64,
    pub kind: Kind,
}

/// The fields of `/proc/<pid>/stat` used here.
#[derive(Debug)]
pub struct Stat {
    pub pid: i32,
    pub comm: String,
    pub ppid: i32,
    pub session: i32,
    /// The controlling terminal, 0 for none.
    pub tty: u32,
    pub start: u64,
}

pub fn stat(pid: i32) -> Option<Stat> {
    let text = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let text = String::from_utf8_lossy(&text);
    // The name is in brackets and may itself contain brackets and spaces.
    let (head, rest) = text.rsplit_once(')')?;
    let comm = head.split_once('(')?.1.to_owned();
    let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
    let number = |i: usize| fields.get(i)?.parse::<i64>().ok();
    Some(Stat {
        pid,
        comm,
        ppid: number(1)? as i32,
        session: number(3)? as i32,
        tty: number(4)? as u32,
        start: fields.get(19)?.parse().ok()?,
    })
}

fn arguments(pid: i32) -> Vec<String> {
    let line = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    line.split(|&b| b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn agent(process: &Stat) -> Option<&'static str> {
    let known = |name: &str| AGENTS.iter().copied().find(|a| *a == name);
    let args = arguments(process.pid);
    let program = args.first().map_or("", |a| base(a));
    // Claude Code also starts itself as `…/claude/versions/<version>`.
    let version = args.first().filter(|a| a.contains("/claude/versions/")).map(|_| "claude");
    known(&process.comm).or_else(|| known(program)).or(version).or_else(|| {
        let script = args.iter().skip(1).find(|a| !a.starts_with('-')).filter(|_| RUNTIMES.contains(&program))?;
        known(Path::new(script).file_stem()?.to_str()?)
    })
}

/// Where a session stops being looked for: what starts sessions is not part of one.
fn starts_sessions(process: &Stat) -> bool {
    process.comm == "systemd"
        || (process.comm == "t3" && arguments(process.pid).get(1).is_some_and(|a| T3_SERVER.contains(&&**a)))
}

/// `pid` and what is above it, nearest first, up to what starts sessions.
fn ancestors(pid: i32, stat: impl Fn(i32) -> Option<Stat>) -> Option<Vec<Stat>> {
    let mut chain = vec![stat(pid)?];
    loop {
        let last = &chain[chain.len() - 1];
        if last.ppid <= 1 {
            return Some(chain);
        }
        let parent = stat(last.ppid)?;
        // A parent is never younger: the pid was used again while we were walking.
        if parent.start > last.start {
            return None;
        }
        if starts_sessions(&parent) {
            return Some(chain);
        }
        chain.push(parent);
    }
}

/// The session `pid` belongs to: the topmost agent above it, otherwise the leader of its terminal session. The leader is
/// always `pid` itself or one of its ancestors, so a process that was reparented away has none.
pub fn leader(pid: i32) -> Option<Leader> {
    let chain = ancestors(pid, stat)?;
    let found = |p: &Stat, kind| Leader { pid: p.pid, start: p.start, kind };
    if let Some(top) = chain.iter().rev().find_map(|p| agent(p).map(|name| found(p, Kind::Agent(name)))) {
        return Some(top);
    }
    let me = &chain[0];
    let leads = chain.iter().find(|p| p.pid == me.session).filter(|_| me.tty != 0)?;
    Some(found(leads, Kind::Terminal))
}

/// The T3 thread a process was started for.
pub fn thread_of(pid: i32) -> Option<String> {
    let environment = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    let value = environment.split(|&b| b == 0).find_map(|v| v.strip_prefix(b"T3CODE_THREAD_ID="))?;
    (!value.is_empty()).then(|| String::from_utf8_lossy(value).into_owned())
}

/// The start of the thread's own id. T3 ids can be nested, so it is the last UUID that tells threads apart.
pub fn short_thread(id: &str) -> String {
    let uuid_at = |at: usize| {
        id.as_bytes().get(at..at + 36).is_some_and(|b| {
            b.iter().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { *c == b'-' } else { c.is_ascii_hexdigit() })
        })
    };
    match (0..id.len()).rev().find(|&at| uuid_at(at)) {
        Some(at) => id[at..at + 8].to_owned(),
        None => id.rsplit(':').next().unwrap_or(id).chars().take(16).collect(),
    }
}

fn terminal(tty: u32) -> String {
    let (major, minor) = ((tty >> 8) & 0xfff, (tty & 0xff) | ((tty >> 12) & 0xfff00));
    match major {
        136..=143 => format!("pts/{}", minor + 256 * (major - 136)),
        4 if minor < 64 => format!("tty{minor}"),
        _ => "tty".into(),
    }
}

/// What the prompt calls the session: the program, then the thread, or else the terminal and the leader's folder.
/// `thread` is the one the session was separated by.
pub fn name(leader: &Leader, thread: Option<&str>) -> String {
    let process = stat(leader.pid);
    let program = match leader.kind {
        Kind::Agent(agent) => agent.to_owned(),
        Kind::Terminal => process.as_ref().map_or_else(String::new, |p| p.comm.clone()),
    };
    let mut name = program;
    if let Some(thread) = thread {
        name = format!("{name} T3 {}", short_thread(thread));
        // Say so when a command claims another thread than the one its agent was started for.
        if let Some(own) = thread_of(leader.pid).filter(|own| own != thread) {
            name = format!("{name} in {}", short_thread(&own));
        }
    } else {
        if let Some(tty) = process.map(|p| p.tty).filter(|&tty| tty != 0) {
            name = format!("{name} {}", terminal(tty));
        }
        let folder = std::fs::read_link(format!("/proc/{}/cwd", leader.pid)).ok();
        if let Some(folder) = folder.as_deref().and_then(Path::file_name) {
            name = format!("{name} {}", folder.to_string_lossy());
        }
    }
    let mut end = name.len().min(MAX_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name.truncate(end);
    name
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::fake::{Kind as Fake, Session};

    fn folder() -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../.work/t/u{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Starts something that stays in the session and returns its pid.
    fn inside(session: &mut Session, line: &str) -> i32 {
        session.run(&format!("{line} >/dev/null 2>&1 & echo $!; sleep 0.1")).stdout.trim().parse().unwrap()
    }

    fn shell(session: &mut Session) -> i32 {
        session.run("echo $$").stdout.trim().parse().unwrap()
    }

    #[test]
    fn a_command_of_an_agent_belongs_to_the_agent() {
        let mut s = Session::start(&folder(), Fake::Agent("claude"), &[]);
        let agent = shell(&mut s);
        let child = inside(&mut s, "bash -c 'sleep 20; :'");
        let found = leader(child).unwrap();
        assert_eq!((found.pid, found.kind), (agent, Kind::Agent("claude")));
        assert_eq!(found.start, stat(agent).unwrap().start);
    }

    #[test]
    fn the_topmost_agent_wins() {
        let dir = folder();
        let mut s = Session::start(&dir, Fake::Agent("agy"), &[]);
        let agent = shell(&mut s);
        let claude = dir.canonicalize().unwrap().join("claude");
        std::os::unix::fs::symlink("/usr/bin/bash", &claude).unwrap();
        let child = inside(&mut s, &format!("{} -c 'sleep 20; :'", claude.display()));
        assert_eq!(leader(child).unwrap().pid, agent);
        assert_eq!(leader(child).unwrap().kind, Kind::Agent("agy"));
    }

    #[test]
    fn an_agent_run_by_node_is_known_by_its_script() {
        let dir = folder();
        let mut s = Session::start(&dir, Fake::Agent("node"), &[]);
        std::fs::write(dir.join("gemini.js"), "sleep 20\n:\n").unwrap();
        let node = dir.canonicalize().unwrap().join("node");
        let child = inside(&mut s, &format!("{} gemini.js", node.display()));
        let found = leader(child).unwrap();
        // The outer "node" runs no agent's script; the inner one does.
        assert_eq!((found.pid, found.kind), (child, Kind::Agent("gemini")));
    }

    /// Claude Code also starts itself by the file of its version, which is then the process's name.
    #[test]
    fn claude_started_by_its_version_file_is_known() {
        let dir = folder();
        let mut s = Session::start(&dir, Fake::Bare, &[]);
        let versions = dir.canonicalize().unwrap().join("share/claude/versions");
        std::fs::create_dir_all(&versions).unwrap();
        std::os::unix::fs::symlink("/usr/bin/bash", versions.join("2.1.358")).unwrap();
        let claude = inside(&mut s, &format!("{} -c 'sleep 20; :'", versions.join("2.1.358").display()));
        let found = leader(claude).unwrap();
        assert_eq!((found.pid, found.kind), (claude, Kind::Agent("claude")));
    }

    #[test]
    fn a_command_in_a_terminal_belongs_to_its_session_leader() {
        let mut s = Session::start(&folder(), Fake::Terminal, &[]);
        let sh = shell(&mut s);
        let child = inside(&mut s, "bash -c 'sleep 20; :'");
        let found = leader(child).unwrap();
        assert_eq!((found.pid, found.kind), (sh, Kind::Terminal));
    }

    #[test]
    fn an_agent_in_a_terminal_is_its_own_session() {
        let dir = folder();
        let mut s = Session::start(&dir, Fake::Terminal, &[]);
        let claude = dir.canonicalize().unwrap().join("claude");
        std::os::unix::fs::symlink("/usr/bin/bash", &claude).unwrap();
        let agent = inside(&mut s, &format!("{} -c 'sleep 20; :'", claude.display()));
        assert_eq!(leader(agent).unwrap().pid, agent);
    }

    #[test]
    fn a_new_session_without_a_terminal_has_no_leader_in_a_terminal() {
        let mut s = Session::start(&folder(), Fake::Terminal, &[]);
        let child = inside(&mut s, "setsid sleep 20");
        assert!(leader(child).is_none());
    }

    #[test]
    fn a_process_reparented_out_of_a_terminal_has_none() {
        let mut s = Session::start(&folder(), Fake::Terminal, &[]);
        let orphan: i32 = s.run("(sleep 20 >/dev/null 2>&1 & echo $!)").stdout.trim().parse().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        // It still has the terminal and the session, but not the descent.
        assert!(stat(orphan).unwrap().tty != 0);
        assert!(leader(orphan).is_none(), "{:?}", leader(orphan));
    }

    #[test]
    fn what_is_above_the_t3_server_is_not_part_of_the_session() {
        let dir = folder();
        let mut s = Session::start(&dir, Fake::Agent("codex"), &[]);
        let dir = dir.canonicalize().unwrap();
        for name in ["t3", "claude"] {
            let _ = std::fs::remove_file(dir.join("inner").join(name));
            std::fs::create_dir_all(dir.join("inner")).unwrap();
            std::os::unix::fs::symlink("/usr/bin/bash", dir.join("inner").join(name)).unwrap();
        }
        std::fs::write(dir.join("inner/serve"), "./claude -c 'sleep 20 & echo $! > pid; wait'\n:\n").unwrap();
        s.run("(cd inner && timeout 30 ./t3 serve >/dev/null 2>&1 &); sleep 0.3");
        // The inner server was reparented, so look at what runs below it.
        let child = std::fs::read_to_string(dir.join("inner/pid")).unwrap().trim().parse().unwrap();
        let found = leader(child).unwrap();
        assert_eq!(found.kind, Kind::Agent("claude"));
    }

    #[test]
    fn a_parent_younger_than_its_child_means_the_pid_was_used_again() {
        let process = |pid, ppid, start| Stat { pid, comm: "x".into(), ppid, session: 0, tty: 0, start };
        let table = |parent_started: u64| {
            move |pid: i32| match pid {
                30 => Some(process(30, 20, 500)),
                20 => Some(process(20, 1, parent_started)),
                _ => None,
            }
        };
        let pids = |chain: Vec<Stat>| chain.iter().map(|p| p.pid).collect::<Vec<_>>();
        assert_eq!(ancestors(30, table(500)).map(pids), Some(vec![30, 20]));
        assert_eq!(ancestors(30, table(501)).map(pids), None);
    }

    #[test]
    fn a_job_without_agent_or_terminal_has_none() {
        let mut s = Session::start(&folder(), Fake::Bare, &[]);
        let child = inside(&mut s, "sleep 20");
        assert!(leader(child).is_none());
    }

    #[test]
    fn a_reparented_process_has_none_but_a_child_in_its_own_session_keeps_the_agent() {
        let mut s = Session::start(&folder(), Fake::Agent("claude"), &[]);
        let agent = shell(&mut s);
        let orphan: i32 = s.run("(sleep 20 >/dev/null 2>&1 & echo $!)").stdout.trim().parse().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(leader(orphan).is_none(), "{:?}", leader(orphan));
        let own = inside(&mut s, "setsid sleep 20");
        assert_eq!(leader(own).unwrap().pid, agent);
    }

    #[test]
    fn the_thread_is_read_from_the_process() {
        let mut s = Session::start(&folder(), Fake::Agent("claude"), &[("T3CODE_THREAD_ID", "mcp:abc")]);
        let agent = shell(&mut s);
        assert_eq!(thread_of(agent).as_deref(), Some("mcp:abc"));
        let other = inside(&mut s, "T3CODE_THREAD_ID=other sleep 20");
        assert_eq!(thread_of(other).as_deref(), Some("other"));
        let none = inside(&mut s, "env -u T3CODE_THREAD_ID sleep 20");
        assert_eq!(thread_of(none), None);
    }

    #[test]
    fn a_thread_is_shown_by_the_start_of_its_own_id() {
        assert_eq!(short_thread("11111111-2222-3333-4444-555555555555"), "11111111");
        assert_eq!(short_thread("mcp:22222222-3333-4444-5555-666666666666"), "22222222");
        let delegated = "thread:delegated-task:command%3Amcp%3A33333333-4444-5555-6666-777777777777%3Adelegate-task%3A44444444-5555-6666-7777-888888888888";
        assert_eq!(short_thread(delegated), "44444444");
        assert_eq!(short_thread("thread:something-that-is-long-and-odd"), "something-that-i");
        assert_eq!(short_thread("é"), "é");
    }

    #[test]
    fn names() {
        let dir = folder();
        let mut s =
            Session::start(&dir, Fake::Agent("claude"), &[("T3CODE_THREAD_ID", "mcp:22222222-3333-4444-5555-666666666666")]);
        let agent = leader(shell(&mut s)).unwrap();
        let own = thread_of(agent.pid);
        assert_eq!(name(&agent, own.as_deref()), "claude T3 22222222");
        assert_eq!(name(&agent, Some("aaaaaaaa-0000-0000-0000-000000000000")), "claude T3 aaaaaaaa in 22222222");

        let long = dir.join("é".repeat(40));
        let mut s = Session::start(&long, Fake::Terminal, &[]);
        let sh = leader(shell(&mut s)).unwrap();
        let shown = name(&sh, None);
        assert!(shown.starts_with("bash pts/") && shown.ends_with('é'), "{shown}");
        assert!(shown.len() <= keygate_core::proof::MAX_NAME_BYTES);
    }
}
