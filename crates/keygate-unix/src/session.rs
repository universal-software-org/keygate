//! Native Unix session identity: identifies the connecting SSH peer from kernel-verified ancestry and mints a single-use
//! `kg1` session proof internally so `keygate-core` and the phone app work unchanged without a wrapper.

use std::collections::BTreeMap;
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use p384::ecdsa::SigningKey;
use keygate_core::proof::{self, MAX_NAME_BYTES};
use keygate_host::cmdline;
use zeroize::Zeroizing;

use crate::sys;

const AGENTS: [&str; 5] = ["claude", "codex", "agy", "gemini", "opencode"];
const RUNTIMES: [&str; 3] = ["node", "nodejs", "bun"];
const T3_SERVER: [&str; 3] = ["serve", "__process-launcher", "__service-launcher"];
const MAX_SESSIONS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Agent(&'static str),
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leader {
    pub pid: i32,
    pub start: u64,
    pub kind: Kind,
}

#[derive(Clone, Debug)]
pub struct Stat {
    pub pid: i32,
    pub comm: String,
    pub ppid: i32,
    pub session: i32,
    pub tty: u32,
    pub start: u64,
}

/// Platform process-table reader (`/proc` on Linux, `proc_pidinfo` on macOS).
pub trait ProcessInfo: Send + Sync {
    fn stat(&self, pid: i32) -> Option<Stat>;
    fn argv(&self, pid: i32) -> Vec<String>;
    fn thread_of(&self, pid: i32) -> Option<String>;
    fn cwd_name(&self, pid: i32) -> Option<String>;
}

/// Default process-table reader for the current OS.
pub struct OsProc;

#[cfg(target_os = "linux")]
impl ProcessInfo for OsProc {
    fn stat(&self, pid: i32) -> Option<Stat> {
        let text = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        let text = String::from_utf8_lossy(&text);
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

    fn argv(&self, pid: i32) -> Vec<String> {
        let line = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let mut args: Vec<String> = line.split(|&b| b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        while args.last().is_some_and(String::is_empty) {
            args.pop();
        }
        args
    }

    fn thread_of(&self, pid: i32) -> Option<String> {
        let env = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
        let value = env.split(|&b| b == 0).find_map(|v| v.strip_prefix(b"T3CODE_THREAD_ID="))?;
        (!value.is_empty()).then(|| String::from_utf8_lossy(value).into_owned())
    }

    fn cwd_name(&self, pid: i32) -> Option<String> {
        let path = std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
        Some(path.file_name()?.to_string_lossy().into_owned())
    }
}

#[cfg(not(target_os = "linux"))]
impl ProcessInfo for OsProc {
    fn stat(&self, _pid: i32) -> Option<Stat> {
        None
    }
    fn argv(&self, _pid: i32) -> Vec<String> {
        vec![]
    }
    fn thread_of(&self, _pid: i32) -> Option<String> {
        None
    }
    fn cwd_name(&self, _pid: i32) -> Option<String> {
        None
    }
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn agent(info: &dyn ProcessInfo, process: &Stat) -> Option<&'static str> {
    let known = |name: &str| AGENTS.iter().copied().find(|a| *a == name);
    let args = info.argv(process.pid);
    let program = args.first().map_or("", |a| base(a));
    let version = args.first().filter(|a| a.contains("/claude/versions/")).map(|_| "claude");
    known(&process.comm).or_else(|| known(program)).or(version).or_else(|| {
        let script = args.iter().skip(1).find(|a| !a.starts_with('-')).filter(|_| RUNTIMES.contains(&program))?;
        known(Path::new(script).file_stem()?.to_str()?)
    })
}

fn starts_sessions(info: &dyn ProcessInfo, process: &Stat) -> bool {
    process.comm == "systemd"
        || (process.comm == "t3" && info.argv(process.pid).get(1).is_some_and(|a| T3_SERVER.contains(&&**a)))
}

fn ancestors(info: &dyn ProcessInfo, pid: i32) -> Option<Vec<Stat>> {
    let mut chain = vec![info.stat(pid)?];
    loop {
        let last = &chain[chain.len() - 1];
        if last.ppid <= 1 {
            return Some(chain);
        }
        let parent = info.stat(last.ppid)?;
        if parent.start > last.start {
            return None;
        }
        if starts_sessions(info, &parent) {
            return Some(chain);
        }
        chain.push(parent);
    }
}

pub fn leader(info: &dyn ProcessInfo, pid: i32) -> Option<Leader> {
    let chain = ancestors(info, pid)?;
    let found = |p: &Stat, kind| Leader { pid: p.pid, start: p.start, kind };
    if let Some(top) = chain.iter().rev().find_map(|p| agent(info, p).map(|name| found(p, Kind::Agent(name)))) {
        return Some(top);
    }
    let me = &chain[0];
    let leads = chain.iter().find(|p| p.pid == me.session).filter(|_| me.tty != 0)?;
    Some(found(leads, Kind::Terminal))
}

fn short_thread(id: &str) -> String {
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

fn session_name(info: &dyn ProcessInfo, leader: &Leader, thread: Option<&str>) -> String {
    let process = info.stat(leader.pid);
    let mut name = match leader.kind {
        Kind::Agent(agent) => agent.to_owned(),
        Kind::Terminal => process.as_ref().map_or_else(String::new, |p| p.comm.clone()),
    };
    if let Some(thread) = thread {
        name = format!("{name} T3 {}", short_thread(thread));
        if let Some(own) = info.thread_of(leader.pid).filter(|own| own != thread) {
            name = format!("{name} in {}", short_thread(&own));
        }
    } else if let Some(folder) = info.cwd_name(leader.pid) {
        name = format!("{name} {folder}");
    }
    let mut end = name.len().min(MAX_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name.truncate(end);
    name
}

type SessionKey = (i32, u64, Option<String>);

/// Holds one in-memory Ed25519 key per active native session and mints single-use `kg1` proofs for connecting peers.
pub struct SessionStore {
    info: Box<dyn ProcessInfo>,
    keys: Mutex<BTreeMap<SessionKey, Box<SigningKey>>>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new(Box::new(OsProc))
    }
}

impl SessionStore {
    pub fn new(info: Box<dyn ProcessInfo>) -> Self {
        SessionStore { info, keys: Mutex::default() }
    }

    /// Identifies a peer on the socket, returning `(optional kg1 proof, display command)`.
    /// Always checks `uid == sys::uid()` and re-checks `pidfd` after walking ancestry.
    pub fn identify(&self, pid: i32, uid: u32, pidfd: Option<BorrowedFd>) -> (Option<String>, String) {
        if uid != sys::uid() || pid <= 0 {
            return (None, "(unauthorized peer)".into());
        }
        let argv = self.info.argv(pid);
        let command = if argv.is_empty() { "(could not be read)".into() } else { cmdline::display_argv(&argv) };
        let Some(lead) = leader(self.info.as_ref(), pid) else {
            return (None, command);
        };
        let thread = self.info.thread_of(pid).or_else(|| self.info.thread_of(lead.pid));
        // Re-verify caller is still alive so PID reuse cannot attribute another process's ancestry.
        if pidfd.is_some_and(|fd| !sys::pidfd_alive(fd)) {
            return (None, command);
        }
        let name = session_name(self.info.as_ref(), &lead, thread.as_deref());
        let tag = self.mint((lead.pid, lead.start, thread), &name);
        (tag, command)
    }

    fn mint(&self, session_key: SessionKey, name: &str) -> Option<String> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).ok()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        if !keys.contains_key(&session_key) {
            if keys.len() >= MAX_SESSIONS {
                keys.pop_first();
            }
            let mut seed = Zeroizing::new([0u8; 48]);
            let key = loop {
                getrandom::fill(seed.as_mut()).ok()?;
                if let Ok(sk) = SigningKey::from_slice(&*seed) {
                    break Box::new(sk);
                }
            };
            sys::lock_memory(&*key);
            keys.insert(session_key.clone(), key);
        }
        let key = keys.get(&session_key)?;
        proof::encode(key, name, nonce, now).ok()
    }
}
