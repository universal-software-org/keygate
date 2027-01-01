//! `import`, `list` and `policy`. None of them needs the agent to be running.

use std::path::Path;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use ed25519_dalek::SigningKey;

use crate::broker::{Hello, HelloResult, key_id};
use crate::cli::{Changes, ImportArgs};
use crate::cmdline::clean;
use crate::files;
use crate::hosts::{fingerprint, keys_for};
use crate::import::{ImportError, seed_from_openssh};
use crate::store::{Pinned, Settings, hello_message, new_challenge};
use crate::text::{NOT_SHARED, time_label};

/// How long a command waits for Hello before closing its prompt.
pub const HELLO_WAIT: Duration = Duration::from_secs(60);

/// How often a waiting command looks for a locked screen.
const LOOK: Duration = Duration::from_millis(200);

/// What the commands need from outside.
pub struct Outside<'a, H: Hello> {
    pub dir: &'a Path,
    /// The text of the user's known_hosts.
    pub known_hosts: &'a str,
    pub hello: &'a H,
    pub locked: &'a dyn Fn() -> bool,
    /// Shows the text and asks for a yes.
    pub confirm: &'a dyn Fn(&str) -> bool,
    /// Makes the Hello credential if there is none. Never replaces one.
    pub create_credential: &'a dyn Fn() -> Result<(), String>,
    /// How long to wait for Hello.
    pub wait: Duration,
}

impl<H: Hello> Outside<'_, H> {
    /// The Hello signature for a key file's challenge.
    fn signature(&self, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String> {
        if (self.locked)() {
            return Err("the screen is locked".into());
        }
        let (sender, receiver) = channel::<HelloResult>();
        let request = self.hello.sign(
            hello_message(challenge),
            Box::new(move |result| {
                let _ = sender.send(result);
            }),
        );
        let started = Instant::now();
        loop {
            match receiver.recv_timeout(LOOK.min(self.wait)) {
                Ok(Ok(signature)) => return Ok(signature),
                Ok(Err(_)) => return Err("Windows Hello was not completed".into()),
                // Hello's prompt hangs on a locked screen.
                Err(_) if (self.locked)() => {
                    request.cancel();
                    return Err("the screen was locked".into());
                }
                Err(_) if started.elapsed() >= self.wait => {
                    request.cancel();
                    return Err("no answer from Windows Hello in time".into());
                }
                Err(_) => {}
            }
        }
    }

    /// The host keys for the named servers, once the user has said yes to them.
    fn pinned(&self, hosts: &[String]) -> Result<Vec<Pinned>, String> {
        let mut pinned: Vec<Pinned> = vec![];
        for name in hosts {
            let keys = keys_for(self.known_hosts, name);
            if keys.is_empty() {
                return Err(format!("known_hosts has no ssh-ed25519 key for {name} (hashed names are not read)"));
            }
            pinned.extend(keys.into_iter().map(|key| Pinned { name: name.clone(), key }));
        }
        if !pinned.is_empty() {
            let lines: String = pinned.iter().map(|p| format!("{}  {}\n", clean(&p.name), fingerprint(&p.key))).collect();
            if !(self.confirm)(&format!("Pin this key to these servers?\n\n{lines}")) {
                return Err("servers not confirmed".into());
            }
        }
        Ok(pinned)
    }
}

pub fn import<H: Hello>(outside: &Outside<H>, key: Zeroizing<String>, args: &ImportArgs) -> Result<String, String> {
    let seed = seed_from_openssh(&key).map_err(|e| match e {
        ImportError::Encrypted | ImportError::WrongPassphrase => "the key is encrypted; give it without a passphrase",
        ImportError::NotEd25519 | ImportError::Unsupported | ImportError::Format => {
            "not an unencrypted OpenSSH Ed25519 private key"
        }
    })?;
    drop(key);
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let print = fingerprint(key_id(&public).blob());
    if !args.replace && files::key_path(outside.dir, &public).exists() {
        return Err(format!("{print} is already there; use policy to change it, or import --replace"));
    }
    let pinned = outside.pinned(&args.hosts)?;
    if (outside.locked)() {
        return Err("the screen is locked".into());
    }
    (outside.create_credential)()?;
    let challenge = new_challenge().map_err(|_| "no random numbers")?;
    let signature = outside.signature(&challenge)?;
    let settings =
        Settings { comment: args.comment.clone(), time: args.time, end_on_lock: args.end_on_lock, shared: false, pinned };
    files::seal(outside.dir, &seed, settings, challenge, &signature)?;
    Ok(format!("imported {print} {}", clean(&args.comment)))
}

pub fn list(dir: &Path) -> Result<String, String> {
    let (records, bad) = files::load(dir).map_err(|e| format!("could not read {}: {e}", dir.display()))?;
    let mut out = String::new();
    for r in records {
        let s = &r.settings;
        let lock = if s.end_on_lock { "end" } else { "stay open" };
        out += &format!("{} {}\n", fingerprint(key_id(&r.public).blob()), clean(&s.comment));
        out += &format!("  time {}; on lock, windows {lock}\n", time_label(s.time));
        for p in &s.pinned {
            out += &format!("  server {} {}\n", clean(&p.name), fingerprint(&p.key));
        }
        if s.pinned.is_empty() {
            out += "  no pinned server\n";
        }
        if s.shared {
            out += "  shared: a time allowed covers every session on this PC\n";
        }
    }
    bad.iter().for_each(|b| out += &format!("unreadable: {b}\n"));
    Ok(out)
}

pub fn policy<H: Hello>(outside: &Outside<H>, key: &str, changes: &Changes) -> Result<String, String> {
    let (records, _) = files::load(outside.dir).map_err(|e| format!("could not read the keys: {e}"))?;
    let mut matching = records.into_iter().filter(|r| r.settings.comment == key || fingerprint(key_id(&r.public).blob()) == key);
    let (Some(old), None) = (matching.next(), matching.next()) else {
        return Err(format!("no single key is called {key}; use its SHA256: fingerprint"));
    };
    let mut settings = old.settings.clone();
    if let Some(hosts) = &changes.hosts {
        settings.pinned = outside.pinned(hosts)?;
    }
    settings.comment = changes.comment.clone().unwrap_or(settings.comment);
    settings.time = changes.time.unwrap_or(settings.time);
    settings.end_on_lock = changes.end_on_lock.unwrap_or(settings.end_on_lock);
    settings.shared = changes.shared.unwrap_or(settings.shared);
    if settings.shared && settings.pinned.is_empty() {
        return Err(NOT_SHARED.into());
    }
    let signature = outside.signature(&old.challenge)?;
    let seed = old.unlock(&signature).map_err(|_| "the key file did not open: it was changed, or Hello was reset")?;
    // The same challenge gives the same file key; the nonce is new.
    files::seal(outside.dir, &seed, settings, old.challenge, &signature)?;
    Ok("changed; restart keygate run to use it".into())
}
