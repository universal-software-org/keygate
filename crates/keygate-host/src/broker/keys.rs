//! Adding, changing and removing keys while keygate runs. Each job but [`Msg::DeleteFile`] needs its own Hello approval,
//! which signs nothing: it seals or opens the key file, and then the machine refuses what waited for the key and ends its
//! windows (rule 10). The vault has to be unlocked for them. The vault's and the phone's jobs, in [`super::phone`], run the
//! same way; unlocking may take several approvals.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::SigningKey;

use super::phone::VaultJob;
use super::*;
use crate::commands::HELLO_WAIT;
use crate::files::{self, KEEP_REMOVED};
use crate::hosts;
use crate::import::{ImportError, Secret, inspect_openssh, openssh_from_seed, seed_from_openssh_with_passphrase};
use crate::store::{Pinned, Settings, new_challenge, new_seed};
use crate::text::NOT_SHARED;
use crate::vault;
use crate::vault::PairedPhone;

/// Characters of a key's name.
pub const MAX_KEY_NAME: usize = 60;
/// Larger than any private key file of the kind we take.
pub const MAX_KEY_TEXT: u64 = 16 * 1024;

const LOCKED: &str = "The screen was locked.";
const VAULT_LOCKED: &str = "The vault is locked. Unlock first.";
const OTHER_APPROVAL: &str = "Windows Hello is busy with another approval. Try again after it.";
const NOT_THERE: &str = "That key is not there any more.";
const NOT_OPENED: &str = "The key file did not open: it was changed, or Windows Hello was reset.";

/// What can be chosen about a key in the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Form {
    pub name: String,
    /// The time its approval button offers.
    pub time: WindowTime,
    pub end_on_lock: bool,
    /// A time allowed covers every session on the PC. Only for a key with a server.
    pub shared: bool,
    /// The host keys of its servers, from [`KeysView::servers`] or the key's own.
    pub servers: Vec<Vec<u8>>,
}

/// Where the key to import is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportSource {
    /// An OpenSSH private key file, which stays as it is.
    File(PathBuf),
    /// The text of one, from the clipboard.
    Pasted(Secret),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    /// A new key. `backup`: a file that does not exist yet, for an unprotected copy in OpenSSH's format.
    New {
        form: Form,
        backup: Option<PathBuf>,
    },
    Import {
        form: Form,
        source: ImportSource,
        /// For an encrypted key.
        passphrase: Option<Secret>,
    },
    Edit {
        key: [u8; 32],
        form: Form,
    },
    Remove {
        key: [u8; 32],
    },
    /// Puts a removed key back; `file` is its [`RemovedView::file`].
    Restore {
        file: String,
    },
    /// Unlocks the vault for this long, or while it is unlocked starts the time anew (Refresh), after copying the keys
    /// that changed.
    Unlock {
        time: VaultTime,
    },
    /// Pairs the phone of [`PairView::offer`], which the user confirmed.
    Pair {
        offer: u64,
    },
    /// Removes the paired phone. The vault stays as it is.
    Unpair,
    /// Disables warm phone unlock on the paired phone. The vault stays as it is.
    DisablePhoneUnlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    Created,
    Imported,
    Changed,
    Removed,
    Restored,
    FileDeleted,
}

/// What became of a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum News {
    /// Hello's prompt is about to open and needs to be in front.
    Waiting,
    /// `file` holds a copy of the key outside keygate: the backup, or the file it was imported from.
    Done { did: Did, key: [u8; 32], file: Option<PathBuf> },
    /// Nothing was changed. The text is for the user.
    Failed(String),
    /// A job about the phone is done.
    Ok,
    /// Done, but the user has to hear this.
    Warning(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerView {
    pub name: String,
    pub fingerprint: String,
    /// Its host key.
    pub key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyView {
    pub key: [u8; 32],
    pub name: String,
    pub fingerprint: String,
    /// The line for a server's authorized_keys.
    pub public_line: String,
    pub servers: Vec<ServerView>,
    pub time: WindowTime,
    pub end_on_lock: bool,
    pub shared: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedView {
    /// Its file name in the key folder.
    pub file: String,
    pub name: String,
    pub fingerprint: String,
    /// When it is deleted, as Unix time.
    pub until: u64,
}

/// Everything the Keys tab shows. All text but `public_line` and `file` is already cleaned, and those have no characters
/// that need it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeysView {
    pub keys: Vec<KeyView>,
    /// The latest first.
    pub removed: Vec<RemovedView>,
    /// The servers in known_hosts with an Ed25519 host key.
    pub servers: Vec<ServerView>,
}

/// A checked job that waits for a Hello signature.
pub(super) enum Step {
    Add {
        did: Did,
        seed: Zeroizing<[u8; 32]>,
        challenge: [u8; 32],
        settings: Settings,
        backup: Option<PathBuf>,
        source: Option<PathBuf>,
    },
    Edit {
        record: Record,
        settings: Settings,
    },
    Remove {
        record: Record,
    },
    Restore {
        record: Record,
        file: String,
    },
    Vault(Box<VaultJob>),
    Pair {
        phone: PairedPhone,
        challenge: [u8; 32],
    },
    Unpair {
        challenge: [u8; 32],
    },
    DisablePhoneUnlock {
        challenge: [u8; 32],
    },
}

impl Step {
    /// Everything but unlocking, removing the phone, and disabling phone unlock needs the unlocked vault.
    fn needs_vault(&self) -> bool {
        !matches!(self, Step::Vault(_) | Step::Unpair { .. } | Step::DisablePhoneUnlock { .. })
    }

    /// What Hello signs next, and whether its credential may have to be made.
    fn message(&self) -> (Vec<u8>, bool) {
        match self {
            Step::Add { challenge, .. } => (hello_message(challenge), true),
            Step::Edit { record, .. } | Step::Remove { record } | Step::Restore { record, .. } => {
                (hello_message(&record.challenge), false)
            }
            Step::Vault(job) => job.message(),
            Step::Pair { challenge, .. } | Step::Unpair { challenge } | Step::DisablePhoneUnlock { challenge } => {
                (vault::hello_message(challenge), false)
            }
        }
    }
}

pub(super) struct Managing {
    ticket: u64,
    attempt: u64,
    request: Box<dyn HelloRequest>,
    step: Step,
    until: Duration,
}

type Finished = (Did, [u8; 32], Option<PathBuf>);

impl Did {
    /// For the log.
    fn text(self) -> &'static str {
        match self {
            Did::Created => "key created",
            Did::Imported => "key imported",
            Did::Changed => "key changed",
            Did::Removed => "key removed",
            Did::Restored => "key restored",
            Did::FileDeleted => "key file deleted",
        }
    }
}

pub(super) fn policy(record: &Record) -> KeyPolicy {
    let s = &record.settings;
    let pinned = s.pinned.iter().map(|p| HostKey::new(p.key.clone())).collect();
    KeyPolicy { pinned, time: s.time, end_on_lock: s.end_on_lock, shared: s.shared }
}

fn read_key_file(file: &Path) -> Result<Zeroizing<String>, String> {
    files::read_secret(file, MAX_KEY_TEXT).map_err(|e| format!("Could not read the file: {e}"))
}

fn import_error(e: ImportError) -> String {
    match e {
        ImportError::Encrypted => "The key has a passphrase. Enter it.",
        ImportError::WrongPassphrase => "The passphrase is wrong.",
        ImportError::NotEd25519 | ImportError::Unsupported => "Only Ed25519 keys can be used.",
        ImportError::Format => "That is not an OpenSSH private key.",
    }
    .into()
}

fn public_of(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Writes the unprotected copy, only as a new file (0600 on Unix).
fn write_backup(path: &Path, seed: &[u8; 32], name: &str) -> Result<(), String> {
    let text = openssh_from_seed(seed, name).ok_or("Could not write the backup.")?;
    let why = |e: std::io::Error| format!("Could not write the backup: {e}");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(why)?;
    let written = file.write_all(text.as_bytes()).and_then(|()| file.sync_all());
    drop(file);
    written.map_err(|e| {
        let _ = std::fs::remove_file(path);
        why(e)
    })
}

impl<H: Hello, D: Desktop, C: Clock> Broker<H, D, C> {
    /// The answer to a client that lists the keys, kept up to date.
    pub fn identities(&self) -> Arc<Mutex<Vec<u8>>> {
        self.identities.clone()
    }

    pub(super) fn read_known_hosts(&mut self) {
        if let Some(text) = (self.known_hosts)() {
            self.hosts = text;
        }
    }

    /// Looks at the disk again: servers that were added, and removed keys whose time is over.
    pub(super) fn refresh(&mut self) {
        self.read_known_hosts();
        files::purge_removed(&self.dir, self.clock.wall());
        self.publish_keys();
    }

    pub(super) fn publish_keys(&mut self) {
        let list: Vec<(KeyId, &str)> = self.records.iter().map(|(id, r)| (id.clone(), r.settings.comment.as_str())).collect();
        *self.identities.lock().unwrap_or_else(|e| e.into_inner()) = agent::identities(&list);
        let view = self.keys_view();
        if self.view.as_ref() != Some(&view) {
            self.desktop.keys(view.clone());
            self.link.keys(&view.keys);
            self.view = Some(view);
        }
    }

    fn keys_view(&self) -> KeysView {
        let keys = self.records.iter().map(|(id, r)| KeyView {
            key: r.public,
            name: clean(&r.settings.comment),
            fingerprint: fingerprint(id.blob()),
            public_line: hosts::public_line(id.blob(), &clean(&r.settings.comment)),
            servers: (r.settings.pinned.iter())
                .map(|p| ServerView { name: self.server_name(id, &p.key), fingerprint: fingerprint(&p.key), key: p.key.clone() })
                .collect(),
            time: r.settings.time,
            end_on_lock: r.settings.end_on_lock,
            shared: r.settings.shared,
        });
        let removed = files::removed(&self.dir).into_iter().map(|r| RemovedView {
            name: clean(&r.record.settings.comment),
            fingerprint: fingerprint(key_id(&r.record.public).blob()),
            until: r.at.saturating_add(KEEP_REMOVED),
            file: r.file,
        });
        let servers = hosts::servers(&self.hosts).into_iter().map(|(names, key)| ServerView {
            name: clean(&names.join(", ")).chars().take(MAX_NAMES).collect(),
            fingerprint: fingerprint(&key),
            key,
        });
        KeysView { keys: keys.collect(), removed: removed.collect(), servers: servers.collect() }
    }

    /// Checks everything that can be checked, and asks Hello.
    pub(super) fn manage(&mut self, ticket: u64, job: Job) {
        self.event(Event::Tick);
        self.look_at_lock();
        self.read_known_hosts();
        let step = match () {
            () if self.managing.is_some() || !self.machine.picked().is_empty() => Err(OTHER_APPROVAL.into()),
            () => match self.not_allowed(!matches!(job, Job::Unlock { .. } | Job::Unpair | Job::DisablePhoneUnlock)) {
                Some(why) => Err(why.into()),
                None => self.prepare(job),
            },
        };
        let step = match step {
            Ok(step) => step,
            Err(why) => return self.desktop.managed(ticket, News::Failed(why)),
        };
        // First, so that the window is out of the way when Hello's prompt opens.
        self.desktop.managed(ticket, News::Waiting);
        self.ask_for(ticket, step);
    }

    /// Why a job may not go on now.
    fn not_allowed(&self, needs_vault: bool) -> Option<&'static str> {
        match () {
            () if !self.machine.can_unlock() => Some(LOCKED),
            () if needs_vault && !self.machine.can_manage() => Some(VAULT_LOCKED),
            () => None,
        }
    }

    fn ask_for(&mut self, ticket: u64, step: Step) {
        let (message, new) = step.message();
        let (attempt, done) = self.next_attempt();
        let request = if new { self.hello.sign_new(message, done) } else { self.hello.sign(message, done) };
        self.managing = Some(Managing { ticket, attempt, request, step, until: self.clock.now() + HELLO_WAIT });
    }

    fn prepare(&mut self, job: Job) -> Result<Step, String> {
        match job {
            Job::Unlock { time } => {
                self.problem = None;
                self.prepare_unlock(time)
            }
            Job::Pair { offer } => self.prepare_pairing(offer),
            Job::Unpair => self.prepare_unpair(),
            Job::DisablePhoneUnlock => self.prepare_disable_phone_unlock(),
            Job::New { form, backup } => {
                if backup.as_ref().is_some_and(|b| b.symlink_metadata().is_ok()) {
                    return Err("The backup file is already there. Choose a new name.".into());
                }
                let seed = new_seed().map_err(|_| "Windows gave no random numbers.")?;
                self.add(Did::Created, seed, &form, backup, None)
            }
            Job::Import { form, source, passphrase } => {
                let (text, file) = match source {
                    ImportSource::File(file) => (read_key_file(&file)?, Some(file)),
                    ImportSource::Pasted(text) => (text.0, None),
                };
                let passphrase = passphrase.as_ref().map(|p| p.0.as_str());
                let seed = seed_from_openssh_with_passphrase(&text, passphrase).map_err(import_error)?;
                self.add(Did::Imported, seed, &form, None, file)
            }
            Job::Edit { key, form } => {
                let record = self.current(&key)?;
                let settings = self.settings(&form, Some(&record))?;
                Ok(Step::Edit { record, settings })
            }
            Job::Remove { key } => Ok(Step::Remove { record: self.current(&key)? }),
            Job::Restore { file } => {
                let found = files::removed(&self.dir).into_iter().find(|r| r.file == file).ok_or(NOT_THERE)?;
                self.not_there_yet(&found.record.public)?;
                self.free_name(&found.record.settings.comment, None)?;
                Ok(Step::Restore { record: found.record, file })
            }
        }
    }

    fn add(
        &self,
        did: Did,
        seed: Zeroizing<[u8; 32]>,
        form: &Form,
        backup: Option<PathBuf>,
        source: Option<PathBuf>,
    ) -> Result<Step, String> {
        self.not_there_yet(&public_of(&seed))?;
        let settings = self.settings(form, None)?;
        let challenge = new_challenge().map_err(|_| "Windows gave no random numbers.")?;
        Ok(Step::Add { did, seed, challenge, settings, backup, source })
    }

    fn not_there_yet(&self, public: &[u8; 32]) -> Result<(), String> {
        // Also a file that could not be read at start, or that a command made since.
        if self.records.contains_key(&key_id(public)) || files::key_path(&self.dir, public).symlink_metadata().is_ok() {
            return Err("Keygate already has this key.".into());
        }
        Ok(())
    }

    /// The key as it is on disk, if that is still what is being used.
    fn current(&self, key: &[u8; 32]) -> Result<Record, String> {
        let record = self.records.get(&key_id(key)).ok_or(NOT_THERE)?;
        match files::read(&files::key_path(&self.dir, key)) {
            Ok(found) if found == *record => Ok(found),
            _ => Err("The key file was changed or deleted outside this window. Quit Keygate and start it again.".into()),
        }
    }

    fn free_name(&self, name: &str, but: Option<&[u8; 32]>) -> Result<(), String> {
        let name = name.to_lowercase();
        let taken = self.records.values().any(|r| Some(&r.public) != but && clean(&r.settings.comment).to_lowercase() == name);
        if taken { Err("Another key has this name.".into()) } else { Ok(()) }
    }

    /// `old`: the key being changed, whose servers may have left known_hosts.
    fn settings(&self, form: &Form, old: Option<&Record>) -> Result<Settings, String> {
        let name = clean(&form.name).trim().to_owned();
        if name.is_empty() {
            return Err("Give the key a name.".into());
        }
        if name.chars().count() > MAX_KEY_NAME {
            return Err(format!("The name is longer than {MAX_KEY_NAME} characters."));
        }
        self.free_name(&name, old.map(|r| &r.public))?;
        let had = old.map(|r| r.settings.pinned.as_slice()).unwrap_or_default();
        let mut pinned: Vec<Pinned> = vec![];
        for key in &form.servers {
            if pinned.iter().any(|p| p.key == *key) {
                continue;
            }
            let known = hosts::names_for(&self.hosts, key).into_iter().next().map(|name| Pinned { name, key: key.clone() });
            let server = had.iter().find(|p| p.key == *key).cloned().or(known);
            pinned.push(server.ok_or("One of the servers is not in known_hosts any more.")?);
        }
        if form.shared && pinned.is_empty() {
            return Err(NOT_SHARED.into());
        }
        Ok(Settings { comment: name, time: form.time, end_on_lock: form.end_on_lock, shared: form.shared, pinned })
    }

    /// Whether the result belonged to a job.
    pub(super) fn manage_result(&mut self, attempt: u64, result: &HelloResult) -> bool {
        let Some(Managing { ticket, step, until, .. }) = self.managing.take_if(|m| m.attempt == attempt) else { return false };
        // Whatever has run out of time goes first, under its own name.
        self.event(Event::Tick);
        self.look_at_lock();
        // The machine hears nothing between this and what it is told of the job, so the vault cannot lock in between.
        let now = self.clock.now();
        self.event_at(now, Event::Tick);
        let late = self.not_allowed(step.needs_vault());
        let late = late.or_else(|| (now >= until).then_some("No answer from Windows Hello in time."));
        // A problem with unlocking also shows where the unlock was asked for.
        let unlocking = matches!(&step, Step::Vault(_));
        let news = match (step, late, result) {
            (_, Some(why), _) => News::Failed(why.into()),
            (Step::Vault(job), None, result) => match self.vault_touch(job, result) {
                Touched::Next(job) => {
                    self.ask_for(ticket, Step::Vault(job));
                    return true;
                }
                Touched::Done(done) => done.map_or_else(News::Failed, |()| News::Ok),
            },
            (_, None, Err(HelloError::Cancelled)) => News::Failed("Windows Hello was cancelled.".into()),
            (_, None, Err(HelloError::Failed)) => News::Failed("Windows Hello did not work. Was it reset?".into()),
            (Step::Pair { phone, challenge }, None, Ok(signature)) => {
                self.pair(phone, challenge, signature, now).map_or_else(News::Failed, |()| News::Ok)
            }
            (Step::Unpair { .. }, None, Ok(signature)) => match self.unpair(signature) {
                Ok(None) => News::Ok,
                Ok(Some(warning)) => News::Warning(warning),
                Err(why) => News::Failed(why),
            },
            (Step::DisablePhoneUnlock { .. }, None, Ok(signature)) => match self.disable_phone_unlock(signature) {
                Ok(()) => News::Ok,
                Err(why) => News::Failed(why),
            },
            (step, None, Ok(signature)) => match self.carry_out(step, signature, now) {
                Ok((did, key, file)) => News::Done { did, key, file },
                Err(why) => News::Failed(why),
            },
        };
        if let (true, News::Failed(why)) = (unlocking, &news) {
            self.problem = Some(why.clone());
        }
        // The list first, so that the news can be about a key in it.
        self.publish_keys();
        self.publish_vault();
        self.desktop.managed(ticket, news);
        true
    }

    /// The touch that pairs a phone is out.
    pub(super) fn managing_pairing(&self) -> bool {
        matches!(&self.managing, Some(Managing { step: Step::Pair { .. }, .. }))
    }

    /// A job is out that "Lock now" ends.
    pub(super) fn managing_vault(&self) -> bool {
        matches!(&self.managing, Some(Managing { step: Step::Vault(_) | Step::Pair { .. }, .. }))
    }

    /// Changes the disk first; the machine follows only if that worked. `now` is when the vault was last found unlocked.
    fn carry_out(&mut self, step: Step, signature: &[u8], now: Duration) -> Result<Finished, String> {
        let (did, record, file, seed) = match step {
            Step::Add { did, seed, challenge, settings, backup, source } => {
                self.not_there_yet(&public_of(&seed))?;
                if let Some(path) = &backup {
                    write_backup(path, &seed, &settings.comment)?;
                }
                let record = files::seal(&self.dir, &seed, settings, challenge, signature).inspect_err(|_| {
                    // Just made here, and worth nothing without the key.
                    backup.as_ref().map(std::fs::remove_file);
                })?;
                (did, record, backup.or(source), Some(seed))
            }
            Step::Edit { record, settings } => {
                let seed = record.unlock(signature).map_err(|_| NOT_OPENED)?;
                // The same challenge gives the same file key; the nonce is new.
                (Did::Changed, files::seal(&self.dir, &seed, settings, record.challenge, signature)?, None, Some(seed))
            }
            Step::Remove { record } => {
                // Also one that no longer opens: nothing else could take it off the list.
                files::set_aside(&self.dir, &record.public, self.clock.wall())
                    .map_err(|e| format!("Could not remove the key: {e}"))?;
                (Did::Removed, record, None, None)
            }
            Step::Restore { record, file } => {
                let seed = record.unlock(signature).map_err(|_| NOT_OPENED)?;
                files::put_back(&self.dir, &file, &record.public).map_err(|e| format!("Could not restore the key: {e}"))?;
                (Did::Restored, record, None, Some(seed))
            }
            Step::Vault(_) | Step::Pair { .. } | Step::Unpair { .. } | Step::DisablePhoneUnlock { .. } => {
                return Err("That is not a job about a key.".into());
            }
        };
        let there = did != Did::Removed;
        let (id, key) = (key_id(&record.public), record.public);
        self.log_key(did, &record);
        self.why = did.text();
        self.event_at(now, Event::SetKey { key: id.clone(), policy: there.then(|| policy(&record)) });
        match there {
            true => self.records.insert(id.clone(), record.clone()),
            false => self.records.remove(&id),
        };
        self.sync_managed_vault(&id, &record, seed);
        Ok((did, key, file))
    }

    fn log_key(&self, did: Did, record: &Record) {
        let key = clean(&record.settings.comment);
        self.desktop.log(LogEntry { key, server: "-".into(), session: "-".into(), result: did.text() });
    }

    pub(super) fn stop_managing(&mut self, why: &str) {
        if let Some(managing) = self.managing.take() {
            managing.request.cancel();
            if matches!(&managing.step, Step::Vault(_)) {
                self.problem = Some(why.into());
            }
            self.desktop.managed(managing.ticket, News::Failed(why.into()));
        }
    }

    pub(super) fn cancel_job(&mut self, ticket: u64) {
        if self.managing.as_ref().is_some_and(|m| m.ticket == ticket) {
            self.stop_managing("Cancelled.");
        }
    }

    /// Ends a job that may not go on.
    pub(super) fn check_managing(&mut self) {
        let Some(managing) = &self.managing else { return };
        if let Some(why) = self.not_allowed(managing.step.needs_vault()) {
            self.stop_managing(why);
        } else if self.clock.now() >= managing.until {
            self.stop_managing("No answer from Windows Hello in time.");
        }
    }

    pub(super) fn managing_until(&self) -> Option<Duration> {
        self.managing.as_ref().map(|m| m.until)
    }

    /// Deletes a copy of a key that keygate has, once sure that the file is one.
    pub(super) fn delete_file(&self, ticket: u64, key: [u8; 32], file: &Path) {
        let done = (|| {
            let record = self.records.get(&key_id(&key)).ok_or(NOT_THERE)?;
            // The public key is outside the encrypted part, so no passphrase is needed.
            if inspect_openssh(&read_key_file(file)?).map_err(import_error)?.public != key {
                return Err("That file is not a copy of this key, so it was left alone.".to_owned());
            }
            // The copy may be the last one: keygate's own has to be there.
            if files::read(&files::key_path(&self.dir, &key)).as_ref() != Ok(record) {
                return Err("Keygate's own file of this key is not in order, so the copy was left alone.".into());
            }
            std::fs::remove_file(file).map_err(|e| format!("Could not delete the file: {e}"))?;
            self.log_key(Did::FileDeleted, record);
            Ok(())
        })();
        let news = match done {
            Ok(()) => News::Done { did: Did::FileDeleted, key, file: None },
            Err(why) => News::Failed(why),
        };
        self.desktop.managed(ticket, news);
    }
}
