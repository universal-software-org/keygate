//! The forms for adding, changing and removing keys, with no Win32 in them: the fields, what each click and each
//! [`News`] does, and which of it counts. Every `now` is on the [`crate::broker::Clock::now`] scale.

use std::path::{Path, PathBuf};
use std::time::Duration;

use keygate_core::machine::WindowTime;
use keygate_wire::ipc::ConnectMode;
use zeroize::Zeroizing;

use crate::broker::{Did, Form, ImportSource, Job, KeysView, MAX_KEY_NAME, MAX_KEY_TEXT, Msg, News, ScanView, ServerView};
use crate::cmdline::clean;
use crate::files;
pub use crate::import::SshCandidate;
use crate::import::{ImportError, Secret, discover_ssh_keys, inspect_openssh};
use crate::waiting::DEAF;

const ENDED: &str = "The pairing ended. Start it again with \"Pair a phone\".";

/// How long a copy button says so.
pub const COPIED: Duration = Duration::from_secs(2);

/// What the user asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Open {
    New,
    Import,
    Edit([u8; 32]),
    Remove([u8; 32]),
    /// The file of the removed key.
    Restore(String),
    /// The QR code for a phone to scan.
    Scan,
    /// A phone that waits to be paired.
    Pair {
        offer: u64,
        name: String,
        code: String,
    },
    /// Removing the paired phone.
    Unpair {
        name: String,
    },
    /// Disabling warm phone unlock on the paired phone.
    DisablePhoneUnlock {
        name: String,
    },
}

/// The page the form shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    New,
    Import,
    Edit,
    Remove,
    Restore,
    Scan,
    Pair,
    Unpair,
    DisablePhoneUnlock,
    Result,
}

/// The line of text above the buttons.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Note {
    #[default]
    None,
    Waiting,
    Error(String),
    Deleted,
}

/// A server that can be ticked.
#[derive(Clone, Debug)]
pub struct Tick {
    pub server: ServerView,
    pub ticked: bool,
}

/// What the result page is about.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub did: Did,
    pub key: [u8; 32],
    pub public_line: String,
    /// The copy outside keygate: the backup, or the file it was imported from.
    pub file: Option<PathBuf>,
    pub confirm_delete: bool,
    pub deleted: bool,
    pub imported_from_clipboard: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanStep {
    /// Step 1: user picks how the phone connects (`Auto`, `VpnOnly`, or `Custom`).
    Choose,
    /// Step 2: QR code and live bridge status.
    Qr,
}

#[derive(Debug)]
pub struct Sheet {
    pub kind: Kind,
    /// Typed, or for Remove and Restore that of the key.
    pub name: String,
    pub servers: Vec<Tick>,
    /// The time its approval button offers.
    pub time: WindowTime,
    pub end_on_lock: bool,
    /// Wanted shared; it is, once a server is ticked.
    pub shared: bool,
    pub backup: bool,
    /// The backup file, or the file to import.
    pub path: String,
    /// A key pasted to be imported, instead of the file.
    pub pasted: Option<Secret>,
    pub pasted_fingerprint: Option<String>,
    /// The key to import needs its passphrase.
    pub encrypted: bool,
    pub passphrase: Secret,
    /// Where the clipboard may still have a copy of the pasted key.
    pub clipboard_warning: Option<String>,
    /// What the `.ssh` folder offers to import.
    pub ssh_keys: Vec<SshCandidate>,
    /// A name was typed, so none is filled in over it.
    pub name_edited: bool,
    pub note: Note,
    pub outcome: Option<Outcome>,
    /// The pairing code, to compare with the phone's.
    pub code: String,
    /// What the QR code's page shows.
    pub scan: ScanView,
    /// Current step of the pairing dialog (`Choose` -> `Qr`).
    pub scan_step: ScanStep,
    /// Selected connection mode on Step 1.
    pub scan_mode: ConnectMode,
    /// Typed custom address on Step 1.
    pub scan_custom: String,
    /// True after clicking "Change connection" so the resulting `Scan(None)` doesn't show "pairing ended".
    scan_returning: bool,
    /// The pairing is not waiting any more.
    ended: bool,
    open: Open,
    /// Where a backup goes unless another place is typed.
    downloads: String,
    path_edited: bool,
    /// The public keys keygate had when the form opened.
    had: Vec<[u8; 32]>,
    /// The job that was sent carries a pasted key.
    sent_pasted: bool,
    /// The ticket of the job that is out.
    job: Option<u64>,
    /// Hello was asked for it.
    hello: bool,
    picking: bool,
    appeared: Duration,
}

impl Sheet {
    /// A pairing that ended has nothing left to say to the next one.
    fn over(&self) -> bool {
        self.ended && self.job.is_none()
    }
}

/// What the window has to do about Cancel, Esc or the X.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancel {
    /// Tell the broker to stop job number this, and wait for its news.
    Send(u64),
    /// The form is gone, and this pairing was not confirmed.
    Refuse(u64),
    /// The form is gone, and with it the QR code.
    StopPairing,
    /// The form is gone.
    Closed,
    Nothing,
}

/// At most one form, and the numbering of jobs, which goes on when a form closes.
#[derive(Debug, Default)]
pub struct Forms {
    sheet: Option<Sheet>,
    /// The vault is locked: no form about a key or about pairing.
    locked: bool,
    tickets: u64,
}

impl Forms {
    pub fn sheet(&self) -> Option<&Sheet> {
        self.sheet.as_ref()
    }

    /// Whether "Pair a phone" starts a new pairing.
    pub fn room_to_pair(&self) -> bool {
        self.sheet.as_ref().is_none_or(Sheet::over)
    }

    /// A job is out.
    pub fn busy(&self) -> bool {
        self.sheet.as_ref().is_some_and(|s| s.job.is_some())
    }

    /// The vault locked or was unlocked. While it is locked no key can be looked at or changed; removing the phone and
    /// the result of what was just done stay. A form whose job is out stays until the next word, which is here again.
    pub fn lock(&mut self, locked: bool) {
        self.locked = locked;
        if locked && self.sheet.as_ref().is_some_and(|s| s.job.is_none() && !s.stays_locked()) {
            self.sheet = None;
        }
    }

    /// Hello is asked for a job, so its prompt has to be left in front.
    pub fn hello(&self) -> bool {
        self.sheet.as_ref().is_some_and(|s| s.hello)
    }

    /// The inputs and the buttons other than Cancel count.
    pub fn editable(&self) -> bool {
        self.sheet.as_ref().is_some_and(|s| s.job.is_none() && !s.picking)
    }

    fn edit(&mut self) -> Option<&mut Sheet> {
        self.sheet.as_mut().filter(|s| s.job.is_none() && !s.picking)
    }

    /// False: a form is open already, the key is not there, or the vault is locked. `home` is the user's profile folder.
    pub fn open(&mut self, open: Open, view: &KeysView, home: &str, now: Duration) -> bool {
        // The phone's keys follow its QR code.
        let makes_room = |s: &Sheet| match open {
            Open::Scan => s.over(),
            Open::Pair { .. } => s.over() || s.kind == Kind::Scan,
            _ => false,
        };
        if self.sheet.as_ref().is_some_and(|s| !makes_room(s))
            || self.locked && !matches!(open, Open::Unpair { .. } | Open::DisablePhoneUnlock { .. })
        {
            return false;
        }
        let mut sheet = Sheet {
            kind: Kind::New,
            name: String::new(),
            servers: view.servers.iter().map(|s| Tick { server: s.clone(), ticked: false }).collect(),
            time: WindowTime::Hour,
            end_on_lock: false,
            shared: false,
            backup: false,
            path: String::new(),
            pasted: None,
            pasted_fingerprint: None,
            encrypted: false,
            passphrase: Secret::default(),
            clipboard_warning: None,
            ssh_keys: vec![],
            name_edited: false,
            had: view.keys.iter().map(|k| k.key).collect(),
            sent_pasted: false,
            note: Note::None,
            outcome: None,
            code: String::new(),
            scan: ScanView::starting(),
            scan_step: ScanStep::Choose,
            scan_mode: ConnectMode::Auto,
            scan_custom: String::new(),
            scan_returning: false,
            ended: false,
            open: open.clone(),
            downloads: if home.starts_with('/') {
                format!("{}/Downloads", home.trim_end_matches('/'))
            } else {
                format!("{}\\Downloads", home.trim_end_matches('\\'))
            },
            path_edited: false,
            job: None,
            hello: false,
            picking: false,
            appeared: now,
        };
        match open {
            Open::New => {}
            Open::Scan => sheet.kind = Kind::Scan,
            Open::Pair { name, code, .. } => {
                sheet.kind = Kind::Pair;
                (sheet.name, sheet.code) = (name, code);
            }
            Open::Unpair { name } => {
                sheet.kind = Kind::Unpair;
                sheet.name = name;
            }
            Open::DisablePhoneUnlock { name } => {
                sheet.kind = Kind::DisablePhoneUnlock;
                sheet.name = name;
            }
            Open::Import => {
                sheet.kind = Kind::Import;
                // Not without a profile folder: nothing is looked for relative to the program's.
                if complete(home, home.starts_with('/')) {
                    sheet.ssh_keys = discover_ssh_keys(&Path::new(home).join(".ssh"), &sheet.had);
                }
            }
            Open::Edit(key) => {
                let Some(key) = view.keys.iter().find(|k| k.key == key) else { return false };
                sheet.kind = Kind::Edit;
                sheet.name.clone_from(&key.name);
                sheet.time = key.time;
                sheet.end_on_lock = key.end_on_lock;
                sheet.shared = key.shared;
                // By host key: known_hosts may have another name for the same server.
                for tick in &mut sheet.servers {
                    tick.ticked = key.servers.iter().any(|s| s.key == tick.server.key);
                }
                let known = |s: &&ServerView| view.servers.iter().any(|v| v.key == s.key);
                let own = key.servers.iter().filter(|s| !known(s));
                sheet.servers.extend(own.map(|s| Tick { server: s.clone(), ticked: true }));
            }
            Open::Remove(key) => {
                let Some(key) = view.keys.iter().find(|k| k.key == key) else { return false };
                sheet.kind = Kind::Remove;
                sheet.name.clone_from(&key.name);
            }
            Open::Restore(file) => {
                let Some(removed) = view.removed.iter().find(|r| r.file == file) else { return false };
                sheet.kind = Kind::Restore;
                sheet.name.clone_from(&removed.name);
            }
        }
        self.sheet = Some(sheet);
        true
    }

    pub fn set_name(&mut self, name: &str) {
        if let Some(s) = self.edit() {
            // The window writes back what it was told to show; that is not typing.
            s.name_edited |= s.name != name;
            s.name = name.into();
            s.suggest();
        }
    }

    pub fn set_path(&mut self, path: &str) {
        if let Some(s) = self.edit()
            && s.path != path
        {
            s.path = path.into();
            s.path_edited = true;
            if s.kind == Kind::Import {
                s.use_file();
            }
        }
    }

    /// A key from the clipboard takes the file's place, if it is one keygate can import.
    pub fn set_pasted(&mut self, pem: Zeroizing<String>, history_warning: Option<String>) {
        let Some(s) = self.edit().filter(|s| s.kind == Kind::Import) else { return };
        let why = match inspect_openssh(&pem) {
            Ok(key) if s.had.contains(&key.public) => "Keygate already has this key.",
            Ok(key) => {
                s.clear_source();
                s.path.clear();
                s.pasted = Some(Secret(pem));
                s.pasted_fingerprint = Some(key.fingerprint);
                s.encrypted = key.encrypted;
                s.clipboard_warning = history_warning;
                s.fill_name(&key.comment);
                s.note = Note::None;
                return;
            }
            Err(ImportError::NotEd25519) => "Only Ed25519 keys can be used.",
            Err(_) => "The clipboard has no OpenSSH private key.",
        };
        s.note = Note::Error(why.into());
    }

    /// Forgets the pasted key.
    pub fn clear_pasted(&mut self) {
        if let Some(s) = self.edit() {
            s.clear_source();
        }
    }

    /// The key at this place in [`Sheet::ssh_keys`].
    pub fn pick_ssh(&mut self, index: usize) {
        let path = self.sheet.as_ref().and_then(|s| s.ssh_keys.get(index)).and_then(|k| k.path.to_str());
        if let Some(path) = path.map(str::to_owned) {
            self.set_path(&path);
        }
    }

    pub fn set_passphrase(&mut self, passphrase: Zeroizing<String>) {
        if let Some(s) = self.edit() {
            s.passphrase = Secret(passphrase);
        }
    }

    /// From the result of an import straight to the next one.
    pub fn import_another(&mut self, view: &KeysView, home: &Path) {
        let imported = |s: &&mut Sheet| s.outcome.as_ref().is_some_and(|o| o.did == Did::Imported);
        let Some(appeared) = self.edit().filter(imported).map(|s| s.appeared) else { return };
        if !self.locked {
            self.sheet = None;
            self.open(Open::Import, view, &home.to_string_lossy(), appeared);
        }
    }

    pub fn tick(&mut self, at: usize, ticked: bool) {
        if let Some(tick) = self.edit().and_then(|s| s.servers.get_mut(at)) {
            tick.ticked = ticked;
        }
    }

    pub fn set_time(&mut self, time: WindowTime) {
        if let Some(s) = self.edit() {
            s.time = time;
        }
    }

    pub fn set_lock(&mut self, on: bool) {
        if let Some(s) = self.edit() {
            s.end_on_lock = on;
        }
    }

    pub fn set_shared(&mut self, on: bool) {
        if let Some(s) = self.edit() {
            s.shared = on;
        }
    }

    pub fn set_backup(&mut self, on: bool) {
        if let Some(s) = self.edit() {
            s.backup = on;
            s.suggest();
        }
    }

    /// The page's action button.
    pub fn submit(&mut self, now: Duration) -> Option<Msg> {
        let ticket = self.tickets + 1;
        let sheet = self.edit().filter(|s| now >= s.appeared + DEAF)?;
        let job = match sheet.job_of() {
            Ok(job) => job?,
            Err(why) => {
                sheet.note = Note::Error(why.into());
                return None;
            }
        };
        sheet.job = Some(ticket);
        sheet.note = Note::None;
        sheet.sent_pasted = sheet.pasted.is_some();
        sheet.passphrase = Secret::default();
        self.tickets = ticket;
        Some(Msg::Manage { ticket, job })
    }

    /// "Delete the file" on the result page. First click arms confirmation and restarts the tap-delay guard.
    pub fn delete_file(&mut self, now: Duration) -> Option<Msg> {
        let ticket = self.tickets + 1;
        let sheet = self.edit().filter(|s| now >= s.appeared + DEAF)?;
        let outcome = sheet.outcome.as_mut().filter(|o| !o.deleted && o.file.is_some())?;
        if !outcome.confirm_delete {
            outcome.confirm_delete = true;
            sheet.appeared = now;
            return None;
        }
        let (key, file) = (outcome.key, outcome.file.clone()?);
        sheet.job = Some(ticket);
        sheet.note = Note::None;
        self.tickets = ticket;
        Some(Msg::DeleteFile { ticket, key, file })
    }

    /// Cancel, Esc and the X. While a job is out the form stays, as the job may still have made a key.
    pub fn cancel(&mut self) -> Cancel {
        match &self.sheet {
            None => Cancel::Nothing,
            Some(Sheet { job: Some(ticket), .. }) => Cancel::Send(*ticket),
            Some(Sheet { kind: Kind::Scan, .. }) => {
                self.sheet = None;
                Cancel::StopPairing
            }
            Some(Sheet { open: Open::Pair { offer, .. }, .. }) => {
                let offer = *offer;
                self.sheet = None;
                Cancel::Refuse(offer)
            }
            Some(_) => {
                self.sheet = None;
                Cancel::Closed
            }
        }
    }

    /// The pairing that the form shows is not waiting any more.
    pub fn offer_gone(&mut self) {
        if let Some(s) = self.sheet.as_mut().filter(|s| s.kind == Kind::Pair && s.job.is_none()) {
            s.ended = true;
            s.note = Note::Error(ENDED.into());
        }
    }

    /// What the bridge says goes into the QR code; `None`: the code does not count any more.
    pub fn scan(&mut self, view: Option<ScanView>) {
        let Some(s) = self.sheet.as_mut().filter(|s| s.kind == Kind::Scan) else { return };
        match view {
            Some(view) => {
                s.scan_returning = false;
                if view.manual_error.is_none() {
                    s.scan_step = ScanStep::Qr;
                }
                (s.scan, s.ended, s.note) = (view, false, Note::None);
            }
            None => {
                if s.scan_returning {
                    s.scan_returning = false;
                    return;
                }
                (s.scan, s.ended) = (ScanView::starting(), true);
                s.note = Note::Error(ENDED.into());
            }
        }
    }

    pub fn init_scan_mode(&mut self, mode: ConnectMode, custom: String) {
        if let Some(s) = self.sheet.as_mut().filter(|s| s.kind == Kind::Scan) {
            s.scan_mode = mode;
            s.scan_custom = custom;
        }
    }

    pub fn set_scan_mode(&mut self, mode: ConnectMode) {
        if let Some(s) = self.sheet.as_mut().filter(|s| s.kind == Kind::Scan) {
            s.scan_mode = mode;
            s.scan.manual_error = None;
        }
    }

    pub fn set_scan_custom(&mut self, text: &str) {
        if let Some(s) = self.sheet.as_mut().filter(|s| s.kind == Kind::Scan) {
            s.scan_custom = text.to_owned();
        }
    }

    pub fn back_to_choose(&mut self) {
        if let Some(s) = self.sheet.as_mut().filter(|s| s.kind == Kind::Scan) {
            s.scan_step = ScanStep::Choose;
            s.scan_returning = true;
            s.scan = ScanView::starting();
            s.ended = false;
            s.note = Note::None;
        }
    }

    /// The system's file dialog was asked for. True: open it.
    pub fn browse(&mut self) -> bool {
        match self.edit().filter(|s| s.kind == Kind::Import) {
            Some(s) => {
                s.picking = true;
                true
            }
            None => false,
        }
    }

    /// The dialog could not be opened.
    pub fn browse_failed(&mut self, why: String) {
        if let Some(s) = &mut self.sheet {
            (s.picking, s.note) = (false, Note::Error(why));
        }
    }

    /// The dialog ended; `None` if it was cancelled.
    pub fn picked(&mut self, path: Option<String>) {
        if let Some(s) = self.sheet.as_mut().filter(|s| s.picking) {
            s.picking = false;
            if let Some(path) = path {
                (s.path, s.path_edited) = (path, true);
                s.use_file();
            }
        }
    }

    /// False: not about the job of this form.
    pub fn news(&mut self, ticket: u64, news: News, view: &KeysView, now: Duration) -> bool {
        let Some(sheet) = self.sheet.as_mut().filter(|s| s.job == Some(ticket)) else { return false };
        match news {
            News::Waiting => {
                sheet.hello = true;
                sheet.note = Note::Waiting;
                return true;
            }
            News::Failed(why) | News::Warning(why) => {
                sheet.note = Note::Error(why);
                if let Some(outcome) = &mut sheet.outcome {
                    outcome.confirm_delete = false;
                }
            }
            News::Done { did: Did::FileDeleted, .. } => {
                sheet.note = Note::Deleted;
                if let Some(outcome) = &mut sheet.outcome {
                    outcome.confirm_delete = false;
                    outcome.deleted = true;
                }
            }
            News::Done { did: did @ (Did::Created | Did::Imported), key, file } => {
                let line = view.keys.iter().find(|k| k.key == key).map(|k| k.public_line.clone()).unwrap_or_default();
                let imported_from_clipboard = sheet.sent_pasted;
                (sheet.pasted, sheet.pasted_fingerprint, sheet.encrypted) = (None, None, false);
                sheet.outcome = Some(Outcome {
                    did,
                    key,
                    public_line: line,
                    file,
                    confirm_delete: false,
                    deleted: false,
                    imported_from_clipboard,
                });
                (sheet.kind, sheet.note, sheet.appeared) = (Kind::Result, Note::None, now);
            }
            News::Done { .. } | News::Ok => {
                self.sheet = None;
                return true;
            }
        }
        (sheet.job, sheet.hello) = (None, false);
        self.lock(self.locked);
        true
    }
}

impl Sheet {
    /// The pages that a locked vault leaves open.
    fn stays_locked(&self) -> bool {
        matches!(self.kind, Kind::Unpair | Kind::DisablePhoneUnlock | Kind::Result)
    }

    /// What the form was opened for.
    pub fn opened_for(&self) -> &Open {
        &self.open
    }

    /// Wipes the pasted key and the passphrase.
    fn clear_source(&mut self) {
        (self.pasted, self.pasted_fingerprint, self.clipboard_warning) = (None, None, None);
        (self.passphrase, self.encrypted) = (Secret::default(), false);
    }

    /// The path of the file to import changed: looks at what is there now.
    fn use_file(&mut self) {
        self.clear_source();
        let path = clean_path(&self.path);
        let file = Path::new(path);
        let small = |m: std::fs::Metadata| m.is_file() && m.len() <= MAX_KEY_TEXT;
        let key = (complete(path, self.downloads.starts_with('/')) && file.metadata().is_ok_and(small))
            .then(|| files::read_secret(file, MAX_KEY_TEXT).ok())
            .flatten()
            .and_then(|text| inspect_openssh(&text).ok());
        let Some(key) = key else { return self.fill_name("") };
        self.encrypted = key.encrypted;
        let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
        let stem = name.rsplit_once('.').map(|(stem, _)| stem).filter(|stem| !stem.is_empty()).unwrap_or(name).to_owned();
        self.fill_name(if key.comment.trim().is_empty() { &stem } else { &key.comment });
    }

    /// Fills in the name, unless one was typed.
    fn fill_name(&mut self, name: &str) {
        if !self.name_edited || self.name.trim().is_empty() {
            self.name = clean(name).trim().chars().take(MAX_KEY_NAME).collect();
        }
    }

    /// Keeps the backup's path in step with the name.
    fn suggest(&mut self) {
        if self.kind == Kind::New && self.backup && !self.path_edited {
            let sep = if self.downloads.starts_with('/') { '/' } else { '\\' };
            self.path = format!("{}{sep}{}.key", self.downloads, file_name(&self.name));
        }
    }

    /// Whether the key can be shared: only with a server. Without one it is only ever allowed once.
    pub fn shareable(&self) -> bool {
        self.servers.iter().any(|t| t.ticked)
    }

    fn form(&self) -> Form {
        let servers = self.servers.iter().filter(|t| t.ticked).map(|t| t.server.key.clone()).collect();
        let shared = self.shared && self.shareable();
        Form { name: self.name.clone(), time: self.time, end_on_lock: self.end_on_lock, shared, servers }
    }

    /// `Ok(None)`: the page has no job. `Err`: what the broker cannot tell; the rest it checks itself.
    fn job_of(&self) -> Result<Option<Job>, &'static str> {
        let path = |empty| {
            let path = clean_path(&self.path);
            let unix = self.downloads.starts_with('/');
            match () {
                () if path.is_empty() => Err(empty),
                () if !complete(path, unix) => Err("Give the full path of the file."),
                () => Ok(PathBuf::from(path)),
            }
        };
        Ok(Some(match (self.kind, &self.open) {
            (Kind::New, _) => {
                let backup = self.backup.then(|| path("Choose where to save the backup.")).transpose()?;
                Job::New { form: self.form(), backup }
            }
            (Kind::Import, _) => {
                let source = match &self.pasted {
                    Some(pem) => ImportSource::Pasted(pem.clone()),
                    None => ImportSource::File(path("Choose the key file.")?),
                };
                // Checked here as well, as a paste does not survive the broker's no.
                if self.encrypted && self.passphrase.0.is_empty() {
                    return Err("Enter the key's passphrase.");
                }
                if self.pasted.is_some() && self.name.trim().is_empty() {
                    return Err("Give the key a name.");
                }
                let passphrase = self.encrypted.then(|| self.passphrase.clone());
                Job::Import { form: self.form(), source, passphrase }
            }
            (Kind::Edit, Open::Edit(key)) => Job::Edit { key: *key, form: self.form() },
            (Kind::Remove, Open::Remove(key)) => Job::Remove { key: *key },
            (Kind::Restore, Open::Restore(file)) => Job::Restore { file: file.clone() },
            (Kind::Pair, Open::Pair { offer, .. }) => Job::Pair { offer: *offer },
            (Kind::Unpair, Open::Unpair { .. }) => Job::Unpair,
            (Kind::DisablePhoneUnlock, Open::DisablePhoneUnlock { .. }) => Job::DisablePhoneUnlock,
            _ => return Ok(None),
        }))
    }
}

/// A key's name as the name of a file, without an extension.
pub fn file_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '-' } else { c })
        .skip_while(|c| *c == ' ')
        .take(MAX_KEY_NAME)
        .collect();
    // Windows drops dots and spaces at the end.
    let safe = safe.trim_end_matches(['.', ' ']);
    if safe.chars().all(|c| c == '.') {
        return "key".into();
    }
    // These name devices, also with an extension.
    let stem = safe.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    let numbered = ["COM", "LPT"].iter().any(|p| {
        let mut rest = stem.strip_prefix(p).unwrap_or_default().chars();
        matches!((rest.next(), rest.next()), (Some('1'..='9' | '¹' | '²' | '³'), None))
    });
    match numbered || ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str()) {
        true => format!("_{safe}"),
        false => safe.into(),
    }
}

/// A typed or pasted path: Explorer's "Copy as path" puts it in quotes.
pub fn clean_path(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix('"').and_then(|t| t.strip_suffix('"')).map_or(text, str::trim)
}

/// Full path: `/…` on Unix, or drive/UNC on Windows, so nothing is resolved relative to the program's folder.
fn complete(path: &str, unix: bool) -> bool {
    if unix {
        return path.starts_with('/') && path.len() > 1;
    }
    let bytes = path.as_bytes();
    let slash = |b: &u8| matches!(b, b'\\' | b'/');
    let drive = bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && slash(&bytes[2]);
    drive || (bytes.len() > 2 && slash(&bytes[0]) && slash(&bytes[1]))
}

/// Which key's copy button was last used.
#[derive(Clone, Copy, Debug, Default)]
pub struct Copied(Option<([u8; 32], Duration)>);

impl Copied {
    pub fn set(&mut self, key: [u8; 32], now: Duration) {
        self.0 = Some((key, now + COPIED));
    }

    pub fn shows(&self, key: [u8; 32], now: Duration) -> bool {
        self.0.is_some_and(|(k, until)| k == key && now < until)
    }
}
