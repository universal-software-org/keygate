//! The key folder and the log. Keys are one file each, written atomically; a removed one is set aside for
//! [`KEEP_REMOVED`] seconds. The vault is one more file, and the time it was last unlocked for another. The log is kept
//! [`KEEP`] seconds.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use keygate_core::machine::VaultTime;
use zeroize::Zeroizing;

use crate::broker::LogEntry;
use crate::cmdline::clean;
use crate::store::{MAX_FILE, Record, Settings};
use crate::text::parse_utc;
use crate::vault::{MAX_VAULT, Vault};

/// The log is moved aside past this size, so it uses at most twice this.
pub const MAX_LOG: u64 = 5 * 1024 * 1024;
/// Entries older than this are deleted: 90 days.
pub const KEEP: u64 = 90 * DAY;

/// A removed key is deleted after this: 30 days.
pub const KEEP_REMOVED: u64 = 30 * DAY;

const DAY: u64 = 86_400;
/// Oldest first.
const LOGS: [&str; 2] = ["log.old.txt", "log.txt"];

/// Characters of one field of a log line.
const MAX_FIELD: usize = 100;

fn hex(public: &[u8; 32]) -> String {
    public.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn key_path(dir: &Path, public: &[u8; 32]) -> PathBuf {
    dir.join(format!("{}.key", hex(public)))
}

/// A key file that was set aside.
pub struct Removed {
    /// Its file name.
    pub file: String,
    pub record: Record,
    /// When it was removed, as Unix time.
    pub at: u64,
}

/// The file names of removed keys and when they were removed.
fn removed_names(dir: &Path) -> Vec<(String, u64)> {
    let names = fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
    let mine = names.filter_map(|name| {
        let (key, at) = name.strip_suffix(".removed")?.split_once('-')?;
        let at = at.parse().ok().filter(|_| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))?;
        Some((name, at))
    });
    mine.collect()
}

/// The removed keys that can be read, the latest first.
pub fn removed(dir: &Path) -> Vec<Removed> {
    let read = |(file, at): (String, u64)| Some(Removed { record: read(&dir.join(&file)).ok()?, file, at });
    let mut found: Vec<Removed> = removed_names(dir).into_iter().filter_map(read).collect();
    found.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.file.cmp(&b.file)));
    found
}

/// Takes a key out of use, and keeps its file for [`KEEP_REMOVED`] seconds.
pub fn set_aside(dir: &Path, public: &[u8; 32], now: u64) -> io::Result<()> {
    move_new(&key_path(dir, public), &dir.join(format!("{}-{now}.removed", hex(public))))
}

/// Brings back what [`set_aside`] took. `file` is its [`Removed::file`].
pub fn put_back(dir: &Path, file: &str, public: &[u8; 32]) -> io::Result<()> {
    move_new(&dir.join(file), &key_path(dir, public))
}

/// Renames, but not over another file. Only one keygate runs, so nothing comes between the look and the rename.
fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    if to.symlink_metadata().is_ok() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    fs::rename(from, to)
}

/// Deletes removed keys whose time is over.
pub fn purge_removed(dir: &Path, now: u64) {
    for (file, _) in removed_names(dir).into_iter().filter(|(_, at)| now.saturating_sub(*at) >= KEEP_REMOVED) {
        if let Err(e) = fs::remove_file(dir.join(&file)) {
            eprintln!("keygate: could not delete {file}: {e}");
        }
    }
}

/// Seals, checks that it opens again, and writes.
pub fn seal(dir: &Path, seed: &[u8; 32], settings: Settings, challenge: [u8; 32], signature: &[u8]) -> Result<Record, String> {
    let why = |e| format!("could not make the key file: {e:?}");
    let record = Record::seal(seed, settings, challenge, signature).map_err(why)?;
    Record::decode(&record.encode()).and_then(|r| r.unlock(signature)).map_err(why)?;
    save(dir, &record).map_err(|e| format!("could not write the key file: {e}"))?;
    Ok(record)
}

/// The text of a private key file of at most `limit` bytes.
pub fn read_secret(path: &Path, limit: u64) -> io::Result<Zeroizing<String>> {
    // Room up front, so no copy of the key is left behind by a reallocation.
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit as usize + 64));
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok(Zeroizing::new(text.trim_start_matches('\u{feff}').to_owned()))
}

/// The text of a file, each time it changed since the last call. While it cannot be read, nothing is new.
pub fn watch(path: PathBuf) -> impl FnMut() -> Option<String> + Send {
    let mut last: Option<(SystemTime, u64)> = None;
    move || {
        let about = fs::metadata(&path).ok()?;
        let stamp = (about.modified().ok()?, about.len());
        if last == Some(stamp) {
            return None;
        }
        let text = fs::read_to_string(&path).ok()?;
        last = Some(stamp);
        Some(text)
    }
}

/// Every key file that can be read, and a note for each that cannot.
pub fn load(dir: &Path) -> io::Result<(Vec<Record>, Vec<String>)> {
    let (mut records, mut bad) = (vec![], vec![]);
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((records, bad)),
        Err(e) => return Err(e),
    };
    let mut paths = vec![];
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|x| x == "key") {
            paths.push(path);
        }
    }
    paths.sort();
    for path in paths {
        match read(&path) {
            Ok(record) => records.push(record),
            Err(why) => bad.push(format!("{}: {why}", path.display())),
        }
    }
    Ok((records, bad))
}

pub fn read(path: &Path) -> Result<Record, String> {
    let mut bytes = vec![];
    File::open(path).and_then(|f| f.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes)).map_err(|e| e.to_string())?;
    Record::decode(&bytes).map_err(|_| "not a Keygate key file".into())
}

fn private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn private_options() -> OpenOptions {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts
}

/// Writes the whole file or leaves the old one.
pub fn save(dir: &Path, record: &Record) -> io::Result<()> {
    private_dir(dir)?;
    let path = key_path(dir, &record.public);
    replace(&path, &path.with_extension(format!("tmp{}", std::process::id())), &record.encode())
}

pub fn vault_path(dir: &Path) -> PathBuf {
    dir.join("vault.bin")
}

/// Pairings whose vault file could not be deleted.
fn removed_phones(dir: &Path) -> PathBuf {
    dir.join("removed-phones.txt")
}

fn pairing_hex(pairing: &[u8; 16]) -> String {
    pairing.iter().map(|b| format!("{b:02x}")).collect()
}

/// The time that was picked for the last unlock.
fn time_path(dir: &Path) -> PathBuf {
    dir.join("unlock-hours.txt")
}

/// The time picked last: 20 hours for anything that is not one of the times.
pub fn load_time(dir: &Path) -> VaultTime {
    let mut text = String::new();
    // Longer than any of the times is none of them.
    let read = File::open(time_path(dir)).and_then(|f| f.take(8).read_to_string(&mut text));
    let hours = read.ok().map(|_| text.trim_end());
    let found = VaultTime::ALL.into_iter().find(|t| hours == Some(t.hours().to_string().as_str()));
    found.unwrap_or(VaultTime::Hours20)
}

pub fn save_time(dir: &Path, time: VaultTime) -> io::Result<()> {
    private_dir(dir)?;
    let path = time_path(dir);
    replace(&path, &path.with_extension(format!("tmp{}", std::process::id())), time.hours().to_string().as_bytes())
}

/// The vault. `None`: there is none, it was emptied by [`remove_vault`], or its phone's pairing was marked removed.
pub fn load_vault(dir: &Path) -> Result<Option<Vault>, String> {
    let mut bytes = vec![];
    match File::open(vault_path(dir)) {
        Ok(file) => file.take(MAX_VAULT as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if bytes.is_empty() {
        return Ok(None);
    }
    let vault = Vault::decode(&bytes).map_err(|_| "not a Keygate vault file")?;
    let gone = match fs::read_to_string(removed_phones(dir)) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("could not read removed-phones.txt: {e}")),
    };
    let mine = vault.phone.as_ref().map(|p| pairing_hex(&p.pairing));
    let removed = mine.is_some_and(|mine| gone.lines().any(|line| line == mine));
    Ok((!removed).then_some(vault))
}

/// Writes the whole vault or leaves the old one.
pub fn save_vault(dir: &Path, vault: &Vault) -> io::Result<()> {
    private_dir(dir)?;
    let path = vault_path(dir);
    replace(&path, &path.with_extension(format!("tmp{}", std::process::id())), &vault.encode())
}

/// Notes that this pairing is over, whatever the vault file says.
pub fn mark_removed(dir: &Path, pairing: &[u8; 16]) -> io::Result<()> {
    let mut file = private_options().append(true).create(true).open(removed_phones(dir))?;
    writeln!(file, "{}", pairing_hex(pairing))?;
    file.sync_all()
}

/// Deletes the vault. If it cannot be deleted, it is emptied or else its pairing marked, so that keygate does not take the
/// phone up again; the error says which, for the user.
pub fn remove_vault(dir: &Path, pairing: &[u8; 16]) -> Result<(), String> {
    let path = vault_path(dir);
    let why = match fs::remove_file(&path) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => e,
    };
    let emptied = OpenOptions::new().write(true).truncate(true).open(&path).and_then(|f| f.sync_all());
    let stopped = emptied.or_else(|_| mark_removed(dir, pairing));
    let shown = path.display();
    Err(match stopped {
        Ok(()) => format!("{shown} could not be deleted ({why}). Keygate will not use it."),
        Err(_) => format!("{shown} could not be deleted ({why}). Delete it by hand before Keygate starts again."),
    })
}

fn replace(path: &Path, temporary: &Path, bytes: &[u8]) -> io::Result<()> {
    let written = (|| {
        let mut file = private_options().write(true).create(true).truncate(true).open(temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(temporary, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(temporary);
    }
    written
}

/// Atomically writes `endpoints.txt` in `dir`.
pub fn save_endpoints(dir: &Path, content: &str) -> io::Result<()> {
    private_dir(dir)?;
    replace(&dir.join("endpoints.txt"), &dir.join("endpoints.txt.tmp"), content.as_bytes())
}

/// Moves `endpoints.txt` aside to `endpoints.txt.bak` (preserving any user comments) so auto-discovery resumes.
pub fn backup_endpoints(dir: &Path) -> io::Result<()> {
    let path = dir.join("endpoints.txt");
    match fs::rename(&path, dir.join("endpoints.txt.bak")) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Atomically writes `bridge-mode.txt` (`auto`, `vpn`, or `custom`).
pub fn save_connect_mode(dir: &Path, mode: keygate_wire::ipc::ConnectMode) -> io::Result<()> {
    private_dir(dir)?;
    let text = match mode {
        keygate_wire::ipc::ConnectMode::Auto => "auto\n",
        keygate_wire::ipc::ConnectMode::VpnOnly => "vpn\n",
        keygate_wire::ipc::ConnectMode::Custom => "custom\n",
    };
    replace(&dir.join("bridge-mode.txt"), &dir.join("bridge-mode.txt.tmp"), text.as_bytes())
}

/// Loads the persisted connection mode from `bridge-mode.txt`.
pub fn load_connect_mode(dir: &Path) -> keygate_wire::ipc::ConnectMode {
    if let Ok(text) = fs::read_to_string(dir.join("bridge-mode.txt")) {
        return match text.trim().to_ascii_lowercase().as_str() {
            "vpn" => keygate_wire::ipc::ConnectMode::VpnOnly,
            "custom" => keygate_wire::ipc::ConnectMode::Custom,
            _ => keygate_wire::ipc::ConnectMode::Auto,
        };
    }
    if dir.join("endpoints.txt").is_file() {
        keygate_wire::ipc::ConnectMode::Custom
    } else {
        keygate_wire::ipc::ConnectMode::Auto
    }
}

/// Reads the first non-comment endpoint line from `endpoints.txt` (if any) to pre-fill the custom address box.
pub fn load_first_endpoint(dir: &Path) -> String {
    let Ok(text) = fs::read_to_string(dir.join("endpoints.txt")) else {
        return String::new();
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or_default()
        .to_owned()
}

pub fn append_log(dir: &Path, time: &str, entry: &LogEntry) -> io::Result<()> {
    let field = |text: &str| clean(text).chars().take(MAX_FIELD).collect::<String>();
    let (key, server, session) = (field(&entry.key), field(&entry.server), field(&entry.session));
    let line = format!("{time}\t{key}\t{server}\t{session}\t{}\n", entry.result);
    private_dir(dir)?;
    let path = dir.join("log.txt");
    if fs::metadata(&path).is_ok_and(|m| m.len() + line.len() as u64 > MAX_LOG) {
        fs::rename(&path, dir.join("log.old.txt"))?;
    }
    private_options().append(true).create(true).open(&path)?.write_all(line.as_bytes())
}

/// One line of the log, as History shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Past {
    /// Unix time.
    pub time: u64,
    pub key: String,
    pub server: String,
    pub session: String,
    pub result: String,
}

/// The time a log line starts with.
fn line_time(line: &[u8]) -> Option<u64> {
    let time = line.split(|&b| b == b'\t').next()?;
    parse_utc(std::str::from_utf8(time).ok()?)
}

/// The last [`MAX_LOG`] bytes of a log file, from the start of a line, and whether that is all of it.
fn tail(path: &Path) -> io::Result<(Vec<u8>, bool)> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    let whole = length <= MAX_LOG;
    if !whole {
        file.seek(SeekFrom::Start(length - MAX_LOG))?;
    }
    let mut bytes = vec![];
    file.take(MAX_LOG).read_to_end(&mut bytes)?;
    if !whole {
        let cut = bytes.iter().position(|&b| b == b'\n').map_or(bytes.len(), |at| at + 1);
        bytes.drain(..cut);
    }
    Ok((bytes, whole))
}

/// The entries of the last [`KEEP`] seconds, newest first. A file or line that cannot be read is left out.
pub fn history(dir: &Path, now: u64) -> Vec<Past> {
    let mut found = vec![];
    for name in LOGS {
        let Ok((bytes, _)) = tail(&dir.join(name)) else { continue };
        for line in String::from_utf8_lossy(&bytes).lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            let &[time, key, server, session, result] = fields.as_slice() else { continue };
            let Some(time) = parse_utc(time).filter(|t| now.saturating_sub(*t) <= KEEP) else { continue };
            let [key, server, session, result] = [key, server, session, result].map(clean);
            found.push(Past { time, key, server, session, result });
        }
    }
    found.reverse();
    found
}

/// Deletes the entries older than [`KEEP`]. Lines without a time that can be read stay. Each file is replaced as a whole
/// or left as it was; one larger than keygate makes is left alone.
pub fn trim_log(dir: &Path, now: u64) -> io::Result<()> {
    let mut result = Ok(());
    for name in LOGS {
        let path = dir.join(name);
        let one = (|| {
            let (bytes, whole) = tail(&path)?;
            if !whole {
                return Ok(());
            }
            let fresh = |line: &&[u8]| line_time(line).is_none_or(|t| now.saturating_sub(t) <= KEEP);
            let kept: Vec<u8> = bytes.split_inclusive(|&b| b == b'\n').filter(fresh).flatten().copied().collect();
            if kept.len() == bytes.len() {
                return Ok(());
            }
            replace(&path, &dir.join(format!("{name}.tmp{}", std::process::id())), &kept)
        })();
        match one {
            Err(e) if e.kind() != io::ErrorKind::NotFound => result = Err(e),
            _ => {}
        }
    }
    result
}

/// Writes the log and trims it, at the first call and then once a day. Keep it behind one lock: a line appended while
/// the file is being replaced would be lost.
pub struct LogKeeper {
    dir: PathBuf,
    trimmed: Option<u64>,
}

impl LogKeeper {
    pub fn new(dir: PathBuf) -> LogKeeper {
        LogKeeper { dir, trimmed: None }
    }

    pub fn append(&self, time: &str, entry: &LogEntry) -> io::Result<()> {
        append_log(&self.dir, time, entry)
    }

    pub fn trim_if_due(&mut self, now: u64) {
        if self.trimmed.is_some_and(|at| now >= at && now - at < DAY) {
            return;
        }
        self.trimmed = Some(now);
        if let Err(e) = trim_log(&self.dir, now) {
            eprintln!("keygate: could not trim the log: {e}");
        }
    }
}
