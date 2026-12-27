//! The two files the bridge keeps in keygate's folder: its certificate with the key, and the phone's push token. Both
//! are sealed for the Windows user (DPAPI), so another account and a copy of the disk get nothing from them. Programs of
//! this user can open them: with the key they could pose as the bridge, which approves nothing.

use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

/// Larger than either file.
const MAX_FILE: u64 = 16 * 1024;
pub use keygate_wire::ipc::CERT_FILE as CERTIFICATE;
pub use keygate_wire::ipc::TOKEN_FILE as PUSH_TOKEN;

/// Encrypting for the user who runs this.
pub trait Protect: Send + Sync {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>>;
    fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>>;
}

/// No encryption, for tests.
pub struct Plain;

impl Protect for Plain {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        Some(plain.to_vec())
    }
    fn open(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        Some(Zeroizing::new(sealed.to_vec()))
    }
}

/// Writes the whole file or leaves the old one (0600 on Unix). A failure costs a new pairing or token later, nothing more.
pub fn save(dir: &Path, name: &str, protect: &dyn Protect, plain: &[u8]) -> bool {
    use std::io::Write;
    let Some(sealed) = protect.seal(plain) else { return false };
    let part = dir.join(format!("{name}.tmp{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&part)
        .and_then(|mut f| f.write_all(&sealed))
        .and_then(|()| std::fs::rename(&part, dir.join(name)))
        .is_ok()
}

pub fn load(dir: &Path, name: &str, protect: &dyn Protect) -> Option<Zeroizing<Vec<u8>>> {
    let mut sealed = vec![];
    std::fs::File::open(dir.join(name)).ok()?.take(MAX_FILE).read_to_end(&mut sealed).ok()?;
    protect.open(&sealed)
}

pub fn delete(dir: &Path, name: &str) {
    let _ = std::fs::remove_file(dir.join(name));
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn saved_files_are_owner_only_on_unix() {
        let dir = std::env::temp_dir().join(format!("keygate-bridge-perms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(save(&dir, "secret", &Plain, b"hello"));
        assert_eq!(std::fs::metadata(dir.join("secret")).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
