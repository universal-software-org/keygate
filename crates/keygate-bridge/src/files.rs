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

/// Writes the whole file or leaves the old one. A failure costs a new pairing or token later, nothing more.
pub fn save(dir: &Path, name: &str, protect: &dyn Protect, plain: &[u8]) -> bool {
    let Some(sealed) = protect.seal(plain) else { return false };
    let part = dir.join(format!("{name}.tmp{}", std::process::id()));
    std::fs::write(&part, sealed).and_then(|()| std::fs::rename(&part, dir.join(name))).is_ok()
}

pub fn load(dir: &Path, name: &str, protect: &dyn Protect) -> Option<Zeroizing<Vec<u8>>> {
    let mut sealed = vec![];
    std::fs::File::open(dir.join(name)).ok()?.take(MAX_FILE).read_to_end(&mut sealed).ok()?;
    protect.open(&sealed)
}

pub fn delete(dir: &Path, name: &str) {
    let _ = std::fs::remove_file(dir.join(name));
}
