//! Where a session's helper is found: `$XDG_RUNTIME_DIR/keygate/`, which only this user can enter. There is no fallback.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::session::Leader;
use crate::sys;

/// Checks that `path` is a folder, not a link to one, of this user and closed to everyone else.
pub fn private(path: &Path) -> Result<(), String> {
    let found = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !found.is_dir() || found.uid() != sys::uid() || found.mode() & 0o077 != 0 {
        return Err(format!("{} is not a private folder of this user", path.display()));
    }
    Ok(())
}

pub fn folder() -> Result<PathBuf, String> {
    let base = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| p.is_absolute());
    let base = base.ok_or("XDG_RUNTIME_DIR is not set")?;
    private(&base)?;
    let folder = base.join("keygate");
    match fs::DirBuilder::new().mode(0o700).create(&folder) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(format!("{}: {e}", folder.display())),
        _ => private(&folder)?,
    }
    Ok(folder)
}

/// The file name, without extension, of one session's socket and lock. A thread gets one of its own.
pub fn stem(leader: &Leader, thread: Option<&str>) -> String {
    // FNV-1a: only to make a short name; the helper itself compares whole thread ids.
    let hash = thread.unwrap_or("").bytes().fold(0xcbf29ce484222325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100000001b3));
    format!("{}-{}-{hash:016x}", leader.pid, leader.start)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder that is closed to others, but belongs to somebody else.
    #[test]
    fn another_users_folder_is_not_private() {
        let root = fs::metadata("/root").unwrap();
        assert_eq!((root.uid(), root.mode() & 0o077), (0, 0), "this test needs a closed /root and a user other than root");
        assert!(private(Path::new("/root")).unwrap_err().contains("not a private folder"));
    }
}
