//! The lock check and the FIDO2 gate never run a program found through `PATH`, which any program of this user can change.
//! Alone in its own test binary, as it changes the environment of the whole process.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use keygate_linux::fido2::{CliFido2Runner, Fido2Runner};
use keygate_linux::lock::{LogindLock, SessionLock};

#[test]
fn shims_first_on_path_are_not_run() {
    let dir = std::env::temp_dir().join(format!("keygate-path-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    // Each shim leaves a mark when it runs, and answers what the real program would say for an unlocked screen or a key.
    let shim = |name: &str, output: &str| {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\ntouch '{}'\nprintf '{output}'\n", dir.join(format!("{name}.ran")).display()))
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    shim("loginctl", r"LockedHint=no\nActive=yes\n");
    shim("fido2-token", r"/dev/shim: fake key\n");
    let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default());
    // SAFETY: this test binary has no other test, so no other thread reads the environment meanwhile.
    unsafe { std::env::set_var("PATH", path) };

    LogindLock.is_locked();
    let _ = CliFido2Runner.devices();
    let ran: Vec<_> = ["loginctl", "fido2-token"].into_iter().filter(|name| dir.join(format!("{name}.ran")).exists()).collect();
    fs::remove_dir_all(&dir).unwrap();

    assert!(ran.is_empty(), "these shims on PATH were run: {ran:?}");
}
