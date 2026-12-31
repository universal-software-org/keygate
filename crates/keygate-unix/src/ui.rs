//! Unix `keygate-ui` binary spawning and display detection, re-exporting the shared runner from `keygate_host`.

use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::thread;
use std::time::Duration;

pub use keygate_host::ui_runner::{UiChild, UiRunnerHandle, UiSpawn, start_ui_runner, window_from_secs};

/// Spawns the `keygate-ui` binary located beside the current executable.
pub struct UiBinary(pub PathBuf);

impl UiBinary {
    pub fn beside_this_program() -> io::Result<UiBinary> {
        let path = std::env::current_exe()?.with_file_name("keygate-ui");
        if path.is_file() {
            Ok(UiBinary(path))
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, format!("keygate-ui not found at {}", path.display())))
        }
    }
}

impl UiSpawn for UiBinary {
    fn spawn(&mut self) -> io::Result<UiChild> {
        let (input, output, mut child) = crate::child::spawn_piped_child(&self.0, Stdio::inherit())?;
        let reap = Box::new(move |grace: Duration| {
            let deadline = std::time::Instant::now() + grace;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if std::time::Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                }
            }
        });
        Ok(UiChild { input: Box::new(input), output: Box::new(output), reap })
    }
}

/// Returns true when a graphical desktop display is likely available.
pub fn has_display() -> bool {
    if cfg!(target_os = "macos") {
        return true;
    }
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
}
