//! FIDO2 `hmac-secret` hardware gate for Linux (and Macs without Touch ID).
//!
//! Each call derives a fixed 32-byte salt from `SHA-256("keygate-fido2-salt" || message)` and
//! requires a physical touch (`up=true`, `uv=false` fixed so the PRF output never drifts).

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use keygate_host::broker::{Hello, HelloDone, HelloError, HelloRequest};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const RP_ID: &str = "keygate.local";
const CRED_FILE: &str = "fido2.cred";

/// Low-level FIDO2 CTAP2 transport (real `libfido2` CLI or mock in tests).
pub trait Fido2Runner: Send + Sync + 'static {
    fn devices(&self) -> Result<Vec<String>, String>;
    fn make_credential(&self, device: &str, rp_id: &str, user_id: &[u8; 32]) -> Result<Vec<u8>, String>;
    fn assert_hmac_secret(
        &self,
        device: &str,
        rp_id: &str,
        cred_id: &[u8],
        client_data_hash: &[u8; 32],
        salt: &[u8; 32],
        cancelled: Arc<AtomicBool>,
    ) -> Result<Zeroizing<Vec<u8>>, HelloError>;
}

/// Real `libfido2` CLI runner (`fido2-token`, `fido2-cred`, `fido2-assert`).
#[derive(Clone, Debug, Default)]
pub struct CliFido2Runner;

impl Fido2Runner for CliFido2Runner {
    fn devices(&self) -> Result<Vec<String>, String> {
        let out = Command::new(crate::system_tool("fido2-token"))
            .arg("-L")
            .output()
            .map_err(|e| format!("fido2-token not available (install fido2-tools): {e}"))?;
        if !out.status.success() {
            return Err("fido2-token -L failed".into());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let devices = parse_device_list(&text);
        if devices.is_empty() {
            return Err("no FIDO2 security key found".into());
        }
        Ok(devices)
    }

    fn make_credential(&self, device: &str, rp_id: &str, user_id: &[u8; 32]) -> Result<Vec<u8>, String> {
        let cdh = Base64::encode_string(&Sha256::digest(b"keygate-fido2-make-credential"));
        let uid = Base64::encode_string(user_id);
        let input = format!("{cdh}\n{rp_id}\nkeygate\n{uid}\n");

        let mut child = Command::new(crate::system_tool("fido2-cred"))
            .args(["-M", "-h", device])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("fido2-cred failed to start: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).map_err(|e| format!("fido2-cred stdin: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("fido2-cred wait: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!("fido2-cred failed: {}", err.trim()));
        }
        parse_make_credential_output(&String::from_utf8_lossy(&out.stdout))
    }

    fn assert_hmac_secret(
        &self,
        device: &str,
        rp_id: &str,
        cred_id: &[u8],
        client_data_hash: &[u8; 32],
        salt: &[u8; 32],
        cancelled: Arc<AtomicBool>,
    ) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        let cdh = Base64::encode_string(client_data_hash);
        let cid = Base64::encode_string(cred_id);
        let salt_b64 = Base64::encode_string(salt);
        let input = format!("{cdh}\n{rp_id}\n{cid}\n{salt_b64}\n");

        let mut child = Command::new(crate::system_tool("fido2-assert"))
            .args(["-G", "-h", "-t", "up=true", "-t", "uv=false", device])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| HelloError::Failed)?;
        if let Some(mut stdin) = child.stdin.take()
            && stdin.write_all(input.as_bytes()).is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(HelloError::Failed);
        }
        loop {
            if cancelled.load(Ordering::Acquire) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HelloError::Cancelled);
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return Err(HelloError::Cancelled);
                    }
                    let mut stdout = Zeroizing::new(String::new());
                    if let Some(mut out) = child.stdout.take() {
                        let _ = std::io::Read::read_to_string(&mut out, &mut stdout);
                    }
                    return parse_assert_hmac_output(&stdout).ok_or(HelloError::Failed);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HelloError::Failed);
                }
            }
        }
    }
}

/// Parses `fido2-cred -M -h` stdout (line 5 is base64 credential ID).
pub fn parse_make_credential_output(stdout: &str) -> Result<Vec<u8>, String> {
    let lines: Vec<&str> = stdout.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let cred_b64 = lines.get(4).ok_or("unexpected fido2-cred output")?;
    let cred = Base64::decode_vec(cred_b64).map_err(|_| "invalid base64 credential id from fido2-cred")?;
    if cred.is_empty() {
        return Err("empty credential id from fido2-cred".into());
    }
    Ok(cred)
}

/// Parses `fido2-assert -G -h` stdout (line 5 is base64 32-byte hmac-secret).
pub fn parse_assert_hmac_output(stdout: &str) -> Option<Zeroizing<Vec<u8>>> {
    let lines: Vec<&str> = stdout.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let secret_b64 = lines.get(4)?;
    let secret = Base64::decode_vec(secret_b64).ok()?;
    if secret.len() != 32 {
        return None;
    }
    Some(Zeroizing::new(secret))
}

/// Derives the deterministic FIDO2 client data hash and 32-byte `hmac-secret` salt from `message`.
pub fn derive_inputs(message: &[u8]) -> ([u8; 32], [u8; 32]) {
    let cdh: [u8; 32] = Sha256::digest([b"keygate-fido2-client".as_slice(), message].concat()).into();
    let salt: [u8; 32] = Sha256::digest([b"keygate-fido2-salt".as_slice(), message].concat()).into();
    (cdh, salt)
}

/// Hardware gate backed by a FIDO2 `hmac-secret` credential stored in `<dir>/fido2.cred`.
pub struct Fido2Gate<R: Fido2Runner = CliFido2Runner> {
    dir: PathBuf,
    runner: Arc<R>,
}

impl Fido2Gate<CliFido2Runner> {
    pub fn new(dir: PathBuf) -> Self {
        Self::with_runner(dir, Arc::new(CliFido2Runner))
    }
}

impl<R: Fido2Runner> Fido2Gate<R> {
    pub fn with_runner(dir: PathBuf, runner: Arc<R>) -> Self {
        Self { dir, runner }
    }

    pub fn cred_path(&self) -> PathBuf {
        self.dir.join(CRED_FILE)
    }

    /// Creates `<dir>/fido2.cred` if it does not already exist. Never overwrites an existing credential.
    pub fn create_credential(&self) -> Result<(), String> {
        let path = self.cred_path();
        if path.exists() {
            let _ = load_cred(&path)?;
            return Ok(());
        }
        let devices = self.runner.devices()?;
        let device = devices.first().ok_or("no FIDO2 security key found")?;
        let user_id: [u8; 32] = Sha256::digest(format!("keygate-user:{}", self.dir.display()).as_bytes()).into();
        let cred = self.runner.make_credential(device, RP_ID, &user_id)?;
        save_cred(&path, &cred)
    }
}

fn load_cred(path: &Path) -> Result<Vec<u8>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let bytes = Base64::decode_vec(text.trim()).map_err(|_| format!("{} is corrupt", path.display()))?;
    if bytes.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(bytes)
}

fn save_cred(path: &Path, cred: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        keygate_unix::socket::ensure_private_dir(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let encoded = format!("{}\n", Base64::encode_string(cred));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("could not save {}: {e}", path.display()))?;
    file.write_all(encoded.as_bytes()).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    file.sync_all().map_err(|e| format!("could not sync {}: {e}", path.display()))?;
    Ok(())
}

struct Fido2Request {
    cancelled: Arc<AtomicBool>,
}

impl HelloRequest for Fido2Request {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

impl<R: Fido2Runner> Hello for Fido2Gate<R> {
    fn sign(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let req = Fido2Request { cancelled: cancelled.clone() };
        let path = self.cred_path();
        let runner = self.runner.clone();
        std::thread::spawn(move || {
            let Ok(cred) = load_cred(&path) else {
                done(Err(HelloError::Failed));
                return;
            };
            let Ok(devices) = runner.devices() else {
                done(Err(HelloError::Failed));
                return;
            };
            let Some(device) = devices.first() else {
                done(Err(HelloError::Failed));
                return;
            };
            let (cdh, salt) = derive_inputs(&message);
            let result = runner.assert_hmac_secret(device, RP_ID, &cred, &cdh, &salt, cancelled);
            done(result);
        });
        Box::new(req)
    }

    fn sign_new(&self, message: Vec<u8>, done: HelloDone) -> Box<dyn HelloRequest> {
        if self.create_credential().is_err() {
            done(Err(HelloError::Failed));
            return Box::new(Fido2Request { cancelled: Arc::new(AtomicBool::new(false)) });
        }
        self.sign(message, done)
    }
}

/// Parses `fido2-token -L` lines (`<device>: vendor=...`), preserving schemes like `ioreg://<id>`.
pub fn parse_device_list(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split_once(": ").map(|(dev, _)| dev).unwrap_or(line).trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse_device_list;

    #[test]
    fn parses_linux_and_macos_fido2_device_paths() {
        let out = "/dev/hidraw0: vendor=0x1050, product=0x0407 (Yubico)\n\
                   ioreg://4294968913: vendor=0x1050, product=0x0407 (Yubico)\n";
        assert_eq!(parse_device_list(out), vec!["/dev/hidraw0", "ioreg://4294968913"]);
    }
}
