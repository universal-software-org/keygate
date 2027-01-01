//! Signed update manifest verification, version comparison, and local update state.
//! Zero network code lives here: `keygate-bridge` fetches bytes and this module verifies them.

use std::io::Read;
use std::path::Path;

use base64ct::{Base64, Encoding};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha512};

use crate::cli::is_allowed_url;
use crate::version::{Channel, Version};

/// Domain separator prefixed to the canonical manifest payload before ML-DSA-87 signing/verification.
pub const MANIFEST_DOMAIN: &[u8] = b"keygate-update-v2\0";

/// Byte length of an ML-DSA-87 verifying key (FIPS 204).
pub const MLDSA87_PK_LEN: usize = 2592;

/// Maximum accepted installer download size (64 MiB).
pub const MAX_INSTALLER_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum accepted manifest size (32 KiB; accommodates base64 ML-DSA-87 signature).
pub const MAX_MANIFEST_BYTES: usize = 32 * 1024;

/// Check interval for automatic update checks (24 hours).
pub const CHECK_INTERVAL_SECS: u64 = 86_400;

/// Expected installer filename on Windows.
pub const WINDOWS_INSTALLER: &str = "keygate-setup.exe";

/// Optional build-time hex ML-DSA-87 public keys (5184 hex chars = 2592 bytes).
/// CI embeds `KEYGATE_UPDATE_PUBKEY_STABLE` and `KEYGATE_UPDATE_PUBKEY_NIGHTLY` for official releases.
pub fn embedded_public_key(channel: Channel) -> Option<Box<[u8; MLDSA87_PK_LEN]>> {
    let hex = match channel {
        Channel::Stable => option_env!("KEYGATE_UPDATE_PUBKEY_STABLE"),
        Channel::Nightly => option_env!("KEYGATE_UPDATE_PUBKEY_NIGHTLY"),
    }?;
    decode_hex_pk(hex)
}

fn decode_hex_pk(hex: &str) -> Option<Box<[u8; MLDSA87_PK_LEN]>> {
    let hex = hex.trim();
    if hex.len() != MLDSA87_PK_LEN * 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Box::new([0u8; MLDSA87_PK_LEN]);
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub channel: Channel,
    pub version: Version,
    pub installer: String,
    pub size: u64,
    pub sha512: String,
    pub release_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateDecision {
    Available(Manifest),
    UpToDate { current: Version, latest: Version },
    WaitingForStable { current: Version, latest_stable: Version },
}

/// Verifies `raw` against the channel's embedded ML-DSA-87 public key.
pub fn verify_manifest(raw: &str, expected_channel: Channel) -> Result<Manifest, String> {
    let pubkey = embedded_public_key(expected_channel)
        .ok_or_else(|| format!("this build has no embedded {} update verification key", expected_channel.as_str()))?;
    verify_manifest_with_key(raw, expected_channel, &pubkey)
}

/// Verifies `raw` against an explicit 2592-byte ML-DSA-87 public key.
pub fn verify_manifest_with_key(
    raw: &str,
    expected_channel: Channel,
    pubkey_bytes: &[u8; MLDSA87_PK_LEN],
) -> Result<Manifest, String> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err("update manifest is too large".into());
    }
    let mut payload = String::new();
    let mut sig_b64: Option<&str> = None;

    let mut channel: Option<Channel> = None;
    let mut version: Option<Version> = None;
    let mut installer: Option<String> = None;
    let mut size: Option<u64> = None;
    let mut sha512: Option<String> = None;
    let mut release_url: Option<String> = None;

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or("malformed line in update manifest")?;
        if k == "sig" {
            if sig_b64.is_some() {
                return Err("duplicate signature in update manifest".into());
            }
            sig_b64 = Some(v);
            continue;
        }
        if sig_b64.is_some() {
            return Err("unexpected field after signature in update manifest".into());
        }
        payload.push_str(line);
        payload.push('\n');
        match k {
            "channel" => channel = Some(Channel::parse(v)?),
            "version" => version = Some(Version::parse(v)?),
            "installer" => installer = Some(v.to_owned()),
            "size" => size = Some(v.parse::<u64>().map_err(|_| "invalid size in update manifest")?),
            "sha512" => {
                if v.len() != 128 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("invalid sha512 in update manifest".into());
                }
                sha512 = Some(v.to_ascii_lowercase());
            }
            "release_url" => release_url = Some(v.to_owned()),
            _ => {}
        }
    }

    let sig_b64 = sig_b64.ok_or("missing signature in update manifest")?;
    let sig_bytes = Base64::decode_vec(sig_b64).map_err(|_| "invalid base64 signature in update manifest")?;
    let sig = Signature::<MlDsa87>::try_from(sig_bytes.as_slice()).map_err(|_| "invalid ML-DSA-87 signature length")?;
    let encoded_pk = EncodedVerifyingKey::<MlDsa87>::from(*pubkey_bytes);
    let verifying = VerifyingKey::<MlDsa87>::decode(&encoded_pk);

    let mut signed = Vec::with_capacity(MANIFEST_DOMAIN.len() + payload.len());
    signed.extend_from_slice(MANIFEST_DOMAIN);
    signed.extend_from_slice(payload.as_bytes());
    verifying.verify(&signed, &sig).map_err(|_| "update manifest signature verification failed")?;

    let channel = channel.ok_or("missing channel in update manifest")?;
    if channel != expected_channel {
        return Err(format!("manifest channel {} does not match expected {}", channel.as_str(), expected_channel.as_str()));
    }
    let version = version.ok_or("missing version in update manifest")?;
    let installer = installer.ok_or("missing installer in update manifest")?;
    if installer != WINDOWS_INSTALLER {
        return Err(format!("unexpected installer name: {installer}"));
    }
    let size = size.ok_or("missing size in update manifest")?;
    if size == 0 || size > MAX_INSTALLER_BYTES {
        return Err("installer size in update manifest is out of bounds".into());
    }
    let sha512 = sha512.ok_or("missing sha512 in update manifest")?;
    let release_url = release_url.ok_or("missing release_url in update manifest")?;
    if !is_allowed_url(&release_url) {
        return Err("release_url in update manifest is not an official Keygate URL".into());
    }

    Ok(Manifest { channel, version, installer, size, sha512, release_url })
}

pub fn decide_update(current: Version, manifest: &Manifest, desired_channel: Channel) -> UpdateDecision {
    if manifest.version > current {
        UpdateDecision::Available(manifest.clone())
    } else if current.channel() == Channel::Nightly && desired_channel == Channel::Stable {
        UpdateDecision::WaitingForStable { current, latest_stable: manifest.version }
    } else {
        UpdateDecision::UpToDate { current, latest: manifest.version }
    }
}

/// Persisted update preferences & last-check timestamp in `%LOCALAPPDATA%\keygate\update-state.txt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateState {
    pub auto_check: bool,
    pub channel: Channel,
    pub last_check_unix: u64,
    pub notified_version: Option<String>,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self { auto_check: true, channel: Channel::Stable, last_check_unix: 0, notified_version: None }
    }
}

impl UpdateState {
    const FILE: &'static str = "update-state.txt";

    pub fn load(dir: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(dir.join(Self::FILE)) else {
            return Self::default();
        };
        let mut state = Self::default();
        for line in text.lines() {
            let Some((k, v)) = line.trim().split_once('=') else { continue };
            match k {
                "auto_check" => state.auto_check = v != "false" && v != "0",
                "channel" => {
                    if let Ok(ch) = Channel::parse(v) {
                        state.channel = ch;
                    }
                }
                "last_check_unix" => {
                    if let Ok(ts) = v.parse::<u64>() {
                        state.last_check_unix = ts;
                    }
                }
                "notified_version" if !v.is_empty() => state.notified_version = Some(v.to_owned()),
                _ => {}
            }
        }
        state
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let mut out = format!(
            "auto_check={}\nchannel={}\nlast_check_unix={}\n",
            self.auto_check,
            self.channel.as_str(),
            self.last_check_unix,
        );
        if let Some(ref v) = self.notified_version {
            out.push_str("notified_version=");
            out.push_str(v);
            out.push('\n');
        }
        let tmp = dir.join(format!("{}.tmp", Self::FILE));
        std::fs::write(&tmp, out)?;
        std::fs::rename(&tmp, dir.join(Self::FILE))
    }

    /// True if an automatic background check should run now. Dev builds never auto-check.
    pub fn is_due(&self, now_unix: u64, official_build: bool) -> bool {
        if !official_build || !self.auto_check {
            return false;
        }
        self.last_check_unix == 0 || now_unix >= self.last_check_unix.saturating_add(CHECK_INTERVAL_SECS)
    }
}

/// Verifies the SHA-512 of `reader` against `expected_hex`, enforcing `MAX_INSTALLER_BYTES`.
pub fn verify_reader_sha512<R: Read>(mut reader: R, expected_hex: &str) -> Result<(), String> {
    if expected_hex.len() != 128 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid expected SHA-512".into());
    }
    let mut hasher = Sha512::new();
    let mut buf = [0u8; 32 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("could not read installer: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_INSTALLER_BYTES {
            return Err("installer exceeds maximum allowed size".into());
        }
        hasher.update(&buf[..n]);
    }
    let actual_hex: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if !actual_hex.eq_ignore_ascii_case(expected_hex) {
        return Err(format!("installer SHA-512 mismatch (expected {expected_hex}, got {actual_hex})"));
    }
    Ok(())
}
