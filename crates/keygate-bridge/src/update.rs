//! Network-only update fetcher for `keygate-bridge`.
//! Fetches the signed `update.txt` manifest or `keygate-setup.exe` from compiled-in GitHub Releases URLs.
//! It makes no version or trust decisions — `keygate-agent` / `keygate` verifies the Ed25519 signature.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use ring::digest::{Context, SHA512};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

const REPO_RELEASES: &str = "https://github.com/universal-software-org/keygate/releases";
const USER_AGENT: &str = "keygate-updater";
const MAX_MANIFEST_BYTES: u64 = 32 * 1024;
const MAX_INSTALLER_BYTES: u64 = 64 * 1024 * 1024;

pub fn manifest_url(channel: &str) -> Result<String, String> {
    match channel {
        "stable" => Ok(format!("{REPO_RELEASES}/latest/download/update.txt")),
        "nightly" => Ok(format!("{REPO_RELEASES}/download/nightly/update.txt")),
        other => Err(format!("unknown channel: {other}")),
    }
}

pub fn installer_url(channel: &str, version: &str) -> Result<String, String> {
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) {
        return Err(format!("invalid version string: {version}"));
    }
    match channel {
        "stable" => Ok(format!("{REPO_RELEASES}/download/v{version}/keygate-setup.exe")),
        "nightly" => Ok(format!("{REPO_RELEASES}/download/nightly/keygate-setup.exe")),
        other => Err(format!("unknown channel: {other}")),
    }
}

fn build_agent(timeout: Duration, allow_http: bool) -> ureq::Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(crate::provider())
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(!allow_http)
        .max_redirects(5)
        .user_agent(USER_AGENT)
        .timeout_global(Some(timeout))
        .build()
        .new_agent()
}

pub fn fetch_manifest(channel: &str) -> Result<String, String> {
    let url = manifest_url(channel)?;
    fetch_manifest_from(&url, false)
}

pub fn fetch_manifest_from(url: &str, allow_http: bool) -> Result<String, String> {
    let agent = build_agent(Duration::from_secs(15), allow_http);
    let mut resp = agent.get(url).call().map_err(|e| format!("could not fetch update manifest: {e}"))?;
    resp.body_mut()
        .with_config()
        .limit(MAX_MANIFEST_BYTES)
        .read_to_string()
        .map_err(|e| format!("could not read update manifest: {e}"))
}

pub fn download_installer(
    channel: &str,
    version: &str,
    out: &Path,
    expected_sha512: &str,
    expected_size: u64,
) -> Result<(), String> {
    let url = installer_url(channel, version)?;
    // Retry once on hash mismatch in case a rolling Nightly release was replaced mid-download.
    match download_to_file_from(&url, out, expected_sha512, expected_size, false) {
        Ok(()) => Ok(()),
        Err(first_err) if first_err.contains("SHA-512 mismatch") => {
            download_to_file_from(&url, out, expected_sha512, expected_size, false)
        }
        Err(e) => Err(e),
    }
}

pub fn download_to_file_from(
    url: &str,
    out: &Path,
    expected_sha512: &str,
    expected_size: u64,
    allow_http: bool,
) -> Result<(), String> {
    if expected_size == 0 || expected_size > MAX_INSTALLER_BYTES {
        return Err("expected installer size out of bounds".into());
    }
    if expected_sha512.len() != 128 || !expected_sha512.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid expected SHA-512".into());
    }
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("could not create staging directory: {e}"))?;
    }
    let tmp = out.with_extension("part");
    let _ = fs::remove_file(&tmp);

    let result = (|| -> Result<(), String> {
        let agent = build_agent(Duration::from_secs(180), allow_http);
        let mut resp = agent.get(url).call().map_err(|e| format!("download failed: {e}"))?;
        let mut reader = resp.body_mut().as_reader().take(expected_size.saturating_add(1));
        let mut file = File::create(&tmp).map_err(|e| format!("could not create staging file: {e}"))?;
        let mut hasher = Context::new(&SHA512);
        let mut buf = [0u8; 32 * 1024];
        let mut total: u64 = 0;

        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("download read error: {e}"))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > expected_size {
                return Err(format!("downloaded file exceeded expected size ({expected_size} bytes)"));
            }
            file.write_all(&buf[..n]).map_err(|e| format!("could not write staging file: {e}"))?;
            hasher.update(&buf[..n]);
        }
        file.sync_all().map_err(|e| format!("could not flush staging file: {e}"))?;
        drop(file);

        if total != expected_size {
            return Err(format!("downloaded size mismatch (expected {expected_size}, got {total})"));
        }
        let digest = hasher.finish();
        let actual_hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if !actual_hex.eq_ignore_ascii_case(expected_sha512) {
            return Err(format!("SHA-512 mismatch (expected {expected_sha512}, got {actual_hex})"));
        }
        fs::rename(&tmp, out).map_err(|e| format!("could not finalize staging file: {e}"))?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(out);
    }
    result
}
