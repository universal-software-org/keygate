use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signer, SigningKey};
use std::io::Read;

use keygate_host::update::{
    MANIFEST_DOMAIN, MAX_INSTALLER_BYTES, Manifest, UpdateDecision, UpdateState, decide_update, embedded_public_key,
    verify_manifest, verify_manifest_with_key, verify_reader_sha256,
};
use keygate_host::version::{Channel, Version};

fn sign_manifest(body: &str, key: &SigningKey) -> String {
    let mut msg = Vec::with_capacity(MANIFEST_DOMAIN.len() + body.len());
    msg.extend_from_slice(MANIFEST_DOMAIN);
    msg.extend_from_slice(body.as_bytes());
    let sig = key.sign(&msg);
    let b64 = Base64::encode_string(&sig.to_bytes());
    format!("{body}sig={b64}\n")
}

fn sample_body(channel: &str, version: &str) -> String {
    format!(
        "channel={channel}\n\
         version={version}\n\
         installer=keygate-setup.exe\n\
         size=2048576\n\
         sha256={}\n\
         release_url=https://github.com/universal-software-org/keygate/releases/tag/v{version}\n",
        "a".repeat(64)
    )
}

#[test]
fn verifies_signed_manifest_and_rejects_tampering_or_wrong_key() {
    let stable_key = SigningKey::from_bytes(&[7u8; 32]);
    let nightly_key = SigningKey::from_bytes(&[9u8; 32]);

    let raw = sign_manifest(&sample_body("stable", "0.2.0"), &stable_key);
    let m: Manifest = verify_manifest_with_key(&raw, Channel::Stable, &stable_key.verifying_key().to_bytes()).unwrap();
    assert_eq!(m.channel, Channel::Stable);
    assert_eq!(m.version, Version::stable(0, 2, 0));
    assert_eq!(m.installer, "keygate-setup.exe");
    assert_eq!(m.size, 2_048_576);
    assert_eq!(m.sha256, "a".repeat(64));

    // Wrong key (Nightly key cannot sign Stable manifest).
    assert!(verify_manifest_with_key(&raw, Channel::Stable, &nightly_key.verifying_key().to_bytes()).is_err());

    // Wrong expected channel.
    assert!(verify_manifest_with_key(&raw, Channel::Nightly, &stable_key.verifying_key().to_bytes()).is_err());

    // Tampered payload fails signature check.
    let tampered = raw.replace("0.2.0", "0.2.1");
    assert!(verify_manifest_with_key(&tampered, Channel::Stable, &stable_key.verifying_key().to_bytes()).is_err());

    // Reject disallowed release_url or installer traversal even if signed.
    let bad_installer = sign_manifest(&sample_body("stable", "0.2.0").replace("keygate-setup.exe", "..\\evil.exe"), &stable_key);
    assert!(verify_manifest_with_key(&bad_installer, Channel::Stable, &stable_key.verifying_key().to_bytes()).is_err());

    let bad_url = sign_manifest(
        &sample_body("stable", "0.2.0").replace("https://github.com/universal-software-org/keygate", "https://evil.example"),
        &stable_key,
    );
    assert!(verify_manifest_with_key(&bad_url, Channel::Stable, &stable_key.verifying_key().to_bytes()).is_err());
}

#[test]
fn update_decisions_follow_semver_and_wait_for_stable_on_channel_switch() {
    let stable_key = SigningKey::from_bytes(&[7u8; 32]);
    let raw = sign_manifest(&sample_body("stable", "0.1.0"), &stable_key);
    let m010 = verify_manifest_with_key(&raw, Channel::Stable, &stable_key.verifying_key().to_bytes()).unwrap();

    // Same version -> UpToDate.
    assert_eq!(
        decide_update(Version::stable(0, 1, 0), &m010, Channel::Stable),
        UpdateDecision::UpToDate { current: Version::stable(0, 1, 0), latest: Version::stable(0, 1, 0) }
    );

    // Older current -> Available.
    assert_eq!(decide_update(Version::stable(0, 0, 9), &m010, Channel::Stable), UpdateDecision::Available(m010.clone()));

    // Nightly 0.1.1-nightly.5 switching to Stable when Stable is still 0.1.0 -> WaitingForStable.
    assert_eq!(
        decide_update(Version::nightly(0, 1, 1, 5), &m010, Channel::Stable),
        UpdateDecision::WaitingForStable { current: Version::nightly(0, 1, 1, 5), latest_stable: Version::stable(0, 1, 0) }
    );

    // Once Stable 0.1.1 arrives, Nightly 0.1.1-nightly.5 upgrades cleanly.
    let raw011 = sign_manifest(&sample_body("stable", "0.1.1"), &stable_key);
    let m011 = verify_manifest_with_key(&raw011, Channel::Stable, &stable_key.verifying_key().to_bytes()).unwrap();
    assert_eq!(decide_update(Version::nightly(0, 1, 1, 5), &m011, Channel::Stable), UpdateDecision::Available(m011));
}

#[test]
fn update_state_persists_and_respects_cadence_and_official_build() {
    let dir = std::env::temp_dir().join(format!("keygate-update-state-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut state = UpdateState::load(&dir);
    assert!(state.auto_check);
    assert_eq!(state.channel, Channel::Stable);
    assert_eq!(state.last_check_unix, 0);
    assert!(!state.is_due(1_000_000, false), "dev builds never auto-check");
    assert!(state.is_due(1_000_000, true));

    state.auto_check = false;
    state.channel = Channel::Nightly;
    state.last_check_unix = 1_000_000;
    state.notified_version = Some("0.1.1-nightly.3".into());
    state.save(&dir).unwrap();

    let loaded = UpdateState::load(&dir);
    assert_eq!(loaded, state);
    assert!(!loaded.is_due(2_000_000, true), "auto_check=false disables check");

    let mut reenabled = loaded;
    reenabled.auto_check = true;
    assert!(!reenabled.is_due(1_000_000 + 86_399, true));
    assert!(reenabled.is_due(1_000_000 + 86_400, true));

    let _ = std::fs::remove_dir_all(&dir);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn installer_hash_must_match_the_manifest() {
    let installer = b"keygate installer bytes";
    let other = "6c8e4e7d1b8e2b6a9f3f4c1e0d2a5b7c9e1f3a5b7d9e1c3a5f7b9d1e3c5a7f9b";
    let actual = {
        use sha2::{Digest, Sha256};
        hex(&Sha256::digest(installer))
    };
    assert_ne!(other, actual);

    assert!(verify_reader_sha256(&installer[..], &actual).is_ok());
    assert!(verify_reader_sha256(&installer[..], &actual.to_uppercase()).is_ok());

    let err = verify_reader_sha256(&installer[..], other).unwrap_err();
    assert!(err.contains("mismatch"), "{err}");
    let mut changed = installer.to_vec();
    changed[0] ^= 1;
    assert!(verify_reader_sha256(&changed[..], &actual).is_err());
    assert!(verify_reader_sha256(&installer[..installer.len() - 1], &actual).is_err());

    for bad in ["", "abc", &actual[..63], &format!("{}g", &actual[..63]), &format!("{actual}0")] {
        assert_eq!(verify_reader_sha256(&installer[..], bad).unwrap_err(), "invalid expected SHA-256", "{bad:?}");
    }
}

#[test]
fn installer_over_the_size_limit_is_refused() {
    let too_big = std::io::repeat(0).take(MAX_INSTALLER_BYTES + 1);
    let err = verify_reader_sha256(too_big, &"0".repeat(64)).unwrap_err();
    assert!(err.contains("maximum allowed size"), "{err}");
}

/// CI's coverage job builds with these keys' public halves embedded:
/// KEYGATE_UPDATE_PUBKEY_STABLE=ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c
/// KEYGATE_UPDATE_PUBKEY_NIGHTLY=fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618
/// Other builds have no key or the release key; the test holds for all of them.
#[test]
fn manifests_are_checked_against_the_key_built_in() {
    let cases = [
        (Channel::Stable, "stable", 7u8, option_env!("KEYGATE_UPDATE_PUBKEY_STABLE")),
        (Channel::Nightly, "nightly", 9u8, option_env!("KEYGATE_UPDATE_PUBKEY_NIGHTLY")),
    ];
    for (channel, name, seed, built_in) in cases {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let version = if channel == Channel::Stable { "0.2.0" } else { "0.2.0-nightly.1" };
        let raw = sign_manifest(&sample_body(name, version), &key);
        let embedded = embedded_public_key(channel);
        match built_in {
            None => {
                assert_eq!(embedded, None);
                let err = verify_manifest(&raw, channel).unwrap_err();
                assert!(err.contains("no embedded"), "{err}");
            }
            Some(text) => {
                assert_eq!(embedded.map(|k| hex(&k)), Some(text.trim().to_lowercase()), "{name} key decodes as built");
                let ours = embedded == Some(key.verifying_key().to_bytes());
                assert_eq!(verify_manifest(&raw, channel).is_ok(), ours, "{name}");
            }
        }
    }
}
