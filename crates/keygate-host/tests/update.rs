use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signer, SigningKey};
use keygate_host::update::{MANIFEST_DOMAIN, Manifest, UpdateDecision, UpdateState, decide_update, verify_manifest_with_key};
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
    assert_eq!(
        decide_update(Version::stable(0, 0, 9), &m010, Channel::Stable),
        UpdateDecision::Available(m010.clone())
    );

    // Nightly 0.1.1-nightly.5 switching to Stable when Stable is still 0.1.0 -> WaitingForStable.
    assert_eq!(
        decide_update(Version::nightly(0, 1, 1, 5), &m010, Channel::Stable),
        UpdateDecision::WaitingForStable { current: Version::nightly(0, 1, 1, 5), latest_stable: Version::stable(0, 1, 0) }
    );

    // Once Stable 0.1.1 arrives, Nightly 0.1.1-nightly.5 upgrades cleanly.
    let raw011 = sign_manifest(&sample_body("stable", "0.1.1"), &stable_key);
    let m011 = verify_manifest_with_key(&raw011, Channel::Stable, &stable_key.verifying_key().to_bytes()).unwrap();
    assert_eq!(
        decide_update(Version::nightly(0, 1, 1, 5), &m011, Channel::Stable),
        UpdateDecision::Available(m011)
    );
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
