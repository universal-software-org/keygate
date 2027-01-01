//! The messages between keygate and its bridge: what one side writes the other reads, and nothing else is read.

use keygate_wire::ipc::*;
use keygate_wire::{WireError, read_frame};
use proptest::prelude::*;

fn ask() -> Ask {
    Ask {
        id: [1; 16],
        nonce: [2; 32],
        bind: Some(vec![3; 40]),
        sign: vec![4; 90],
        proof: Some("kg1.a.b".into()),
        command: "ssh.exe tower".into(),
        window: 3600,
        shared: true,
        left_ms: 99_000,
    }
}

fn to_bridge() -> Vec<ToBridge> {
    let server = Server { name: "tower".into(), key: vec![5; 51] };
    vec![
        ToBridge::Start { dir: r"C:\Users\x\AppData\Local\keygate".into() },
        ToBridge::Phone(None),
        ToBridge::Phone(Some(Phone { pairing: [6; 16], connection: [4; 97] })),
        ToBridge::Ask(ask()),
        ToBridge::Ask(Ask { bind: None, proof: None, window: 0, shared: false, ..ask() }),
        ToBridge::Closed { id: [1; 16], signed: true },
        ToBridge::Closed { id: [1; 16], signed: false },
        ToBridge::NotAccepted { id: [1; 16] },
        ToBridge::NotInVault { key: [7; 32], locked: true },
        ToBridge::Vault { open_secs: None, missing: 0 },
        ToBridge::Vault { open_secs: Some(71_999), missing: 2 },
        ToBridge::Keys(vec![KeyInfo { public: [8; 32], name: "tower key".into(), servers: vec![server] }]),
        ToBridge::Keys(vec![]),
        ToBridge::StartPairing { secret: [9; 32], left_ms: 120_000 },
        ToBridge::EndPairing,
        ToBridge::AskUnlock,
        ToBridge::UnlockOver,
        ToBridge::WarmOffer(None),
        ToBridge::WarmOffer(Some(WarmOffer {
            epoch: 7,
            ciphertext: vec![3; 256],
            host_p384_pub: [4; 97],
            host_mlkem_ek: vec![5; 1568],
            nonce: [9; 32],
            left_secs: 3600,
        })),
    ]
}

fn from_bridge() -> Vec<FromBridge> {
    let attempt = Attempt {
        secret: vec![1; 32],
        fingerprint: vec![2; 32],
        address: "100.64.0.1:7390".into(),
        approval: vec![4; 65],
        connection: vec![4; 65],
        name: "Pixel".into(),
        unlock: Some(vec![5; 294]),
    };
    vec![
        FromBridge::Listening {
            fingerprint: [2; 32],
            address: "192.168.1.10:7390,pc.local:7390".into(),
            reach: Reach::Ready,
            transports: vec![Transport::Lan, Transport::Mdns],
            hints: vec![NetHint::EndpointsTruncated],
        },
        FromBridge::Listening {
            fingerprint: [0; 32],
            address: String::new(),
            reach: Reach::NeedsSetup,
            transports: vec![],
            hints: vec![NetHint::PublicLan, NetHint::DomainLan, NetHint::PublicVpn { if_index: 23 }],
        },
        FromBridge::Listening {
            fingerprint: [2; 32],
            address: String::new(),
            reach: Reach::ManualInvalid,
            transports: vec![],
            hints: vec![NetHint::ManualInvalid { line: 2 }, NetHint::TailscaleConflict],
        },
        FromBridge::Listening {
            fingerprint: [0; 32],
            address: String::new(),
            reach: Reach::PortTaken,
            transports: vec![],
            hints: vec![],
        },
        FromBridge::Pair(attempt),
        FromBridge::Approve { id: [1; 16], choice: 900, signature: vec![3; 71] },
        FromBridge::Deny { id: [1; 16] },
        FromBridge::Push { ready: false },
        FromBridge::WarmUnlock {
            epoch: 4,
            ephemeral_pub: [4; 97],
            kem_ciphertext: vec![6; 1568],
            ciphertext: vec![7; 76],
        },
        FromBridge::LockVault,
    ]
}

/// The payload of a frame, checking its length prefix.
fn payload(frame: &[u8]) -> &[u8] {
    let (length, payload) = frame.split_first_chunk::<4>().unwrap();
    assert_eq!(u32::from_be_bytes(*length) as usize, payload.len());
    payload
}

#[test]
fn every_message_comes_back_as_it_was_sent() {
    for message in to_bridge() {
        assert_eq!(ToBridge::decode(payload(&message.encode().unwrap())), Ok(message));
    }
    for message in from_bridge() {
        assert_eq!(FromBridge::decode(payload(&message.encode().unwrap())), Ok(message));
    }
}

#[test]
fn every_truncation_and_extension_is_refused() {
    let check = |frame: Vec<u8>, decode: &dyn Fn(&[u8]) -> bool| {
        let whole = payload(&frame);
        for length in 0..whole.len() {
            assert!(!decode(&whole[..length]), "{length} of {}", whole.len());
        }
        assert!(!decode(&[whole, &[0]].concat()));
    };
    for message in to_bridge() {
        check(message.encode().unwrap(), &|b| ToBridge::decode(b).is_ok());
    }
    for message in from_bridge() {
        check(message.encode().unwrap(), &|b| FromBridge::decode(b).is_ok());
    }
}

#[test]
fn another_version_and_an_unknown_type_are_refused() {
    let frame = ToBridge::EndPairing.encode().unwrap();
    let mut other = payload(&frame).to_vec();
    other[0] = VERSION + 1;
    assert_eq!(ToBridge::decode(&other), Err(WireError::Version));
    assert_eq!(FromBridge::decode(&[VERSION, 200]), Err(WireError::Format));
    assert_eq!(ToBridge::decode(&[VERSION, 200]), Err(WireError::Format));
}

#[test]
fn fields_and_frames_over_their_limits_are_neither_written_nor_read() {
    let large = [
        ToBridge::Ask(Ask { sign: vec![0; MAX_REQUEST + 1], ..ask() }),
        ToBridge::Ask(Ask { bind: Some(vec![0; MAX_REQUEST + 1]), ..ask() }),
        ToBridge::Ask(Ask { command: "x".repeat(MAX_COMMAND + 1), ..ask() }),
        ToBridge::Keys(vec![KeyInfo { public: [0; 32], name: String::new(), servers: vec![] }; MAX_KEYS + 1]),
    ];
    for message in large {
        assert_eq!(message.encode(), Err(WireError::TooLarge));
    }
    assert_eq!(FromBridge::Approve { id: [0; 16], choice: 0, signature: vec![0; 81] }.encode(), Err(WireError::TooLarge));
    assert!(FromBridge::Approve { id: [0; 16], choice: 0, signature: vec![0; 80] }.encode().is_ok());
    // A length that claims more than the limit is refused before anything is read for it.
    let lying = [&[VERSION, 1][..], &u32::MAX.to_be_bytes()].concat();
    assert_eq!(ToBridge::decode(&lying), Err(WireError::TooLarge));
    let claim = (MAX_FRAME as u32 + 1).to_be_bytes();
    assert_eq!(read_frame(&mut claim.as_slice(), MAX_FRAME), Err(WireError::TooLarge));
    assert_eq!(read_frame(&mut [0, 0, 0, 2, 7, 8].as_slice(), MAX_FRAME), Ok(Some(vec![7, 8])));
    assert_eq!(read_frame(&mut [].as_slice(), MAX_FRAME), Ok(None), "a closed pipe");
    assert_eq!(read_frame(&mut [0, 0].as_slice(), MAX_FRAME), Err(WireError::Format));
}

fn cases() -> ProptestConfig {
    let cases = std::env::var("KEYGATE_CASES").ok().and_then(|c| c.parse().ok()).unwrap_or(2000);
    ProptestConfig { cases, failure_persistence: None, ..ProptestConfig::default() }
}

proptest! {
    #![proptest_config(cases())]

    #[test]
    fn garbage_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600), kind in 0u8..16) {
        let _ = ToBridge::decode(&bytes);
        let _ = FromBridge::decode(&bytes);
        // Past the version and type, where the fields are read.
        let shaped = [&[VERSION, kind], bytes.as_slice()].concat();
        let _ = ToBridge::decode(&shaped);
        let _ = FromBridge::decode(&shaped);
        let _ = read_frame(&mut bytes.as_slice(), MAX_FRAME);
    }

    #[test]
    fn a_changed_byte_is_refused_or_gives_a_message_that_writes_the_same_bytes(at in any::<prop::sample::Index>(), to in any::<u8>(), which in any::<prop::sample::Index>()) {
        let messages = to_bridge();
        let mut frame = which.get(&messages).encode().unwrap();
        let at = 4 + at.index(frame.len() - 4);
        frame[at] = to;
        if let Ok(read) = ToBridge::decode(payload(&frame)) {
            prop_assert_eq!(read.encode().unwrap(), frame);
        }
    }
}
