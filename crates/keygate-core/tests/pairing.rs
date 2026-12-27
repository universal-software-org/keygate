//! The pairing code of `docs/VAULT.md`, which keygate and the app both make. The vector was made with Python's hashlib.
use keygate_core::pairing::{Attempt, code};

#[test]
fn the_pairing_code_is_as_documented() {
    let point = |byte: u8| [vec![4], vec![byte; 64]].concat();
    let attempt = Attempt {
        secret: vec![1; 32],
        fingerprint: vec![9; 32],
        address: "100.64.0.1:4000".into(),
        approval: point(2),
        connection: point(3),
        name: "Pixel".into(),
    };
    assert_eq!(code(&attempt), "K9DT-DQLW-R7ED");
}
