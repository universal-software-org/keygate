//! Between keygate.exe and keygate-bridge.exe, over the bridge's stdin and stdout.
//!
//! A frame (see [`crate::read_frame`]) holds the version, the message's number and its fields. Integers are big-endian, a
//! field of variable length says its own, and nothing may follow the last one. Reading and writing have the same limits.

pub use keygate_core::pairing::Attempt;

use crate::WireError;
use crate::codec::{Reader, Writer};

pub const VERSION: u8 = 5;
/// The bridge's files in keygate's folder: its certificate and key, and the phone's push token. keygate deletes them.
pub const CERT_FILE: &str = "bridge-cert";
pub const TOKEN_FILE: &str = "push-token";
/// Larger than any message keygate writes.
pub const MAX_FRAME: usize = 512 * 1024;
/// Larger than any message the bridge writes.
pub const MAX_FROM_BRIDGE: usize = 8192;
/// The `session-bind` and the sign request of a login, each. A larger one is not sent to the phone.
pub const MAX_REQUEST: usize = 16 * 1024;
pub const MAX_COMMAND: usize = 4096;
pub const MAX_PROOF: usize = keygate_core::proof::MAX_TAG_LEN;
/// Keys, and the servers of one.
pub const MAX_KEYS: usize = 32;
pub const MAX_SERVERS: usize = 16;
/// A key's or a server's name, or a phone's.
pub const MAX_NAME: usize = 256;
const MAX_HOST_KEY: usize = 2048;
const MAX_PATH: usize = 4096;
const MAX_ADDRESS: usize = 512;
const MAX_TRANSPORTS: usize = 8;
const MAX_HINTS: usize = 8;
/// A DER signature of P-256 is at most 72 bytes.
const MAX_SIGNATURE: usize = 80;
const MAX_POINT: usize = 65;
const MAX_POINT_P384: usize = keygate_core::warm::P384_POINT_LEN;
const MAX_SECRET: usize = 32;
const MAX_UNLOCK_SPKI: usize = keygate_core::warm::MAX_UNLOCK_SPKI;
const MAX_WARM_OFFER: usize = keygate_core::warm::RSA_BYTES;
const MAX_WARM_EK: usize = keygate_core::warm::MLKEM1024_EK_LEN;
const MAX_WARM_CT: usize = keygate_core::warm::MLKEM1024_CT_LEN;
const MAX_WARM_REPLY: usize = keygate_core::warm::REPLY_CIPHER_LEN;

/// Armed warm phone-unlock offer forwarded opaquely by the bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmOffer {
    pub epoch: u64,
    pub ciphertext: Vec<u8>,
    pub host_p384_pub: [u8; MAX_POINT_P384],
    pub host_mlkem_ek: Vec<u8>,
    pub nonce: [u8; 32],
    pub left_secs: u32,
}

/// The paired phone, as far as the bridge needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phone {
    pub pairing: [u8; 16],
    /// The uncompressed P-384 point with which it proves who it is.
    pub connection: [u8; MAX_POINT_P384],
}

/// A request that waits for the phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    /// Random; the only name of the request outside keygate.
    pub id: [u8; 16],
    pub nonce: [u8; 32],
    pub bind: Option<Vec<u8>>,
    pub sign: Vec<u8>,
    pub proof: Option<String>,
    pub command: String,
    /// The window to offer first, in seconds. 0: Once only.
    pub window: u32,
    /// Whether the key is shared: a window covers every session.
    pub shared: bool,
    /// How long it still waits.
    pub left_ms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub name: String,
    pub key: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub public: [u8; 32],
    pub name: String,
    pub servers: Vec<Server>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToBridge {
    /// First: the folder with the bridge's own files and the push credential.
    Start {
        dir: String,
    },
    /// The paired phone, at start and whenever it changes.
    Phone(Option<Phone>),
    Ask(Ask),
    /// A request is gone, with or without a signature.
    Closed {
        id: [u8; 16],
        signed: bool,
    },
    /// An approval failed a check. The request still waits.
    NotAccepted {
        id: [u8; 16],
    },
    /// A request was refused because the vault does not offer its key.
    NotInVault {
        key: [u8; 32],
        locked: bool,
    },
    /// `None`: the vault is closed.
    Vault {
        open_secs: Option<u32>,
        missing: u32,
    },
    Keys(Vec<KeyInfo>),
    /// A QR code is to be shown: listen for the phone that scans it.
    StartPairing {
        secret: [u8; 32],
        left_ms: u32,
    },
    /// The pairing ended. A phone that waits and did not become the paired one is refused.
    EndPairing,
    /// A request waits at the PC for the vault to be unlocked. Nothing is said about the request.
    AskUnlock,
    /// Nothing waits for the unlock any more, though the vault is still locked: it was denied or given up.
    UnlockOver,
    /// Armed warm phone-unlock offer (`None`: disarmed).
    WarmOffer(Option<WarmOffer>),
}

/// Whether the phone can reach the bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// At least one usable endpoint is bound/forwarded and ready for pairing.
    Ready,
    /// No usable endpoint yet (e.g. only Public/Domain network, or no active network).
    NeedsSetup,
    /// Something else listens on `127.0.0.1:7390`.
    PortTaken,
    /// `endpoints.txt` exists but is unreadable or invalid; auto-discovery is paused.
    ManualInvalid,
}

const REACH: [Reach; 4] = [Reach::Ready, Reach::NeedsSetup, Reach::PortTaken, Reach::ManualInvalid];

/// Active transport included in the advertised endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Lan,
    Tailscale,
    Vpn,
    Mdns,
    Manual,
}

/// User-selected connection scope persisted in `bridge-mode.txt`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectMode {
    /// Private LAN (Wi-Fi/Ethernet + mDNS) plus Private VPNs (Tailscale, WireGuard, ZeroTier).
    #[default]
    Auto,
    /// Private VPN tunnels only; never binds LAN interfaces or registers mDNS.
    VpnOnly,
    /// User-supplied address(es) in `endpoints.txt`.
    Custom,
}

const TRANSPORT: [Transport; 5] = [Transport::Lan, Transport::Tailscale, Transport::Vpn, Transport::Mdns, Transport::Manual];

/// Structured diagnostic hint for the pairing UI (never raw untrusted strings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetHint {
    /// A Wi-Fi or Ethernet interface is set to Public in Windows.
    PublicLan,
    /// A Wi-Fi or Ethernet interface is on a Domain (corporate) network.
    DomainLan,
    /// A VPN tunnel (WireGuard, ZeroTier, Tailscale) is set to Public in Windows.
    PublicVpn { if_index: u32 },
    /// `tailscale serve` on port 7390 forwards elsewhere or terminates TLS.
    TailscaleConflict,
    /// `endpoints.txt` is unreadable or invalid at `line` (1-based; 0 = file-level).
    ManualInvalid { line: u32 },
    /// More than 4 endpoints were discovered and some were omitted.
    EndpointsTruncated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FromBridge {
    /// While pairing, at first and whenever it changes: what goes into the QR code. `address` is comma-separated endpoints, or empty.
    Listening {
        fingerprint: [u8; 32],
        address: String,
        reach: Reach,
        transports: Vec<Transport>,
        hints: Vec<NetHint>,
    },
    /// A phone that sent the secret.
    Pair(Attempt),
    /// `choice`: the window in seconds, 0 for Once.
    Approve {
        id: [u8; 16],
        choice: u32,
        signature: Vec<u8>,
    },
    Deny {
        id: [u8; 16],
    },
    /// Whether pushes can be sent.
    Push {
        ready: bool,
    },
    /// Encrypted warm unlock/refresh reply from the paired phone (opaque to the bridge).
    WarmUnlock {
        epoch: u64,
        ephemeral_pub: [u8; MAX_POINT_P384],
        kem_ciphertext: Vec<u8>,
        ciphertext: Vec<u8>,
    },
    /// Paired phone requested soft "Lock now".
    LockVault,
}

impl ToBridge {
    /// The whole frame.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let w = match self {
            ToBridge::Start { dir } => {
                let mut w = Writer::new(VERSION, 1);
                w.bytes(dir.as_bytes(), MAX_PATH);
                w
            }
            ToBridge::Phone(phone) => {
                let mut w = Writer::new(VERSION, 2);
                w.option(phone, |w, p| {
                    w.fixed(&p.pairing);
                    w.fixed(&p.connection);
                });
                w
            }
            ToBridge::Ask(ask) => {
                let mut w = Writer::new(VERSION, 3);
                w.fixed(&ask.id);
                w.fixed(&ask.nonce);
                w.option(&ask.bind, |w, b| w.bytes(b, MAX_REQUEST));
                w.bytes(&ask.sign, MAX_REQUEST);
                w.option(&ask.proof, |w, p| w.bytes(p.as_bytes(), MAX_PROOF));
                w.bytes(ask.command.as_bytes(), MAX_COMMAND);
                w.u32(ask.window);
                w.u8(ask.shared.into());
                w.u32(ask.left_ms);
                w
            }
            ToBridge::Closed { id, signed } => {
                let mut w = Writer::new(VERSION, 4);
                w.fixed(id);
                w.u8((*signed).into());
                w
            }
            ToBridge::NotAccepted { id } => {
                let mut w = Writer::new(VERSION, 5);
                w.fixed(id);
                w
            }
            ToBridge::NotInVault { key, locked } => {
                let mut w = Writer::new(VERSION, 6);
                w.fixed(key);
                w.u8((*locked).into());
                w
            }
            ToBridge::Vault { open_secs, missing } => {
                let mut w = Writer::new(VERSION, 7);
                w.option(open_secs, |w, s| w.u32(*s));
                w.u32(*missing);
                w
            }
            ToBridge::Keys(keys) => {
                let mut w = Writer::new(VERSION, 8);
                w.count(keys.len(), MAX_KEYS);
                for key in keys.iter().take(MAX_KEYS) {
                    w.fixed(&key.public);
                    w.bytes(key.name.as_bytes(), MAX_NAME);
                    w.count(key.servers.len(), MAX_SERVERS);
                    for server in key.servers.iter().take(MAX_SERVERS) {
                        w.bytes(server.name.as_bytes(), MAX_NAME);
                        w.bytes(&server.key, MAX_HOST_KEY);
                    }
                }
                w
            }
            ToBridge::StartPairing { secret, left_ms } => {
                let mut w = Writer::new(VERSION, 9);
                w.fixed(secret);
                w.u32(*left_ms);
                w
            }
            ToBridge::EndPairing => Writer::new(VERSION, 10),
            ToBridge::AskUnlock => Writer::new(VERSION, 11),
            ToBridge::UnlockOver => Writer::new(VERSION, 12),
            ToBridge::WarmOffer(offer) => {
                let mut w = Writer::new(VERSION, 13);
                w.option(offer, |w, o| {
                    w.u64(o.epoch);
                    w.bytes(&o.ciphertext, MAX_WARM_OFFER);
                    w.fixed(&o.host_p384_pub);
                    w.bytes(&o.host_mlkem_ek, MAX_WARM_EK);
                    w.fixed(&o.nonce);
                    w.u32(o.left_secs);
                });
                w
            }
        };
        w.finish(MAX_FRAME)
    }

    /// From a frame's payload.
    pub fn decode(payload: &[u8]) -> Result<ToBridge, WireError> {
        let (kind, mut r) = Reader::open(payload, VERSION, MAX_FRAME)?;
        let message = match kind {
            1 => ToBridge::Start { dir: r.text(MAX_PATH)? },
            2 => ToBridge::Phone(r.option(|r| Ok(Phone { pairing: r.array()?, connection: r.array()? }))?),
            3 => ToBridge::Ask(Ask {
                id: r.array()?,
                nonce: r.array()?,
                bind: r.option(|r| r.bytes(MAX_REQUEST))?,
                sign: r.bytes(MAX_REQUEST)?,
                proof: r.option(|r| r.text(MAX_PROOF))?,
                command: r.text(MAX_COMMAND)?,
                window: r.u32()?,
                shared: r.bool()?,
                left_ms: r.u32()?,
            }),
            4 => ToBridge::Closed { id: r.array()?, signed: r.bool()? },
            5 => ToBridge::NotAccepted { id: r.array()? },
            6 => ToBridge::NotInVault { key: r.array()?, locked: r.bool()? },
            7 => ToBridge::Vault { open_secs: r.option(Reader::u32)?, missing: r.u32()? },
            8 => ToBridge::Keys(r.list(MAX_KEYS, |r| {
                let (public, name) = (r.array()?, r.text(MAX_NAME)?);
                let servers = r.list(MAX_SERVERS, |r| Ok(Server { name: r.text(MAX_NAME)?, key: r.bytes(MAX_HOST_KEY)? }))?;
                Ok(KeyInfo { public, name, servers })
            })?),
            9 => ToBridge::StartPairing { secret: r.array()?, left_ms: r.u32()? },
            10 => ToBridge::EndPairing,
            11 => ToBridge::AskUnlock,
            12 => ToBridge::UnlockOver,
            13 => ToBridge::WarmOffer(r.option(|r| {
                Ok(WarmOffer {
                    epoch: r.u64()?,
                    ciphertext: r.bytes(MAX_WARM_OFFER)?,
                    host_p384_pub: r.array()?,
                    host_mlkem_ek: r.bytes(MAX_WARM_EK)?,
                    nonce: r.array()?,
                    left_secs: r.u32()?,
                })
            })?),
            _ => return Err(WireError::Format),
        };
        r.end(message)
    }
}

impl FromBridge {
    /// The whole frame.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let w = match self {
            FromBridge::Listening { fingerprint, address, reach, transports, hints } => {
                let mut w = Writer::new(VERSION, 1);
                w.fixed(fingerprint);
                w.bytes(address.as_bytes(), MAX_ADDRESS);
                w.u8(REACH.iter().position(|r| r == reach).unwrap_or_default() as u8);
                w.count(transports.len(), MAX_TRANSPORTS);
                for t in transports.iter().take(MAX_TRANSPORTS) {
                    w.u8(TRANSPORT.iter().position(|x| x == t).unwrap_or_default() as u8);
                }
                w.count(hints.len(), MAX_HINTS);
                for h in hints.iter().take(MAX_HINTS) {
                    match *h {
                        NetHint::PublicLan => w.u8(0),
                        NetHint::DomainLan => w.u8(1),
                        NetHint::PublicVpn { if_index } => {
                            w.u8(2);
                            w.u32(if_index);
                        }
                        NetHint::TailscaleConflict => w.u8(3),
                        NetHint::ManualInvalid { line } => {
                            w.u8(4);
                            w.u32(line);
                        }
                        NetHint::EndpointsTruncated => w.u8(5),
                    }
                }
                w
            }
            FromBridge::Pair(a) => {
                let mut w = Writer::new(VERSION, 2);
                w.bytes(&a.secret, MAX_SECRET);
                w.bytes(&a.fingerprint, MAX_SECRET);
                w.bytes(a.address.as_bytes(), MAX_ADDRESS);
                w.bytes(&a.approval, MAX_POINT);
                w.bytes(&a.connection, MAX_POINT_P384);
                w.bytes(a.name.as_bytes(), MAX_NAME);
                w.option(&a.unlock, |w, u| w.bytes(u, MAX_UNLOCK_SPKI));
                w
            }
            FromBridge::Approve { id, choice, signature } => {
                let mut w = Writer::new(VERSION, 3);
                w.fixed(id);
                w.u32(*choice);
                w.bytes(signature, MAX_SIGNATURE);
                w
            }
            FromBridge::Deny { id } => {
                let mut w = Writer::new(VERSION, 4);
                w.fixed(id);
                w
            }
            FromBridge::Push { ready } => {
                let mut w = Writer::new(VERSION, 5);
                w.u8((*ready).into());
                w
            }
            FromBridge::WarmUnlock { epoch, ephemeral_pub, kem_ciphertext, ciphertext } => {
                let mut w = Writer::new(VERSION, 6);
                w.u64(*epoch);
                w.fixed(ephemeral_pub);
                w.bytes(kem_ciphertext, MAX_WARM_CT);
                w.bytes(ciphertext, MAX_WARM_REPLY);
                w
            }
            FromBridge::LockVault => Writer::new(VERSION, 7),
        };
        w.finish(MAX_FROM_BRIDGE)
    }

    /// From a frame's payload.
    pub fn decode(payload: &[u8]) -> Result<FromBridge, WireError> {
        let (kind, mut r) = Reader::open(payload, VERSION, MAX_FROM_BRIDGE)?;
        let message = match kind {
            1 => FromBridge::Listening {
                fingerprint: r.array()?,
                address: r.text(MAX_ADDRESS)?,
                reach: *REACH.get(usize::from(r.u8()?)).ok_or(WireError::Format)?,
                transports: r.list(MAX_TRANSPORTS, |r| TRANSPORT.get(usize::from(r.u8()?)).copied().ok_or(WireError::Format))?,
                hints: r.list(MAX_HINTS, |r| match r.u8()? {
                    0 => Ok(NetHint::PublicLan),
                    1 => Ok(NetHint::DomainLan),
                    2 => Ok(NetHint::PublicVpn { if_index: r.u32()? }),
                    3 => Ok(NetHint::TailscaleConflict),
                    4 => Ok(NetHint::ManualInvalid { line: r.u32()? }),
                    5 => Ok(NetHint::EndpointsTruncated),
                    _ => Err(WireError::Format),
                })?,
            },
            2 => FromBridge::Pair(Attempt {
                secret: r.bytes(MAX_SECRET)?,
                fingerprint: r.bytes(MAX_SECRET)?,
                address: r.text(MAX_ADDRESS)?,
                approval: r.bytes(MAX_POINT)?,
                connection: r.bytes(MAX_POINT_P384)?,
                name: r.text(MAX_NAME)?,
                unlock: r.option(|r| r.bytes(MAX_UNLOCK_SPKI))?,
            }),
            3 => FromBridge::Approve { id: r.array()?, choice: r.u32()?, signature: r.bytes(MAX_SIGNATURE)? },
            4 => FromBridge::Deny { id: r.array()? },
            5 => FromBridge::Push { ready: r.bool()? },
            6 => FromBridge::WarmUnlock {
                epoch: r.u64()?,
                ephemeral_pub: r.array()?,
                kem_ciphertext: r.bytes(MAX_WARM_CT)?,
                ciphertext: r.bytes(MAX_WARM_REPLY)?,
            },
            7 => FromBridge::LockVault,
            _ => return Err(WireError::Format),
        };
        r.end(message)
    }
}

// Decoded messages are forgotten rather than dropped: the checker follows the drop of every kind of message otherwise,
// which takes it from seconds to hours.
#[cfg(kani)]
mod kani_proofs {
    use std::mem::forget;

    use super::*;

    /// The payload of a frame just written, which says its own length.
    fn payload(frame: &[u8]) -> &[u8] {
        assert!(u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize == frame.len() - 4);
        &frame[4..]
    }

    /// The payload written for a message of `kind`, as a fixed array. Its header is put back as constants: the checker
    /// loses them on the way through the writer, and would then follow every message's decoder.
    fn written<const N: usize>(kind: u8, frame: &[u8]) -> [u8; N] {
        let mut bytes = [0; N];
        bytes.copy_from_slice(payload(frame));
        assert!(bytes[0] == VERSION && bytes[1] == kind);
        (bytes[0], bytes[1]) = (VERSION, kind);
        bytes
    }

    /// Kinds without fields, and kinds that do not exist. The kinds are listed: with a symbolic one the checker follows
    /// every message's decoder at once.
    #[kani::proof]
    #[kani::unwind(10)]
    fn only_known_kinds_decode() {
        for kind in [10, 11, 12] {
            let got = ToBridge::decode(&[VERSION, kind]);
            assert!(got.is_ok());
            forget(got);
            let got = ToBridge::decode(&[VERSION, kind, 0]);
            assert!(matches!(got, Err(WireError::Format)));
            forget(got);
        }
        for kind in [0, 13, u8::MAX] {
            let got = ToBridge::decode(&[VERSION, kind]);
            assert!(matches!(got, Err(WireError::Format)));
            forget(got);
        }
        for kind in [0, 6, u8::MAX] {
            let got = FromBridge::decode(&[VERSION, kind]);
            assert!(matches!(got, Err(WireError::Format)));
            forget(got);
        }
    }

    #[kani::proof]
    fn decode_refuses_an_oversized_payload() {
        let mut long = [0; MAX_FROM_BRIDGE + 1];
        (long[0], long[1]) = (VERSION, 4);
        let got = FromBridge::decode(&long);
        assert!(matches!(got, Err(WireError::TooLarge)));
        forget(got);
    }

    /// A message of fixed length with any fields: accepted only at exactly that length, and written back as the same bytes.
    macro_rules! fixed_length {
        ($name:ident, $type:ident, $kind:expr, $fields:expr, $($pattern:pat => $rebuilt:expr),+) => {
            #[kani::proof]
            #[kani::unwind(70)]
            fn $name() {
                const LEN: usize = $fields + 2;
                let mut store: [u8; LEN + 1] = kani::any();
                (store[0], store[1]) = (VERSION, $kind);
                let short = $type::decode(&store[..LEN - 1]);
                let long = $type::decode(&store);
                assert!(short.is_err() && long.is_err());
                forget((short, long));

                let got = $type::decode(&store[..LEN]);
                match &got {
                    $(Ok($pattern) => {
                        let written = $rebuilt.encode().unwrap();
                        assert!(payload(&written) == &store[..LEN]);
                    })+
                    Ok(_) => panic!("another kind"),
                    Err(e) => assert!(*e == WireError::Format),
                }
                kani::cover!(got.is_ok());
                forget(got);
            }
        };
    }

    fixed_length!(closed, ToBridge, 4, 17, ToBridge::Closed { id, signed } => ToBridge::Closed { id: *id, signed: *signed });
    fixed_length!(not_accepted, ToBridge, 5, 16, ToBridge::NotAccepted { id } => ToBridge::NotAccepted { id: *id });
    fixed_length!(not_in_vault, ToBridge, 6, 33,
        ToBridge::NotInVault { key, locked } => ToBridge::NotInVault { key: *key, locked: *locked });
    fixed_length!(start_pairing, ToBridge, 9, 36,
        ToBridge::StartPairing { secret, left_ms } => ToBridge::StartPairing { secret: *secret, left_ms: *left_ms });
    fixed_length!(deny, FromBridge, 4, 16, FromBridge::Deny { id } => FromBridge::Deny { id: *id });
    fixed_length!(push, FromBridge, 5, 1, FromBridge::Push { ready } => FromBridge::Push { ready: *ready });
    fixed_length!(vault_open, ToBridge, 7, 9,
        ToBridge::Vault { open_secs, missing } => ToBridge::Vault { open_secs: *open_secs, missing: *missing });

    #[kani::proof]
    #[kani::unwind(70)]
    fn phone_round_trips() {
        let phone = Phone { pairing: kani::any(), connection: kani::any() };
        let frame = ToBridge::Phone(Some(phone.clone())).encode().unwrap();
        let got = ToBridge::decode(&written::<84>(2, &frame));
        assert!(matches!(&got, Ok(ToBridge::Phone(Some(p))) if *p == phone));
        forget(got);
    }

    /// Any two bytes of text: read back as they were if UTF-8, refused if not.
    #[kani::proof]
    #[kani::unwind(8)]
    fn start_takes_only_utf8() {
        let dir: [u8; 2] = kani::any();
        let bytes = [VERSION, 1, 0, 0, 0, 2, dir[0], dir[1]];
        let got = ToBridge::decode(&bytes);
        match &got {
            Ok(ToBridge::Start { dir: read }) => assert!(read.as_bytes() == dir),
            Ok(_) => panic!("another kind"),
            Err(_) => assert!(std::str::from_utf8(&dir).is_err()),
        }
        kani::cover!(got.is_ok());
        kani::cover!(got.is_err());
        forget(got);
    }

    // `Ask`, `Keys` and `Pair` are read from bytes laid out here, not written first: the compiler keeps their tag in a
    // spare value of a field, which the checker cannot follow, so writing them takes every message's encoder at once.
    // Their round trips are in the tests.

    #[kani::proof]
    #[kani::unwind(34)]
    fn ask_reads_every_field() {
        let mut p: [u8; 82] = kani::any();
        (p[0], p[1]) = (VERSION, 3);
        // bind: there, 1 byte. sign: 2 bytes. proof: there, 1 character. command: 1 character.
        p[50..55].copy_from_slice(&[1, 0, 0, 0, 1]);
        p[56..60].copy_from_slice(&[0, 0, 0, 2]);
        p[62..67].copy_from_slice(&[1, 0, 0, 0, 1]);
        p[67] = b'p';
        p[68..73].copy_from_slice(&[0, 0, 0, 1, b'c']);
        let shared: bool = kani::any();
        p[77] = u8::from(shared);
        let got = ToBridge::decode(&p);
        let Ok(ToBridge::Ask(ask)) = &got else { panic!("an ask") };
        assert!(ask.id[..] == p[2..18] && ask.nonce[..] == p[18..50]);
        assert!(ask.bind.as_deref() == Some(&p[55..56]) && ask.sign[..] == p[60..62]);
        assert!(ask.proof.as_deref() == Some("p") && ask.command == "c");
        assert!(ask.window.to_be_bytes() == p[73..77] && ask.shared == shared && ask.left_ms.to_be_bytes() == p[78..82]);
        forget(got);
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn keys_reads_every_field() {
        let mut p: [u8; 57] = kani::any();
        (p[0], p[1]) = (VERSION, 8);
        p[2..6].copy_from_slice(&[0, 0, 0, 1]);
        p[38..43].copy_from_slice(&[0, 0, 0, 1, b'k']);
        p[43..47].copy_from_slice(&[0, 0, 0, 1]);
        p[47..52].copy_from_slice(&[0, 0, 0, 1, b's']);
        p[52..56].copy_from_slice(&[0, 0, 0, 1]);
        let got = ToBridge::decode(&p);
        let Ok(ToBridge::Keys(keys)) = &got else { panic!("keys") };
        assert!(keys.len() == 1 && keys[0].public[..] == p[6..38] && keys[0].name == "k");
        let servers = &keys[0].servers;
        assert!(servers.len() == 1 && servers[0].name == "s" && servers[0].key[..] == p[56..57]);
        forget(got);
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn pair_reads_every_field() {
        let mut p: [u8; 32] = kani::any();
        (p[0], p[1]) = (VERSION, 2);
        for at in [2, 7, 12, 17, 22, 27] {
            p[at..at + 4].copy_from_slice(&[0, 0, 0, 1]);
        }
        (p[16], p[31]) = (b'a', b'n');
        let got = FromBridge::decode(&p);
        let Ok(FromBridge::Pair(a)) = &got else { panic!("a pairing") };
        assert!(a.secret[..] == p[6..7] && a.fingerprint[..] == p[11..12] && a.address == "a");
        assert!(a.approval[..] == p[21..22] && a.connection[..] == p[26..27] && a.name == "n");
        forget(got);
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn listening_round_trips() {
        let fingerprint: [u8; 32] = kani::any();
        let reach = REACH[kani::any_where(|i: &usize| *i < REACH.len())];
        let transport = TRANSPORT[kani::any_where(|i: &usize| *i < TRANSPORT.len())];
        let number: u32 = kani::any();
        let message = FromBridge::Listening {
            fingerprint,
            address: String::from("a"),
            reach,
            transports: vec![transport],
            hints: vec![NetHint::PublicVpn { if_index: number }, NetHint::ManualInvalid { line: number }],
        };
        let frame = message.encode().unwrap();
        let got = FromBridge::decode(&written::<59>(1, &frame));
        let Ok(FromBridge::Listening { fingerprint: f, address, reach: r, transports, hints }) = &got else { panic!() };
        assert!(*f == fingerprint && address == "a" && *r == reach && transports[..] == [transport]);
        assert!(hints[..] == [NetHint::PublicVpn { if_index: number }, NetHint::ManualInvalid { line: number }]);
        forget(got);
    }

    #[kani::proof]
    #[kani::unwind(82)]
    fn approve_round_trips() {
        let (id, choice, signature): ([u8; 16], u32, [u8; 4]) = (kani::any(), kani::any(), kani::any());
        let frame = FromBridge::Approve { id, choice, signature: signature.to_vec() }.encode().unwrap();
        let got = FromBridge::decode(&written::<30>(3, &frame));
        let Ok(FromBridge::Approve { id: i, choice: c, signature: sig }) = &got else { panic!() };
        assert!(*i == id && *c == choice && sig[..] == signature);
        forget(got);
    }

    /// A list that says it has more entries than the limit is refused before any is read.
    #[kani::proof]
    #[kani::unwind(8)]
    fn list_counts_are_limited() {
        let n: u32 = kani::any_where(|n: &u32| *n as usize > MAX_KEYS);
        let n = n.to_be_bytes();
        let got = ToBridge::decode(&[VERSION, 8, n[0], n[1], n[2], n[3]]);
        assert!(matches!(got, Err(WireError::TooLarge)));
        forget(got);
    }

    #[kani::proof]
    #[kani::unwind(90)]
    fn approve_refuses_a_long_signature() {
        let approve = FromBridge::Approve { id: kani::any(), choice: kani::any(), signature: vec![0; MAX_SIGNATURE + 1] };
        let written = approve.encode();
        assert!(written == Err(WireError::TooLarge));
        forget(approve);
    }
}
