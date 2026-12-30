//! Between keygate.exe and keygate-bridge.exe, over the bridge's stdin and stdout.
//!
//! A frame (see [`crate::read_frame`]) holds the version, the message's number and its fields. Integers are big-endian, a
//! field of variable length says its own, and nothing may follow the last one. Reading and writing have the same limits.

pub use keygate_core::pairing::Attempt;

use crate::{WireError, frame};

pub const VERSION: u8 = 3;
/// The bridge's files in keygate's folder: its certificate and key, and the phone's push token. keygate deletes them.
pub const CERT_FILE: &str = "bridge-cert";
pub const TOKEN_FILE: &str = "push-token";
/// Larger than any message keygate writes.
pub const MAX_FRAME: usize = 512 * 1024;
/// Larger than any message the bridge writes.
pub const MAX_FROM_BRIDGE: usize = 4096;
/// The `session-bind` and the sign request of a login, each. A larger one is not sent to the phone.
pub const MAX_REQUEST: usize = 16 * 1024;
pub const MAX_COMMAND: usize = 4096;
pub const MAX_PROOF: usize = keygate_core::proof::MAX_TAG_LEN;
/// Keys, and the servers of one.
pub const MAX_KEYS: usize = 32;
pub const MAX_SERVERS: usize = 16;
/// A key's or a server's name, or a phone's.
pub const MAX_NAME: usize = 256;
const MAX_HOST_KEY: usize = 1024;
const MAX_PATH: usize = 4096;
const MAX_ADDRESS: usize = 512;
const MAX_TRANSPORTS: usize = 8;
const MAX_HINTS: usize = 8;
/// A DER signature of P-256 is at most 72 bytes.
const MAX_SIGNATURE: usize = 80;
const MAX_POINT: usize = 65;
const MAX_SECRET: usize = 32;

/// The paired phone, as far as the bridge needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phone {
    pub pairing: [u8; 16],
    /// The uncompressed P-256 point with which it proves who it is.
    pub connection: [u8; 65],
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
}

/// Writes fields, and remembers if one was over its limit.
struct Writer {
    out: Vec<u8>,
    over: bool,
}

impl Writer {
    fn new(kind: u8) -> Writer {
        Writer { out: vec![VERSION, kind], over: false }
    }
    fn u8(&mut self, n: u8) {
        self.out.push(n);
    }
    fn u32(&mut self, n: u32) {
        self.out.extend(n.to_be_bytes());
    }
    fn fixed(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
    fn count(&mut self, n: usize, limit: usize) {
        self.over |= n > limit;
        self.u32(n.min(limit) as u32);
    }
    fn bytes(&mut self, bytes: &[u8], limit: usize) {
        self.count(bytes.len(), limit);
        self.fixed(&bytes[..bytes.len().min(limit)]);
    }
    fn option<T>(&mut self, value: &Option<T>, write: impl FnOnce(&mut Self, &T)) {
        self.u8(value.is_some().into());
        if let Some(value) = value {
            write(self, value);
        }
    }
    fn finish(self, limit: usize) -> Result<Vec<u8>, WireError> {
        match self.over || self.out.len() > limit {
            true => Err(WireError::TooLarge),
            false => Ok(frame(&self.out)),
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The message's number and its fields.
    fn open(payload: &'a [u8], limit: usize) -> Result<(u8, Reader<'a>), WireError> {
        if payload.len() > limit {
            return Err(WireError::TooLarge);
        }
        let mut r = Reader(payload);
        if r.u8()? != VERSION {
            return Err(WireError::Version);
        }
        Ok((r.u8()?, r))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(WireError::Format)?;
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        self.take(N)?.try_into().map_err(|_| WireError::Format)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn bool(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::Format),
        }
    }
    fn count(&mut self, limit: usize) -> Result<usize, WireError> {
        let n = self.u32()? as usize;
        if n > limit { Err(WireError::TooLarge) } else { Ok(n) }
    }
    fn bytes(&mut self, limit: usize) -> Result<Vec<u8>, WireError> {
        let n = self.count(limit)?;
        Ok(self.take(n)?.to_vec())
    }
    fn text(&mut self, limit: usize) -> Result<String, WireError> {
        String::from_utf8(self.bytes(limit)?).map_err(|_| WireError::Format)
    }
    fn option<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T, WireError>) -> Result<Option<T>, WireError> {
        if self.bool()? { read(self).map(Some) } else { Ok(None) }
    }
    fn list<T>(&mut self, limit: usize, mut read: impl FnMut(&mut Self) -> Result<T, WireError>) -> Result<Vec<T>, WireError> {
        (0..self.count(limit)?).map(|_| read(self)).collect()
    }
    fn end<T>(self, message: T) -> Result<T, WireError> {
        if self.0.is_empty() { Ok(message) } else { Err(WireError::Format) }
    }
}

impl ToBridge {
    /// The whole frame.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let w = match self {
            ToBridge::Start { dir } => {
                let mut w = Writer::new(1);
                w.bytes(dir.as_bytes(), MAX_PATH);
                w
            }
            ToBridge::Phone(phone) => {
                let mut w = Writer::new(2);
                w.option(phone, |w, p| {
                    w.fixed(&p.pairing);
                    w.fixed(&p.connection);
                });
                w
            }
            ToBridge::Ask(ask) => {
                let mut w = Writer::new(3);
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
                let mut w = Writer::new(4);
                w.fixed(id);
                w.u8((*signed).into());
                w
            }
            ToBridge::NotAccepted { id } => {
                let mut w = Writer::new(5);
                w.fixed(id);
                w
            }
            ToBridge::NotInVault { key, locked } => {
                let mut w = Writer::new(6);
                w.fixed(key);
                w.u8((*locked).into());
                w
            }
            ToBridge::Vault { open_secs, missing } => {
                let mut w = Writer::new(7);
                w.option(open_secs, |w, s| w.u32(*s));
                w.u32(*missing);
                w
            }
            ToBridge::Keys(keys) => {
                let mut w = Writer::new(8);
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
                let mut w = Writer::new(9);
                w.fixed(secret);
                w.u32(*left_ms);
                w
            }
            ToBridge::EndPairing => Writer::new(10),
            ToBridge::AskUnlock => Writer::new(11),
            ToBridge::UnlockOver => Writer::new(12),
        };
        w.finish(MAX_FRAME)
    }

    /// From a frame's payload.
    pub fn decode(payload: &[u8]) -> Result<ToBridge, WireError> {
        let (kind, mut r) = Reader::open(payload, MAX_FRAME)?;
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
                let mut w = Writer::new(1);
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
                let mut w = Writer::new(2);
                w.bytes(&a.secret, MAX_SECRET);
                w.bytes(&a.fingerprint, MAX_SECRET);
                w.bytes(a.address.as_bytes(), MAX_ADDRESS);
                w.bytes(&a.approval, MAX_POINT);
                w.bytes(&a.connection, MAX_POINT);
                w.bytes(a.name.as_bytes(), MAX_NAME);
                w
            }
            FromBridge::Approve { id, choice, signature } => {
                let mut w = Writer::new(3);
                w.fixed(id);
                w.u32(*choice);
                w.bytes(signature, MAX_SIGNATURE);
                w
            }
            FromBridge::Deny { id } => {
                let mut w = Writer::new(4);
                w.fixed(id);
                w
            }
            FromBridge::Push { ready } => {
                let mut w = Writer::new(5);
                w.u8((*ready).into());
                w
            }
        };
        w.finish(MAX_FROM_BRIDGE)
    }

    /// From a frame's payload.
    pub fn decode(payload: &[u8]) -> Result<FromBridge, WireError> {
        let (kind, mut r) = Reader::open(payload, MAX_FROM_BRIDGE)?;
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
                connection: r.bytes(MAX_POINT)?,
                name: r.text(MAX_NAME)?,
            }),
            3 => FromBridge::Approve { id: r.array()?, choice: r.u32()?, signature: r.bytes(MAX_SIGNATURE)? },
            4 => FromBridge::Deny { id: r.array()? },
            5 => FromBridge::Push { ready: r.bool()? },
            _ => return Err(WireError::Format),
        };
        r.end(message)
    }
}
