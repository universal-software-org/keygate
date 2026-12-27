//! SSH agent messages: list identities, sign request and `session-bind@openssh.com`. Everything else fails.
//!
//! A message here is the payload after the 4-byte length prefix.

use ed25519_dalek::{Signature, VerifyingKey};

/// Largest message accepted or worth reading.
pub const MAX_MESSAGE: usize = 256 * 1024;
const MAX_SESSION_ID: usize = 128;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const USERAUTH_REQUEST: u8 = 50;

const SESSION_BIND: &[u8] = b"session-bind@openssh.com";
const PUBLICKEY: &[u8] = b"publickey";
const HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";
const ED25519: &[u8] = b"ssh-ed25519";

/// A public key as it appears on the wire; keygate's name for one of its keys.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(Vec<u8>);

/// A server's host key as it appears on the wire.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostKey(Vec<u8>);

macro_rules! blob_type {
    ($t:ident) => {
        impl $t {
            pub fn new(blob: Vec<u8>) -> Self {
                Self(blob)
            }
            pub fn blob(&self) -> &[u8] {
                &self.0
            }
        }
    };
}
blob_type!(KeyId);
blob_type!(HostKey);

/// A sign request as the parser judged it. Only [`Connection::handle`] makes one, so what it says about the data is true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRequest {
    key: KeyId,
    data: Vec<u8>,
    flags: u32,
    login: bool,
    server: Option<HostKey>,
}

impl SignRequest {
    pub fn key(&self) -> &KeyId {
        &self.key
    }
    /// The bytes to sign.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    pub fn flags(&self) -> u32 {
        self.flags
    }
    /// An SSH login on a connection that is not forwarded. Nothing else is ever signed.
    pub fn is_login(&self) -> bool {
        self.login
    }
    /// The server, proven by `session-bind`. `None` means unknown.
    pub fn server(&self) -> Option<&HostKey> {
        self.server.as_ref()
    }
}

/// What to do with a message.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// Answer with [`identities`].
    ListIdentities,
    /// Give it to the approval machine.
    Sign(SignRequest),
    /// Send these bytes back.
    Reply(Vec<u8>),
}

#[derive(Debug)]
enum Bind {
    None,
    /// The one allowed bind was spent on something that did not verify.
    Failed,
    Bound {
        host: HostKey,
        session_id: Vec<u8>,
    },
}

/// The state of one pipe connection.
#[derive(Debug)]
pub struct Connection {
    bind: Bind,
    forwarded: bool,
}

impl Default for Connection {
    fn default() -> Self {
        Self::new()
    }
}

impl Connection {
    pub fn new() -> Self {
        Connection { bind: Bind::None, forwarded: false }
    }

    pub fn handle(&mut self, msg: &[u8]) -> Incoming {
        let fail = Incoming::Reply(failure());
        if msg.len() > MAX_MESSAGE {
            return fail;
        }
        let mut r = Reader(msg);
        match r.byte() {
            Some(REQUEST_IDENTITIES) if r.is_empty() => Incoming::ListIdentities,
            Some(SIGN_REQUEST) => self.sign(r).map_or(fail, Incoming::Sign),
            Some(EXTENSION) if r.string() == Some(SESSION_BIND) => {
                Incoming::Reply(if self.session_bind(r) { success() } else { failure() })
            }
            _ => fail,
        }
    }

    fn session_bind(&mut self, mut r: Reader) -> bool {
        let parsed = (|| {
            let fields = (r.string()?, r.string()?, r.string()?, r.byte()?);
            r.is_empty().then_some(fields)
        })();
        let first = matches!(self.bind, Bind::None);
        if first {
            self.bind = Bind::Failed;
        }
        let Some((host, session_id, sig, forwarding)) = parsed else {
            // The forwarding flag cannot be trusted to be absent.
            self.forwarded = true;
            return false;
        };
        // Believed even when the bind is refused: it can only take permission away.
        self.forwarded |= forwarding != 0;
        if !first || session_id.is_empty() || session_id.len() > MAX_SESSION_ID || !verify(host, session_id, sig) {
            return false;
        }
        self.bind = Bind::Bound { host: HostKey(host.to_vec()), session_id: session_id.to_vec() };
        true
    }

    fn sign(&self, mut r: Reader) -> Option<SignRequest> {
        let (key, data, flags) = (r.string()?, r.string()?, r.u32()?);
        if !r.is_empty() {
            return None;
        }
        let server = if self.forwarded { None } else { self.login(key, data) };
        Some(SignRequest {
            key: KeyId(key.to_vec()),
            data: data.to_vec(),
            flags,
            login: server.is_some(),
            server: server.flatten(),
        })
    }

    /// `None`: not a login for `key` on this connection. `Some(None)`: a login to an unknown server.
    fn login(&self, key: &[u8], data: &[u8]) -> Option<Option<HostKey>> {
        let mut r = Reader(data);
        let session_id = r.string()?;
        if r.byte()? != USERAUTH_REQUEST {
            return None;
        }
        let _user = r.string()?;
        let (service, method) = (r.string()?, r.string()?);
        let (has_signature, algorithm, key_inside) = (r.byte()?, r.string()?, r.string()?);
        let host_inside = match method {
            PUBLICKEY => None,
            HOSTBOUND => Some(r.string()?),
            _ => return None,
        };
        let well_formed = r.is_empty()
            && service == b"ssh-connection"
            && has_signature == 1
            && algorithm == ED25519
            && Reader(key).string() == Some(ED25519)
            && key_inside == key;
        if !well_formed {
            return None;
        }
        match &self.bind {
            Bind::Bound { host, session_id: bound } => {
                (session_id == bound && host_inside.is_none_or(|h| h == host.blob())).then(|| Some(host.clone()))
            }
            Bind::None | Bind::Failed => Some(None),
        }
    }
}

/// Whether `sig` is the signature of `session_id` by the Ed25519 host key `host`. Other types count as an unknown server.
fn verify(host: &[u8], session_id: &[u8], sig: &[u8]) -> bool {
    fn ed25519<const N: usize>(blob: &[u8]) -> Option<&[u8; N]> {
        let mut r = Reader(blob);
        let (kind, value) = (r.string()?, r.string()?);
        (kind == ED25519 && r.is_empty()).then(|| value.try_into().ok())?
    }
    let (Some(key), Some(sig)) = (ed25519::<32>(host), ed25519::<64>(sig)) else { return false };
    VerifyingKey::from_bytes(key).is_ok_and(|k| k.verify_strict(session_id, &Signature::from_bytes(sig)).is_ok())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// The length of the message a 4-byte prefix announces; `None` means drop the connection.
pub fn frame_len(prefix: [u8; 4]) -> Option<usize> {
    let n = usize::try_from(u32::from_be_bytes(prefix)).ok()?;
    (1..=MAX_MESSAGE).contains(&n).then_some(n)
}

/// A reply with its length prefix.
pub fn frame(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    put(&mut out, msg);
    out
}

pub fn failure() -> Vec<u8> {
    vec![FAILURE]
}

pub fn success() -> Vec<u8> {
    vec![SUCCESS]
}

pub fn identities(keys: &[(KeyId, &str)]) -> Vec<u8> {
    let mut out = vec![IDENTITIES_ANSWER];
    out.extend((keys.len() as u32).to_be_bytes());
    for (key, comment) in keys {
        put(&mut out, key.blob());
        put(&mut out, comment.as_bytes());
    }
    out
}

/// The answer to a sign request, from an Ed25519 signature.
pub fn signature(sig: &[u8; 64]) -> Vec<u8> {
    let mut blob = vec![];
    put(&mut blob, ED25519);
    put(&mut blob, sig);
    let mut out = vec![SIGN_RESPONSE];
    put(&mut out, &blob);
    out
}
