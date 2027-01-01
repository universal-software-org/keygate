//! SSH agent messages: list identities, sign request and `session-bind@openssh.com`. Everything else fails.
//!
//! A message here is the payload after the 4-byte length prefix.

use ed25519_dalek::{Signature, VerifyingKey};
use ml_dsa::signature::Verifier as _;
use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature as MlDsa44Signature, VerifyingKey as MlDsa44VerifyingKey};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};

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
const ECDSA_P384: &[u8] = b"ecdsa-sha2-nistp384";
const NISTP384: &[u8] = b"nistp384";
const MLDSA44_ED25519: &[u8] = b"ssh-mldsa44-ed25519";
const MLDSA44_PK_LEN: usize = 1312;
const MLDSA44_SIG_LEN: usize = 2420;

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
        let supported_alg = matches!(algorithm, ED25519 | ECDSA_P384 | MLDSA44_ED25519);
        let well_formed = r.is_empty()
            && service == b"ssh-connection"
            && has_signature == 1
            && supported_alg
            && Reader(key).string() == Some(algorithm)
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

/// Returns the SSH algorithm name if `blob` is a structurally valid supported public key
/// (`ssh-ed25519`, `ecdsa-sha2-nistp384`, or `ssh-mldsa44-ed25519`).
pub fn key_algorithm(blob: &[u8]) -> Option<&'static str> {
    let mut r = Reader(blob);
    match r.string()? {
        ED25519 => {
            let pk = r.string()?;
            (pk.len() == 32 && r.is_empty()).then_some("ssh-ed25519")
        }
        ECDSA_P384 => {
            let curve = r.string()?;
            let point = r.string()?;
            (curve == NISTP384 && point.len() == 97 && point[0] == 4 && r.is_empty()).then_some("ecdsa-sha2-nistp384")
        }
        MLDSA44_ED25519 => {
            let composite = r.string()?;
            (composite.len() == MLDSA44_PK_LEN + 32 && r.is_empty()).then_some("ssh-mldsa44-ed25519")
        }
        _ => None,
    }
}

/// Whether `sig` is a valid signature of `session_id` by `host` (`ssh-ed25519`, `ecdsa-sha2-nistp384`, or `ssh-mldsa44-ed25519`).
/// Other types count as an unknown server.
fn verify(host: &[u8], session_id: &[u8], sig: &[u8]) -> bool {
    let mut hr = Reader(host);
    let Some(kind) = hr.string() else { return false };
    match kind {
        ED25519 => {
            let (Some(key), true) = (hr.string().and_then(|v| <[u8; 32]>::try_from(v).ok()), hr.is_empty()) else {
                return false;
            };
            let mut sr = Reader(sig);
            let Some(sig_bytes) =
                (sr.string() == Some(ED25519)).then(|| sr.string()).flatten().filter(|_| sr.is_empty())
            else {
                return false;
            };
            let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes) else { return false };
            VerifyingKey::from_bytes(&key)
                .is_ok_and(|k| k.verify_strict(session_id, &Signature::from_bytes(&sig_arr)).is_ok())
        }
        ECDSA_P384 => {
            let (Some(curve), Some(point), true) = (hr.string(), hr.string(), hr.is_empty()) else { return false };
            if curve != NISTP384 || point.len() != 97 || point[0] != 4 {
                return false;
            }
            let Ok(vk) = P384VerifyingKey::from_sec1_bytes(point) else { return false };
            let mut sr = Reader(sig);
            let Some(sig_blob) =
                (sr.string() == Some(ECDSA_P384)).then(|| sr.string()).flatten().filter(|_| sr.is_empty())
            else {
                return false;
            };
            let Some(raw) = decode_ecdsa_mpint_pair::<48>(sig_blob) else { return false };
            let Ok(p384_sig) = P384Signature::from_slice(&raw) else { return false };
            vk.verify(session_id, &p384_sig).is_ok()
        }
        MLDSA44_ED25519 => {
            let (Some(comp_pk), true) = (hr.string(), hr.is_empty()) else { return false };
            if comp_pk.len() != MLDSA44_PK_LEN + 32 {
                return false;
            }
            let mut sr = Reader(sig);
            let Some(comp_sig) =
                (sr.string() == Some(MLDSA44_ED25519)).then(|| sr.string()).flatten().filter(|_| sr.is_empty())
            else {
                return false;
            };
            if comp_sig.len() != MLDSA44_SIG_LEN + 64 {
                return false;
            }
            let (mldsa_pk_bytes, ed_pk_bytes) = comp_pk.split_at(MLDSA44_PK_LEN);
            let (mldsa_sig_bytes, ed_sig_bytes) = comp_sig.split_at(MLDSA44_SIG_LEN);
            let Ok(ed_pk): Result<[u8; 32], _> = ed_pk_bytes.try_into() else { return false };
            let Ok(ed_sig): Result<[u8; 64], _> = ed_sig_bytes.try_into() else { return false };
            let ed_ok = VerifyingKey::from_bytes(&ed_pk)
                .is_ok_and(|k| k.verify_strict(session_id, &Signature::from_bytes(&ed_sig)).is_ok());
            if !ed_ok {
                return false;
            }
            let Ok(mldsa_pk_arr): Result<[u8; MLDSA44_PK_LEN], _> = mldsa_pk_bytes.try_into() else { return false };
            let mldsa_vk = MlDsa44VerifyingKey::<MlDsa44>::decode(&EncodedVerifyingKey::<MlDsa44>::from(mldsa_pk_arr));
            let Ok(mldsa_sig) = MlDsa44Signature::<MlDsa44>::try_from(mldsa_sig_bytes) else { return false };
            mldsa_vk.verify(session_id, &mldsa_sig).is_ok()
        }
        _ => false,
    }
}

/// Decodes RFC 5656 `(mpint r || mpint s)` into fixed-width big-endian `r || s`.
fn decode_ecdsa_mpint_pair<const N: usize>(blob: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader(blob);
    let (r_bytes, s_bytes) = (r.string()?, r.string()?);
    if !r.is_empty() {
        return None;
    }
    let mut out = vec![0u8; N * 2];
    copy_mpint::<N>(r_bytes, &mut out[..N])?;
    copy_mpint::<N>(s_bytes, &mut out[N..])?;
    Some(out)
}

fn copy_mpint<const N: usize>(mpint: &[u8], dst: &mut [u8]) -> Option<()> {
    let trimmed = match mpint.strip_prefix(&[0x00]) {
        Some(rest) if rest.first().is_some_and(|&b| b & 0x80 != 0) => rest,
        Some(_) => return None, // non-minimal leading zero
        None if mpint.first().is_some_and(|&b| b & 0x80 != 0) => return None, // negative mpint
        None => mpint,
    };
    if trimmed.is_empty() || trimmed.len() > N {
        return None;
    }
    dst[N - trimmed.len()..].copy_from_slice(trimmed);
    Some(())
}

fn put_mpint(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let trimmed = &bytes[start..];
    if trimmed.is_empty() {
        put(out, &[]);
    } else if trimmed[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(trimmed.len() + 1);
        padded.push(0);
        padded.extend_from_slice(trimmed);
        put(out, &padded);
    } else {
        put(out, trimmed);
    }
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

/// The answer to a sign request, from an ECDSA P-384 signature (`r || s`, 96 bytes) in RFC 5656 format.
pub fn signature_p384(sig: &[u8; 96]) -> Vec<u8> {
    let mut inner = vec![];
    put_mpint(&mut inner, &sig[..48]);
    put_mpint(&mut inner, &sig[48..]);
    let mut blob = vec![];
    put(&mut blob, ECDSA_P384);
    put(&mut blob, &inner);
    let mut out = vec![SIGN_RESPONSE];
    put(&mut out, &blob);
    out
}

/// The answer to a sign request, from an `ssh-mldsa44-ed25519` composite signature.
pub fn signature_mldsa44_ed25519(mldsa_sig: &[u8; MLDSA44_SIG_LEN], ed_sig: &[u8; 64]) -> Vec<u8> {
    let mut comp = Vec::with_capacity(MLDSA44_SIG_LEN + 64);
    comp.extend_from_slice(mldsa_sig);
    comp.extend_from_slice(ed_sig);
    let mut blob = vec![];
    put(&mut blob, MLDSA44_ED25519);
    put(&mut blob, &comp);
    let mut out = vec![SIGN_RESPONSE];
    put(&mut out, &blob);
    out
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Stands in for the curve math: any signature may or may not verify.
    fn any_verify(_host: &[u8], _session_id: &[u8], _sig: &[u8]) -> bool {
        kani::any()
    }

    fn any_connection() -> Connection {
        let bind = match kani::any::<u8>() {
            0 => Bind::None,
            1 => Bind::Failed,
            _ => Bind::Bound { host: HostKey(vec![kani::any()]), session_id: vec![kani::any()] },
        };
        Connection { bind, forwarded: kani::any() }
    }

    /// A slice of any length up to `N` with any content.
    fn any_slice<const N: usize>(store: &[u8; N]) -> &[u8] {
        let len: usize = kani::any();
        kani::assume(len <= N);
        &store[..len]
    }

    /// A sign request whose lengths are fixed and whose judged fields are all symbolic.
    struct Login {
        msg: Vec<u8>,
        session_id: u8,
        host: u8,
        hostbound: bool,
        /// Everything that does not depend on the connection is as a login needs it.
        well_formed: bool,
    }

    /// `hostbound` is fixed by the caller, so that every length is known to the checker.
    fn any_login(hostbound: bool) -> Login {
        let session_id: u8 = kani::any();
        let host: u8 = kani::any();
        let kind: u8 = kani::any();
        let has_signature: u8 = kani::any();
        let service: [u8; 14] = kani::any();
        let algorithm: [u8; 11] = kani::any();
        let inner: u8 = kani::any();
        let inner_asked: u8 = kani::any();

        let mut key = Vec::new();
        put(&mut key, ED25519);
        put(&mut key, &[inner_asked]);
        let mut key_inside = Vec::new();
        put(&mut key_inside, ED25519);
        put(&mut key_inside, &[inner]);

        let mut data = Vec::new();
        put(&mut data, &[session_id]);
        data.push(kind);
        put(&mut data, b"u");
        put(&mut data, &service);
        put(&mut data, if hostbound { HOSTBOUND } else { PUBLICKEY });
        data.push(has_signature);
        put(&mut data, &algorithm);
        put(&mut data, &key_inside);
        if hostbound {
            put(&mut data, &[host]);
        }

        let mut msg = vec![SIGN_REQUEST];
        put(&mut msg, &key);
        put(&mut msg, &data);
        msg.extend([0; 4]);

        let well_formed = kind == USERAUTH_REQUEST
            && service == *b"ssh-connection"
            && has_signature == 1
            && algorithm == *b"ssh-ed25519"
            && inner == inner_asked;
        Login { msg, session_id, host, hostbound, well_formed }
    }

    #[kani::proof]
    fn frame_len_is_bounded() {
        let prefix: [u8; 4] = kani::any();
        let n = u32::from_be_bytes(prefix) as usize;
        match frame_len(prefix) {
            Some(got) => assert!(got == n && n >= 1 && n <= MAX_MESSAGE),
            None => assert!(n == 0 || n > MAX_MESSAGE),
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn reader_stays_in_bounds() {
        let store: [u8; 32] = kani::any();
        let bytes = any_slice(&store);
        let mut r = Reader(bytes);
        match r.string() {
            Some(s) => {
                assert!(s.len() + 4 + r.0.len() == bytes.len());
                assert!(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize == s.len());
            }
            None => assert!(
                bytes.len() < 4 || u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize > bytes.len() - 4
            ),
        }
        kani::cover!(r.0.len() > 0);
        let n: usize = kani::any();
        let before = r.0.len();
        assert!(r.take(n).is_some() == (n <= before));
    }

    /// Any bytes at all, on a connection in any state.
    #[kani::proof]
    #[kani::stub(verify, any_verify)]
    #[kani::unwind(36)]
    fn handle_any_bytes() {
        let store: [u8; 20] = kani::any();
        let msg = any_slice(&store);
        let mut c = any_connection();
        let forwarded = c.forwarded;
        let got = c.handle(msg);
        assert!(!forwarded || c.forwarded);
        if let Incoming::Sign(req) = &got {
            assert!(msg[0] == SIGN_REQUEST);
            // Too short to hold a userauth request.
            assert!(!req.is_login() && req.server().is_none());
            assert!(req.key().blob().len() + req.data().len() == msg.len() - 13);
        }
        kani::cover!(matches!(got, Incoming::Sign(_)));
        kani::cover!(got == Incoming::ListIdentities);
    }

    /// `is_login` exactly when the data is a userauth request for this key, on this session, not forwarded.
    fn login_is_exact(hostbound: bool) {
        let login = any_login(hostbound);
        let mut c = any_connection();
        let expected = login.well_formed
            && !c.forwarded
            && match &c.bind {
                Bind::Bound { host, session_id } => {
                    session_id[..] == [login.session_id] && (!login.hostbound || host.blob() == [login.host])
                }
                Bind::None | Bind::Failed => true,
            };
        let Incoming::Sign(req) = c.handle(&login.msg) else { panic!("a sign request") };
        assert!(req.is_login() == expected);
        assert!(req.server().is_none() || expected);
        kani::cover!(req.is_login() && req.server().is_some());
        kani::cover!(req.is_login() && req.server().is_none());
        kani::cover!(!req.is_login());
    }

    #[kani::proof]
    #[kani::stub(verify, any_verify)]
    #[kani::unwind(36)]
    fn publickey_login_is_exact() {
        login_is_exact(false);
    }

    #[kani::proof]
    #[kani::stub(verify, any_verify)]
    #[kani::unwind(36)]
    fn hostbound_login_is_exact() {
        login_is_exact(true);
    }

    /// Whatever follows the name of `session-bind`, on a connection in any state: the forwarding flag, or bytes that hide
    /// it, mark the connection as forwarded for good. With [`login_is_exact`], nothing is a login on it after that.
    #[kani::proof]
    #[kani::stub(verify, any_verify)]
    #[kani::unwind(28)]
    fn session_bind_marks_forwarding() {
        const HEAD: usize = 1 + 4 + SESSION_BIND.len();
        let tail: [u8; 14] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= tail.len());
        let mut msg = [0; HEAD + 14];
        msg[0] = EXTENSION;
        msg[1..5].copy_from_slice(&(SESSION_BIND.len() as u32).to_be_bytes());
        msg[5..HEAD].copy_from_slice(SESSION_BIND);
        msg[HEAD..].copy_from_slice(&tail);

        // Three strings and then the flag, with nothing after it.
        let mut r = Reader(&tail[..len]);
        let flag = (|| {
            for _ in 0..3 {
                r.string()?;
            }
            r.byte()
        })();
        let hidden_or_set = !r.is_empty() || flag != Some(0);

        let mut c = any_connection();
        let was_forwarded = c.forwarded;
        let was_first = matches!(c.bind, Bind::None);
        let was_bound = matches!(c.bind, Bind::Bound { .. });
        let reply = c.handle(&msg[..HEAD + len]);
        let accepted = reply == Incoming::Reply(success());
        assert!(accepted || reply == Incoming::Reply(failure()));
        assert!(!accepted || was_first);
        assert!(matches!(c.bind, Bind::Bound { .. }) == (accepted || was_bound));
        assert!(!matches!(c.bind, Bind::None));
        assert!(c.forwarded == (was_forwarded || hidden_or_set));
        kani::cover!(accepted && c.forwarded);
        kani::cover!(accepted && !c.forwarded);
        kani::cover!(!accepted && !c.forwarded);
    }

    #[kani::proof]
    #[kani::unwind(70)]
    fn replies_are_framed() {
        let msg: [u8; 4] = kani::any();
        let framed = frame(&msg);
        assert!(framed.len() == 8 && framed[..4] == [0, 0, 0, 4] && framed[4..] == msg);
        let sig: [u8; 64] = kani::any();
        let answer = signature(&sig);
        let mut r = Reader(&answer);
        assert!(r.byte() == Some(SIGN_RESPONSE));
        let blob = r.string().unwrap();
        assert!(r.is_empty());
        assert!(blob.len() == 4 + 11 + 4 + 64 && blob[blob.len() - 64..] == sig);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn identities_list_every_byte() {
        let (key, comment): (u8, u8) = (kani::any(), kani::any_where(|c: &u8| c.is_ascii()));
        let comment = [comment];
        let list = identities(&[(KeyId(vec![key]), std::str::from_utf8(&comment).unwrap())]);
        let mut r = Reader(&list);
        assert!(r.byte() == Some(IDENTITIES_ANSWER) && r.u32() == Some(1));
        assert!(r.string() == Some(&[key][..]) && r.string() == Some(&comment[..]) && r.is_empty());
    }
}
