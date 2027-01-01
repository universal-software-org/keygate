//! A phone for tests: it speaks `docs/BRIDGE.md` over TLS with the certificate pinned, checks a request with keygate-core
//! as the app will, and signs with throwaway keys. Also the body of the `testphone` example.

use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use keygate_core::agent::{Connection, Incoming};
use keygate_core::approval;
use keygate_core::machine::WindowTime;
use keygate_core::proof;
use keygate_wire::phone::*;
use keygate_wire::qr::Qr;
use keygate_wire::read_frame;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};

/// Accepts the one certificate with this SHA-256, and no other.
#[derive(Debug)]
struct Pinned([u8; 32], Arc<CryptoProvider>);

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end: &CertificateDer,
        _: &[CertificateDer],
        _: &ServerName,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let good = <[u8; 32]>::from(Sha256::digest(end)) == self.0;
        good.then(ServerCertVerified::assertion).ok_or_else(|| rustls::Error::General("another certificate".into()))
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, signed, &self.1.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, signed, &self.1.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.1.signature_verification_algorithms.supported_schemes()
    }
}

/// One connection, after the bridge's hello.
pub struct Session {
    tls: StreamOwned<ClientConnection, TcpStream>,
    pub challenge: [u8; 32],
}

impl Session {
    /// `None`: no connection, or another certificate.
    pub fn open(address: SocketAddr, fingerprint: [u8; 32]) -> Option<Session> {
        Session::open_with(address, fingerprint, &rustls::version::TLS13)
    }

    pub fn open_with(
        address: SocketAddr,
        fingerprint: [u8; 32],
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Option<Session> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Self::open_with_provider(address, fingerprint, version, provider)
    }

    #[allow(dead_code)]
    pub fn open_with_provider(
        address: SocketAddr,
        fingerprint: [u8; 32],
        version: &'static rustls::SupportedProtocolVersion,
        provider: Arc<CryptoProvider>,
    ) -> Option<Session> {
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned(fingerprint, provider)))
            .with_no_client_auth();
        let stream = TcpStream::connect_timeout(&address, Duration::from_secs(5)).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(20))).ok()?;
        let connection = ClientConnection::new(Arc::new(config), ServerName::try_from("keygate").ok()?).ok()?;
        let mut session = Session { tls: StreamOwned::new(connection, stream), challenge: [0; 32] };
        let Some(ServerMessage::Hello { challenge }) = session.receive() else { return None };
        session.challenge = challenge.try_into().ok()?;
        Some(session)
    }

    #[allow(dead_code)]
    pub fn negotiated_kx_group(&self) -> Option<rustls::NamedGroup> {
        self.tls.conn.negotiated_key_exchange_group().map(|g| g.name())
    }

    #[allow(dead_code)]
    pub fn negotiated_cipher_suite(&self) -> Option<rustls::CipherSuite> {
        self.tls.conn.negotiated_cipher_suite().map(|s| s.suite())
    }

    #[allow(dead_code)]
    pub fn peer_cert_der(&self) -> Option<Vec<u8>> {
        self.tls.conn.peer_certificates()?.first().map(|c| c.as_ref().to_vec())
    }

    pub fn receive(&mut self) -> Option<ServerMessage> {
        let payload = read_frame(&mut self.tls, MAX_SERVER).ok()??;
        decode(&payload).ok()
    }

    /// `None`: the bridge closed without an answer.
    pub fn ask(&mut self, message: &ClientMessage) -> Option<ServerMessage> {
        self.send(&encode(message).ok()?)?;
        self.receive()
    }

    pub fn send(&mut self, bytes: &[u8]) -> Option<()> {
        self.tls.write_all(bytes).and_then(|()| self.tls.flush()).ok()
    }
}

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).expect("a key")
}

pub fn point(seed: u8) -> Vec<u8> {
    key(seed).verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

pub fn sign(key: &SigningKey, bytes: &[u8]) -> Vec<u8> {
    let signature: DerSignature = key.sign(bytes);
    signature.as_bytes().to_vec()
}

pub fn connection_key(seed: u8) -> p384::ecdsa::SigningKey {
    p384::ecdsa::SigningKey::from_slice(&[seed; 48]).expect("a p384 key")
}

pub fn connection_point(seed: u8) -> Vec<u8> {
    connection_key(seed).verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

pub fn connection_sign(key: &p384::ecdsa::SigningKey, bytes: &[u8]) -> Vec<u8> {
    use p384::ecdsa::signature::Signer as _;
    let signature: p384::ecdsa::DerSignature = key.sign(bytes);
    signature.as_bytes().to_vec()
}

/// The phone, with what it learned when pairing.
#[derive(Clone)]
pub struct Phone {
    pub address: SocketAddr,
    pub fingerprint: [u8; 32],
    pub pairing: [u8; 16],
    /// The seeds of its two keys.
    pub approval: u8,
    pub connection: u8,
}

impl Phone {
    pub fn new(qr: &Qr) -> Phone {
        let addr: SocketAddr = qr.endpoints[0].format().parse().unwrap();
        Phone { address: addr, fingerprint: qr.fingerprint, pairing: [0; 16], approval: 5, connection: 6 }
    }

    pub fn connect(&self) -> Option<Session> {
        Session::open(self.address, self.fingerprint)
    }

    pub fn pair_message(&self, secret: &[u8], name: &str) -> ClientMessage {
        let (approval, connection) = (point(self.approval), connection_point(self.connection));
        ClientMessage::Pair { secret: secret.to_vec(), approval, connection, name: name.into(), unlock: None }
    }

    /// Sends its keys with the QR code's secret. `None`: refused.
    pub fn pair(&self, secret: &[u8], name: &str) -> Option<PairState> {
        match self.connect()?.ask(&self.pair_message(secret, name))? {
            ServerMessage::Pairing { state, .. } => Some(state),
            _ => None,
        }
    }

    /// What became of its pairing; keeps the pairing id once confirmed.
    pub fn pair_status(&mut self) -> Option<PairState> {
        let mut session = self.connect()?;
        let signed = pair_status_bytes(&session.challenge, &self.fingerprint);
        let signature = connection_sign(&connection_key(self.connection), &signed);
        match session.ask(&ClientMessage::PairStatus { signature })? {
            ServerMessage::Pairing { state, pairing } => {
                if let Some(pairing) = pairing {
                    self.pairing = pairing.try_into().ok()?;
                }
                Some(state)
            }
            _ => None,
        }
    }

    /// A connection that has proven to be this phone.
    pub fn authenticated(&self) -> Option<Session> {
        let mut session = self.connect()?;
        let signed = connect_bytes(&session.challenge, &self.pairing, &self.fingerprint);
        let signature = connection_sign(&connection_key(self.connection), &signed);
        match session.ask(&ClientMessage::Auth { signature })? {
            ServerMessage::Ok {} => Some(session),
            _ => None,
        }
    }

    pub fn ask(&self, message: ClientMessage) -> Option<ServerMessage> {
        self.authenticated()?.ask(&message)
    }

    /// Vault, requests, keys and the latest refusal.
    pub fn list(&self) -> Option<ServerMessage> {
        self.ask(ClientMessage::List {})
    }

    pub fn requests(&self) -> Vec<Request> {
        match self.list() {
            Some(ServerMessage::State { requests, .. }) => requests,
            _ => vec![],
        }
    }

    /// The bytes the fingerprint signs, after the phone has checked the login itself.
    pub fn signed_bytes(&self, request: &Request, choice: u32, wall: u64) -> Result<Vec<u8>, String> {
        let mut connection = Connection::new();
        if let Some(bind) = &request.bind {
            connection.handle(bind);
        }
        let Incoming::Sign(login) = connection.handle(&request.sign) else { return Err("not a sign request".into()) };
        if !login.is_login() {
            return Err("not a login".into());
        }
        let session = match &request.proof {
            None => None,
            Some(tag) => Some(*proof::verify(tag, wall).map_err(|e| format!("proof: {e:?}"))?.session().as_bytes()),
        };
        let choice = WindowTime::ALL.into_iter().find(|t| t.duration().as_secs() == u64::from(choice));
        let nonce = request.nonce[..].try_into().map_err(|_| "nonce")?;
        let (data, server) = (login.data(), login.server());
        Ok(approval::Request { pairing: self.pairing, nonce, data, key: login.key(), server, session, shared: request.shared }
            .signed_bytes(choice))
    }

    pub fn approval(&self, request: &Request, choice: u32, wall: u64) -> Result<ClientMessage, String> {
        let signature = sign(&key(self.approval), &self.signed_bytes(request, choice, wall)?);
        Ok(ClientMessage::Approve { id: request.id.clone(), choice, signature })
    }

    fn outcome(&self, message: ClientMessage) -> Option<Outcome> {
        match self.ask(message)? {
            ServerMessage::Result { outcome } => Some(outcome),
            _ => None,
        }
    }

    pub fn approve(&self, request: &Request, choice: u32, wall: u64) -> Option<Outcome> {
        self.outcome(self.approval(request, choice, wall).ok()?)
    }

    pub fn deny(&self, id: &[u8]) -> Option<Outcome> {
        self.outcome(ClientMessage::Deny { id: id.to_vec() })
    }
}
