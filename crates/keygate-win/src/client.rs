//! One client on the pipe: reads its messages until it goes.

use std::io::{Read, Write};
use std::sync::Mutex;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::time::Duration;

use keygate_core::agent::{Connection, Incoming, frame, frame_len, success};

use crate::broker::{Msg, Raw};

/// The server's end of a connection.
pub trait Peer: Read + Write {
    /// Whether the client is still there. Asked while it waits for an answer.
    fn alive(&mut self) -> bool;
}

/// What is known about the client, fixed when it connected.
pub struct Client {
    pub conn: u64,
    /// The session proof from its command line. Never logged.
    pub tag: Option<String>,
    /// Its command line, made safe to show.
    pub command: String,
}

/// How often a waiting client is checked for having gone.
const POLL: Duration = Duration::from_millis(100);

/// Returns when the client goes, breaks the framing or keygate quits. `identities` is the answer to a list request, now.
pub fn serve(peer: &mut impl Peer, client: &Client, identities: &Mutex<Vec<u8>>, broker: &Sender<Msg>) {
    let mut connection = Connection::new();
    // The accepted session-bind, which a paired phone checks for itself.
    let mut bind = None;
    while let Some(message) = read_message(peer) {
        let answer = match connection.handle(&message) {
            Incoming::ListIdentities => identities.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            Incoming::Reply(bytes) => {
                // Only an accepted session-bind is answered so, and only once.
                if bytes == success() {
                    bind = Some(message);
                }
                bytes
            }
            Incoming::Sign(request) => {
                let (reply, answer) = channel();
                let raw = Raw { bind: bind.clone(), sign: message };
                let (tag, command) = (client.tag.clone(), client.command.clone());
                let msg = Msg::Sign { conn: client.conn, request, raw, tag, command, reply };
                if broker.send(msg).is_err() {
                    return;
                }
                loop {
                    match answer.recv_timeout(POLL) {
                        Ok(bytes) => break bytes,
                        Err(RecvTimeoutError::Timeout) if peer.alive() => {}
                        Err(RecvTimeoutError::Timeout) => {
                            let _ = broker.send(Msg::Gone { conn: client.conn });
                            return;
                        }
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                }
            }
        };
        if peer.write_all(&frame(&answer)).and_then(|()| peer.flush()).is_err() {
            return;
        }
    }
}

fn read_message(peer: &mut impl Peer) -> Option<Vec<u8>> {
    let mut prefix = [0; 4];
    peer.read_exact(&mut prefix).ok()?;
    let mut message = vec![0; frame_len(prefix)?];
    peer.read_exact(&mut message).ok()?;
    Some(message)
}
