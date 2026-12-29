//! What Tailscale on this PC says, asked without changing anything: the PC's address, and whether `tailscale serve`
//! forwards to the bridge. The user sets that up; nothing here does.

use std::net::Ipv4Addr;

use serde_json::Value;

use crate::net::{NetSnapshot, ServeStatus};

pub trait Network: Send {
    /// This PC's Tailscale IPv4 address (legacy / Unix / test helper).
    fn address(&mut self) -> Option<Ipv4Addr>;
    /// Whether the tailnet port goes to the local one, as it came.
    fn forwards(&mut self, tailnet_port: u16, local_port: u16) -> bool;
    /// Detailed `tailscale serve` status for `tailnet_port`.
    fn serve_status(&mut self, tailnet_port: u16, local_port: u16) -> ServeStatus {
        if self.forwards(tailnet_port, local_port) { ServeStatus::Ours } else { ServeStatus::None }
    }
    /// Snapshot of OS adapters, mDNS hostname, and Tailscale serve status.
    fn snapshot(&mut self, tailnet_port: u16, local_port: u16) -> NetSnapshot {
        NetSnapshot {
            adapters: Vec::new(),
            mdns_hostname: None,
            tailscale_serve: self.serve_status(tailnet_port, local_port),
            legacy_tailscale_ip: self.address(),
        }
    }
    /// Optionally registers `_keygate._tcp.local` mDNS service on `port`; dropping the returned guard deregisters it.
    fn register_mdns(&mut self, _port: u16) -> Option<Box<dyn Send>> {
        None
    }
}

/// The first line of `tailscale ip -4`, if it is an address of a tailnet (100.64.0.0/10).
pub fn parse_address(output: &str) -> Option<Ipv4Addr> {
    let address: Ipv4Addr = output.lines().next()?.trim().parse().ok()?;
    let [first, second, ..] = address.octets();
    (first == 100 && second & 0xc0 == 64).then_some(address)
}

/// Inspects `tailscale serve status --json` for `tailnet_port`:
/// - `Ours`: forwards TCP directly to `127.0.0.1:local_port` (or `localhost:local_port`) without TLS termination.
/// - `Conflict`: handles `tailnet_port` on TCP, but forwards elsewhere or terminates TLS.
/// - `None`: no TCP handler on `tailnet_port`.
pub fn serve_status_from_json(status: &str, tailnet_port: u16, local_port: u16) -> ServeStatus {
    let Ok(status) = serde_json::from_str::<Value>(status) else { return ServeStatus::None };
    let port_key = tailnet_port.to_string();
    let here = [format!("127.0.0.1:{local_port}"), format!("localhost:{local_port}")];
    let inspect = |config: &Value| -> ServeStatus {
        let Some(handler) = config.get("TCP").and_then(|t| t.get(&port_key)).and_then(Value::as_object) else {
            return ServeStatus::None;
        };
        let to = handler.get("TCPForward").and_then(Value::as_str).unwrap_or_default();
        let terminates = !handler.get("TerminateTLS").and_then(Value::as_str).unwrap_or_default().is_empty();
        if here.iter().any(|h| h == to) && !terminates {
            ServeStatus::Ours
        } else {
            ServeStatus::Conflict
        }
    };
    let mut best = inspect(&status);
    if best == ServeStatus::Ours {
        return ServeStatus::Ours;
    }
    if let Some(fg) = status.get("Foreground").and_then(Value::as_object) {
        for config in fg.values() {
            match inspect(config) {
                ServeStatus::Ours => return ServeStatus::Ours,
                ServeStatus::Conflict => best = ServeStatus::Conflict,
                ServeStatus::None => {}
            }
        }
    }
    best
}

/// In the JSON of `tailscale serve status --json`: a TCP forward, not one that takes TLS off.
pub fn forwards_to(status: &str, tailnet_port: u16, local_port: u16) -> bool {
    serve_status_from_json(status, tailnet_port, local_port) == ServeStatus::Ours
}
