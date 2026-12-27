//! What Tailscale on this PC says, asked without changing anything: the PC's address, and whether `tailscale serve`
//! forwards to the bridge. The user sets that up; nothing here does.

use std::net::Ipv4Addr;

use serde_json::Value;

pub trait Network: Send {
    /// This PC's Tailscale IPv4 address.
    fn address(&mut self) -> Option<Ipv4Addr>;
    /// Whether the tailnet port goes to the local one, as it came.
    fn forwards(&mut self, tailnet_port: u16, local_port: u16) -> bool;
}

/// The first line of `tailscale ip -4`, if it is an address of a tailnet (100.64.0.0/10).
pub fn parse_address(output: &str) -> Option<Ipv4Addr> {
    let address: Ipv4Addr = output.lines().next()?.trim().parse().ok()?;
    let [first, second, ..] = address.octets();
    (first == 100 && second & 0xc0 == 64).then_some(address)
}

/// In the JSON of `tailscale serve status --json`: a TCP forward, not one that takes TLS off.
pub fn forwards_to(status: &str, tailnet_port: u16, local_port: u16) -> bool {
    let Ok(status) = serde_json::from_str::<Value>(status) else { return false };
    let forward = |config: &Value| {
        let handler = &config["TCP"][tailnet_port.to_string()];
        let to = handler["TCPForward"].as_str().unwrap_or_default();
        let here = [format!("127.0.0.1:{local_port}"), format!("localhost:{local_port}")];
        here.iter().any(|h| h == to) && handler["TerminateTLS"].as_str().unwrap_or_default().is_empty()
    };
    // Without `--bg` the forward is in the foreground part.
    let foreground = status["Foreground"].as_object();
    forward(&status) || foreground.is_some_and(|f| f.values().any(forward))
}
