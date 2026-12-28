//! `keygate-bridge.exe`: started by keygate.exe, which talks to it over stdin and stdout. It has no window and no console.
#![windows_subsystem = "windows"]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(windows)]
mod win;
#[cfg(unix)]
mod unix;

#[cfg(windows)]
fn main() {
    use std::sync::Arc;

    use keygate_bridge::{Config, Endpoints, Limits, Network};

    win::harden();
    #[allow(unused_mut)]
    let (mut port, mut network, mut endpoints): (u16, Box<dyn Network>, Endpoints) =
        (keygate_wire::PORT, Box::new(win::Tailscale), Endpoints::google());
    #[cfg(feature = "test-net")]
    test::redirect(&mut port, &mut network, &mut endpoints);
    let config = Config { port, network, endpoints, protect: Arc::new(win::Dpapi), limits: Limits::default() };
    keygate_bridge::run(config, std::io::stdin().lock(), std::io::stdout());
}

#[cfg(unix)]
fn main() {
    use std::sync::Arc;

    use keygate_bridge::{Config, Endpoints, Limits, Network};

    unix::harden();
    #[allow(unused_mut)]
    let (mut port, mut network, mut endpoints): (u16, Box<dyn Network>, Endpoints) =
        (keygate_wire::PORT, Box::new(unix::Tailscale), Endpoints::google());
    #[cfg(feature = "test-net")]
    test::redirect(&mut port, &mut network, &mut endpoints);
    let config = Config { port, network, endpoints, protect: Arc::new(unix::FileProtect), limits: Limits::default() };
    keygate_bridge::run(config, std::io::stdin().lock(), std::io::stdout());
}

/// For tests only: another port, a given address instead of Tailscale's and a local stand-in for Google.
#[cfg(all(any(windows, unix), feature = "test-net"))]
mod test {
    use std::net::Ipv4Addr;

    use keygate_bridge::{Endpoints, Network};

    struct Given(Ipv4Addr);

    impl Network for Given {
        fn address(&mut self) -> Option<Ipv4Addr> {
            Some(self.0)
        }
        fn forwards(&mut self, _: u16, _: u16) -> bool {
            std::env::var_os("KEYGATE_TEST_UNFORWARDED").is_none()
        }
    }

    pub fn redirect(port: &mut u16, network: &mut Box<dyn Network>, endpoints: &mut Endpoints) {
        let variable = |name: &str| std::env::var(name).ok();
        // Never Tailscale or Google from a test build, whether or not the variables are there.
        *port = variable("KEYGATE_TEST_BRIDGE_PORT").and_then(|p| p.parse().ok()).unwrap_or(0);
        *network = Box::new(Given(Ipv4Addr::LOCALHOST));
        *endpoints = Endpoints::local(&variable("KEYGATE_TEST_PUSH_URL").unwrap_or_else(|| "http://127.0.0.1:9".into()));
    }
}

#[cfg(not(any(windows, unix)))]
fn main() {
    eprintln!("keygate-bridge is supported on Windows, Linux, and macOS");
}
