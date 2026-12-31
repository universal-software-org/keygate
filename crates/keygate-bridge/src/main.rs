//! `keygate-bridge.exe`: started by keygate.exe, which talks to it over stdin and stdout. It has no window and no console.
#![windows_subsystem = "windows"]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod win;

#[cfg(any(windows, unix))]
fn try_cli() -> Option<std::process::ExitCode> {
    use std::path::PathBuf;
    use std::process::ExitCode;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first().map(String::as_str)?;
    match first {
        "--version" | "-V" => {
            let ver = option_env!("KEYGATE_BUILD_VERSION").filter(|s| !s.is_empty()).unwrap_or(env!("CARGO_PKG_VERSION"));
            match option_env!("KEYGATE_BUILD_COMMIT").filter(|s| !s.is_empty()) {
                Some(commit) => println!("keygate-bridge {ver} ({commit})"),
                None => println!("keygate-bridge {ver}"),
            }
            Some(ExitCode::SUCCESS)
        }
        "fetch-manifest" => {
            let mut channel = "stable";
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--channel" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("keygate-bridge: --channel needs a value");
                        return Some(ExitCode::FAILURE);
                    };
                    channel = val.as_str();
                    i += 2;
                } else {
                    eprintln!("keygate-bridge: unknown argument {}", args[i]);
                    return Some(ExitCode::FAILURE);
                }
            }
            match keygate_bridge::update::fetch_manifest(channel) {
                Ok(text) => {
                    print!("{text}");
                    Some(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("keygate-bridge: {e}");
                    Some(ExitCode::FAILURE)
                }
            }
        }
        "download-installer" => {
            let (mut channel, mut version, mut out, mut sha256, mut size) =
                ("stable", None::<String>, None::<PathBuf>, None::<String>, None::<u64>);
            let mut i = 1;
            while i < args.len() {
                let flag = args[i].as_str();
                let Some(val) = args.get(i + 1) else {
                    eprintln!("keygate-bridge: {flag} needs a value");
                    return Some(ExitCode::FAILURE);
                };
                match flag {
                    "--channel" => channel = val.as_str(),
                    "--version" => version = Some(val.clone()),
                    "--out" => out = Some(PathBuf::from(val)),
                    "--sha256" => sha256 = Some(val.clone()),
                    "--size" => match val.parse::<u64>() {
                        Ok(n) => size = Some(n),
                        Err(_) => {
                            eprintln!("keygate-bridge: invalid --size");
                            return Some(ExitCode::FAILURE);
                        }
                    },
                    _ => {
                        eprintln!("keygate-bridge: unknown argument {flag}");
                        return Some(ExitCode::FAILURE);
                    }
                }
                i += 2;
            }
            let (Some(version), Some(out), Some(sha256), Some(size)) = (version, out, sha256, size) else {
                eprintln!("keygate-bridge: download-installer requires --version, --out, --sha256, --size");
                return Some(ExitCode::FAILURE);
            };
            match keygate_bridge::update::download_installer(channel, &version, &out, &sha256, size) {
                Ok(()) => Some(ExitCode::SUCCESS),
                Err(e) => {
                    eprintln!("keygate-bridge: {e}");
                    Some(ExitCode::FAILURE)
                }
            }
        }
        _ => None,
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::sync::Arc;

    use keygate_bridge::{Config, Endpoints, Limits, Network};

    win::harden();
    if let Some(code) = try_cli() {
        return code;
    }
    #[allow(unused_mut)]
    let (mut port, mut network, mut endpoints): (u16, Box<dyn Network>, Endpoints) =
        (keygate_wire::PORT, Box::new(win::Tailscale::default()), Endpoints::google());
    #[cfg(feature = "test-net")]
    test::redirect(&mut port, &mut network, &mut endpoints);
    let config = Config { port, network, endpoints, protect: Arc::new(win::Dpapi), limits: Limits::default() };
    keygate_bridge::run(config, std::io::stdin().lock(), std::io::stdout());
    std::process::ExitCode::SUCCESS
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    use std::sync::Arc;

    use keygate_bridge::{Config, Endpoints, Limits, Network};

    unix::harden();
    if let Some(code) = try_cli() {
        return code;
    }
    #[allow(unused_mut)]
    let (mut port, mut network, mut endpoints): (u16, Box<dyn Network>, Endpoints) =
        (keygate_wire::PORT, Box::new(unix::Tailscale), Endpoints::google());
    #[cfg(feature = "test-net")]
    test::redirect(&mut port, &mut network, &mut endpoints);
    let config = Config { port, network, endpoints, protect: Arc::new(unix::FileProtect), limits: Limits::default() };
    keygate_bridge::run(config, std::io::stdin().lock(), std::io::stdout());
    std::process::ExitCode::SUCCESS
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
