//! Platform-independent network adapter selection, endpoint ranking, and Tailscale coexistence policy.

use std::net::Ipv4Addr;

use keygate_wire::ipc::{ConnectMode, NetHint, Reach, Transport};
use keygate_wire::qr::{Endpoint, MAX_ADDRESS_LIST, MAX_ENDPOINTS, format_endpoints};

use crate::endpoints::EndpointsFile;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkCategory {
    Public,
    Private,
    Domain,
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServeStatus {
    /// No `tailscale serve` TCP handler on `tailnet_port`.
    #[default]
    None,
    /// `tailscale serve` forwards `tailnet_port` to `127.0.0.1:local_port` without terminating TLS.
    Ours,
    /// `tailscale serve` handles `tailnet_port` but forwards elsewhere or terminates TLS.
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterKind {
    Ethernet,
    Wifi,
    PropVirtual,
    Tunnel,
    Loopback,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterInfo {
    pub if_index: u32,
    pub friendly_name: String,
    pub description: String,
    pub kind: AdapterKind,
    pub is_up: bool,
    pub hardware: bool,
    pub connector_present: bool,
    pub is_bluetooth: bool,
    pub is_transition_tunnel: bool,
    pub has_gateway: bool,
    pub metric: u32,
    pub mac: Vec<u8>,
    pub category: NetworkCategory,
    pub ipv4s: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetSnapshot {
    pub adapters: Vec<AdapterInfo>,
    /// DNS hostname without `.local` (e.g. `"NORMANDY"`).
    pub mdns_hostname: Option<String>,
    pub tailscale_serve: ServeStatus,
    /// Fallback Tailscale IPv4 for platforms (Unix/tests) that do not enumerate OS adapters.
    pub legacy_tailscale_ip: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetPlan {
    /// Non-loopback IPv4 addresses the bridge should directly bind on `port`.
    /// `127.0.0.1:port` is always bound separately.
    pub bind_ips: Vec<Ipv4Addr>,
    /// Up to `MAX_ENDPOINTS` endpoints to advertise in QR v2 and `state` replies.
    pub endpoints: Vec<Endpoint>,
    pub reach: Reach,
    pub transports: Vec<Transport>,
    pub hints: Vec<NetHint>,
    /// True when at least one Private LAN interface is active and mDNS should be registered.
    pub register_mdns: bool,
}

fn usable_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_link_local() && !ip.is_multicast() && !ip.is_unspecified() && !ip.is_broadcast()
}

pub fn is_tailscale_ip(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (b & 0xc0) == 64
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_ascii_lowercase().contains(needle)
}

fn is_hypervisor(a: &AdapterInfo) -> bool {
    for kw in ["hyper-v", "vethernet", "wsl", "virtualbox", "vmware", "docker", "npcap", "loopback"] {
        if contains_ci(&a.friendly_name, kw) || contains_ci(&a.description, kw) {
            return true;
        }
    }
    if a.mac.len() >= 3 {
        let oui = [a.mac[0], a.mac[1], a.mac[2]];
        if matches!(oui, [0x00, 0x15, 0x5d] | [0x0a, 0x00, 0x27] | [0x00, 0x50, 0x56] | [0x00, 0x0c, 0x29]) {
            return true;
        }
    }
    false
}

fn is_known_vpn_name(a: &AdapterInfo) -> bool {
    for kw in ["wireguard", "wintun", "zerotier", "openvpn", "nebula"] {
        if contains_ci(&a.friendly_name, kw) || contains_ci(&a.description, kw) {
            return true;
        }
    }
    false
}

fn is_tailscale_adapter(a: &AdapterInfo, ips: &[Ipv4Addr]) -> bool {
    contains_ci(&a.friendly_name, "tailscale")
        || contains_ci(&a.description, "tailscale")
        || (matches!(a.kind, AdapterKind::PropVirtual | AdapterKind::Tunnel) && ips.iter().any(|&ip| is_tailscale_ip(ip)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Lan,
    Tailscale,
    Vpn,
}

fn classify(a: &AdapterInfo, ips: &[Ipv4Addr]) -> Option<Class> {
    if !a.is_up || a.kind == AdapterKind::Loopback || a.is_bluetooth || a.is_transition_tunnel || ips.is_empty() {
        return None;
    }
    if is_tailscale_adapter(a, ips) {
        return Some(Class::Tailscale);
    }
    if is_hypervisor(a) {
        // An external Hyper-V vSwitch carrying the host's real LAN has a default gateway;
        // WSL, Default Switch, and host-only adapters do not.
        return a.has_gateway.then_some(Class::Lan);
    }
    if is_known_vpn_name(a) || matches!(a.kind, AdapterKind::PropVirtual | AdapterKind::Tunnel) {
        return Some(Class::Vpn);
    }
    if a.hardware && a.connector_present && matches!(a.kind, AdapterKind::Ethernet | AdapterKind::Wifi) {
        return Some(Class::Lan);
    }
    None
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, item: T) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

pub fn plan(snapshot: &NetSnapshot, port: u16, manual: &EndpointsFile, mode: ConnectMode) -> NetPlan {
    if mode == ConnectMode::Custom {
        if let EndpointsFile::Invalid { line } = manual {
            return NetPlan {
                bind_ips: Vec::new(),
                endpoints: Vec::new(),
                reach: Reach::ManualInvalid,
                transports: Vec::new(),
                hints: vec![NetHint::ManualInvalid { line: *line }],
                register_mdns: false,
            };
        }
        if matches!(manual, EndpointsFile::Missing) {
            return NetPlan {
                bind_ips: Vec::new(),
                endpoints: Vec::new(),
                reach: Reach::NeedsSetup,
                transports: vec![Transport::Manual],
                hints: Vec::new(),
                register_mdns: false,
            };
        }
    }

    let allow_lan = mode != ConnectMode::VpnOnly;
    let mut lan_entries: Vec<(bool, u32, Ipv4Addr)> = Vec::new(); // (has_gateway, metric, ip)
    let mut tailscale_ips: Vec<(Ipv4Addr, bool)> = Vec::new(); // (ip, direct_bind)
    let mut vpn_ips: Vec<Ipv4Addr> = Vec::new();
    let mut hints: Vec<NetHint> = Vec::new();
    let mut eligible_bind_ips: Vec<Ipv4Addr> = Vec::new();
    let mut blocked_local_ips: Vec<(Ipv4Addr, NetHint)> = Vec::new();

    for adapter in &snapshot.adapters {
        let ips: Vec<Ipv4Addr> = adapter.ipv4s.iter().copied().filter(|&ip| usable_ipv4(ip)).collect();
        let Some(class) = classify(adapter, &ips) else { continue };

        match class {
            Class::Lan if !allow_lan => continue,
            Class::Lan => match adapter.category {
                NetworkCategory::Private => {
                    for ip in ips {
                        lan_entries.push((adapter.has_gateway, adapter.metric, ip));
                        push_unique(&mut eligible_bind_ips, ip);
                    }
                }
                NetworkCategory::Public => {
                    push_unique(&mut hints, NetHint::PublicLan);
                    for ip in ips {
                        blocked_local_ips.push((ip, NetHint::PublicLan));
                    }
                }
                NetworkCategory::Domain => {
                    push_unique(&mut hints, NetHint::DomainLan);
                    for ip in ips {
                        blocked_local_ips.push((ip, NetHint::DomainLan));
                    }
                }
                NetworkCategory::Unknown => {}
            },
            Class::Tailscale => match snapshot.tailscale_serve {
                ServeStatus::Conflict => {
                    push_unique(&mut hints, NetHint::TailscaleConflict);
                    for ip in ips {
                        blocked_local_ips.push((ip, NetHint::TailscaleConflict));
                    }
                }
                ServeStatus::Ours => {
                    for ip in ips {
                        if !tailscale_ips.iter().any(|(x, _)| *x == ip) {
                            tailscale_ips.push((ip, false));
                        }
                    }
                }
                ServeStatus::None => match adapter.category {
                    NetworkCategory::Private => {
                        for ip in ips {
                            if !tailscale_ips.iter().any(|(x, _)| *x == ip) {
                                tailscale_ips.push((ip, true));
                            }
                            push_unique(&mut eligible_bind_ips, ip);
                        }
                    }
                    NetworkCategory::Public => {
                        let h = NetHint::PublicVpn { if_index: adapter.if_index };
                        push_unique(&mut hints, h);
                        for ip in ips {
                            blocked_local_ips.push((ip, h));
                        }
                    }
                    NetworkCategory::Domain | NetworkCategory::Unknown => {}
                },
            },
            Class::Vpn => match adapter.category {
                NetworkCategory::Private => {
                    for ip in ips {
                        push_unique(&mut vpn_ips, ip);
                        push_unique(&mut eligible_bind_ips, ip);
                    }
                }
                NetworkCategory::Public => {
                    let h = NetHint::PublicVpn { if_index: adapter.if_index };
                    push_unique(&mut hints, h);
                    for ip in ips {
                        blocked_local_ips.push((ip, h));
                    }
                }
                NetworkCategory::Domain | NetworkCategory::Unknown => {}
            },
        }
    }

    // Legacy Tailscale path (Unix / tests without adapter enumeration).
    // Production `parse_address` already validates 100.64.0.0/10; tests intentionally pass 127.0.0.1.
    if snapshot.adapters.is_empty()
        && let Some(ip) = snapshot.legacy_tailscale_ip
    {
        match snapshot.tailscale_serve {
            ServeStatus::Ours => tailscale_ips.push((ip, false)),
            ServeStatus::Conflict => push_unique(&mut hints, NetHint::TailscaleConflict),
            ServeStatus::None => {}
        }
    }

    // Sort LAN interfaces: gateway-bearing first, then lowest metric, then IP for determinism.
    lan_entries.sort_by_key(|&(gw, metric, ip)| (!gw, metric, ip));
    let mut lan_ips: Vec<Ipv4Addr> = Vec::new();
    for (_, _, ip) in lan_entries {
        push_unique(&mut lan_ips, ip);
    }

    if mode == ConnectMode::Custom
        && let EndpointsFile::Valid(manual_eps) = manual
    {
        // Keep manual `endpoints.txt` users loopback-only unless their list explicitly names an eligible Private
        // local IP or this PC's own `<mdns_hostname>.local`. If every entry targets a blocked Public/Domain local IP,
        // report `NeedsSetup` with the relevant hint rather than pretending to be ready.
        let own_mdns = snapshot.mdns_hostname.as_deref().map(|h| format!("{}.local", h.to_ascii_lowercase()));
        let mut bind_ips = Vec::new();
        let mut manual_hints = Vec::new();
        let mut blocked_count = 0usize;
        for ep in manual_eps {
            if let Ok(ip) = ep.host.parse::<Ipv4Addr>() {
                if eligible_bind_ips.contains(&ip) {
                    push_unique(&mut bind_ips, ip);
                } else if let Some((_, hint)) = blocked_local_ips.iter().find(|(bip, _)| *bip == ip) {
                    blocked_count += 1;
                    push_unique(&mut manual_hints, *hint);
                }
            } else if own_mdns.as_deref() == Some(ep.host.as_str()) {
                if lan_ips.is_empty() {
                    blocked_count += 1;
                    for h in &hints {
                        if matches!(h, NetHint::PublicLan | NetHint::DomainLan) {
                            push_unique(&mut manual_hints, *h);
                        }
                    }
                } else {
                    for &ip in &lan_ips {
                        push_unique(&mut bind_ips, ip);
                    }
                }
            }
        }
        if blocked_count == manual_eps.len() {
            return NetPlan {
                bind_ips: Vec::new(),
                endpoints: Vec::new(),
                reach: Reach::NeedsSetup,
                transports: vec![Transport::Manual],
                hints: manual_hints,
                register_mdns: false,
            };
        }
        let register_mdns = !bind_ips.is_empty() && !lan_ips.is_empty();
        return NetPlan {
            bind_ips,
            endpoints: manual_eps.clone(),
            reach: Reach::Ready,
            transports: vec![Transport::Manual],
            hints: manual_hints,
            register_mdns,
        };
    }

    // Auto mode: rank [primary LAN IP, Tailscale IPs, other VPN IPs, <hostname>.local, secondary LAN IPs].
    let mut candidates: Vec<(Endpoint, Transport)> = Vec::new();
    if let Some(&primary_lan) = lan_ips.first() {
        candidates.push((Endpoint { host: primary_lan.to_string(), port }, Transport::Lan));
    }
    for &(ip, _) in &tailscale_ips {
        candidates.push((Endpoint { host: ip.to_string(), port }, Transport::Tailscale));
    }
    for &ip in &vpn_ips {
        candidates.push((Endpoint { host: ip.to_string(), port }, Transport::Vpn));
    }
    if !lan_ips.is_empty()
        && let Some(host) = snapshot.mdns_hostname.as_deref()
        && let Some(ep) = Endpoint::parse(&format!("{host}.local:{port}"))
    {
        candidates.push((ep, Transport::Mdns));
    }
    for &ip in lan_ips.iter().skip(1) {
        candidates.push((Endpoint { host: ip.to_string(), port }, Transport::Lan));
    }

    let mut endpoints: Vec<Endpoint> = Vec::new();
    let mut transports: Vec<Transport> = Vec::new();
    let mut truncated = false;
    for (ep, transport) in candidates {
        if endpoints.contains(&ep) {
            continue;
        }
        if endpoints.len() >= MAX_ENDPOINTS {
            truncated = true;
            break;
        }
        let mut trial = endpoints.clone();
        trial.push(ep.clone());
        if format_endpoints(&trial).len() > MAX_ADDRESS_LIST {
            truncated = true;
            continue;
        }
        endpoints.push(ep);
        push_unique(&mut transports, transport);
    }
    if truncated {
        push_unique(&mut hints, NetHint::EndpointsTruncated);
    }

    let mut bind_ips = Vec::new();
    for ip in &lan_ips {
        push_unique(&mut bind_ips, *ip);
    }
    for &(ip, direct) in &tailscale_ips {
        if direct {
            push_unique(&mut bind_ips, ip);
        }
    }
    for ip in &vpn_ips {
        push_unique(&mut bind_ips, *ip);
    }

    let reach = if endpoints.is_empty() { Reach::NeedsSetup } else { Reach::Ready };
    NetPlan {
        bind_ips,
        endpoints,
        reach,
        transports,
        hints,
        register_mdns: !lan_ips.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wifi(ip: [u8; 4], category: NetworkCategory) -> AdapterInfo {
        AdapterInfo {
            if_index: 12,
            friendly_name: "Wi-Fi".into(),
            description: "Intel(R) Wi-Fi 7 BE211".into(),
            kind: AdapterKind::Wifi,
            is_up: true,
            hardware: true,
            connector_present: true,
            is_bluetooth: false,
            is_transition_tunnel: false,
            has_gateway: true,
            metric: 30,
            mac: vec![0xe0, 0xc9, 0x32, 0x6d, 0x8c, 0x29],
            category,
            ipv4s: vec![Ipv4Addr::from(ip)],
        }
    }

    fn tailscale(ip: [u8; 4], category: NetworkCategory) -> AdapterInfo {
        AdapterInfo {
            if_index: 23,
            friendly_name: "Tailscale".into(),
            description: "Tailscale Tunnel".into(),
            kind: AdapterKind::PropVirtual,
            is_up: true,
            hardware: false,
            connector_present: false,
            is_bluetooth: false,
            is_transition_tunnel: false,
            has_gateway: false,
            metric: 5,
            mac: vec![],
            category,
            ipv4s: vec![Ipv4Addr::from(ip)],
        }
    }

    fn wireguard(ip: [u8; 4], category: NetworkCategory) -> AdapterInfo {
        AdapterInfo {
            if_index: 31,
            friendly_name: "wg0".into(),
            description: "WireGuard Tunnel".into(),
            kind: AdapterKind::PropVirtual,
            is_up: true,
            hardware: false,
            connector_present: false,
            is_bluetooth: false,
            is_transition_tunnel: false,
            has_gateway: false,
            metric: 10,
            mac: vec![],
            category,
            ipv4s: vec![Ipv4Addr::from(ip)],
        }
    }

    fn wsl_vswitch() -> AdapterInfo {
        AdapterInfo {
            if_index: 41,
            friendly_name: "vEthernet (WSL)".into(),
            description: "Hyper-V Virtual Ethernet Adapter".into(),
            kind: AdapterKind::Ethernet,
            is_up: true,
            hardware: false,
            connector_present: false,
            is_bluetooth: false,
            is_transition_tunnel: false,
            has_gateway: false,
            metric: 15,
            mac: vec![0x00, 0x15, 0x5d, 0x11, 0x22, 0x33],
            category: NetworkCategory::Private,
            ipv4s: vec![Ipv4Addr::new(172, 24, 0, 1)],
        }
    }

    #[test]
    fn private_wifi_and_tailscale_without_serve_direct_bind_both_and_exclude_wsl() {
        let snap = NetSnapshot {
            adapters: vec![wifi([192, 168, 51, 14], NetworkCategory::Private), tailscale([100, 82, 101, 53], NetworkCategory::Private), wsl_vswitch()],
            mdns_hostname: Some("NORMANDY".into()),
            tailscale_serve: ServeStatus::None,
            legacy_tailscale_ip: None,
        };
        let p = plan(&snap, 7390, &EndpointsFile::Missing, ConnectMode::Auto);
        assert_eq!(p.reach, Reach::Ready);
        assert_eq!(p.bind_ips, vec![Ipv4Addr::new(192, 168, 51, 14), Ipv4Addr::new(100, 82, 101, 53)]);
        assert_eq!(
            format_endpoints(&p.endpoints),
            "192.168.51.14:7390,100.82.101.53:7390,normandy.local:7390"
        );
        assert_eq!(p.transports, vec![Transport::Lan, Transport::Tailscale, Transport::Mdns]);
        assert!(p.hints.is_empty());
        assert!(p.register_mdns);
    }

    #[test]
    fn tailscale_serve_ours_does_not_direct_bind_tailscale_ip() {
        let snap = NetSnapshot {
            adapters: vec![wifi([192, 168, 51, 14], NetworkCategory::Private), tailscale([100, 82, 101, 53], NetworkCategory::Private)],
            mdns_hostname: Some("NORMANDY".into()),
            tailscale_serve: ServeStatus::Ours,
            legacy_tailscale_ip: None,
        };
        let p = plan(&snap, 7390, &EndpointsFile::Missing, ConnectMode::Auto);
        assert_eq!(p.bind_ips, vec![Ipv4Addr::new(192, 168, 51, 14)]);
        assert_eq!(
            format_endpoints(&p.endpoints),
            "192.168.51.14:7390,100.82.101.53:7390,normandy.local:7390"
        );
    }

    #[test]
    fn tailscale_serve_conflict_omits_tailscale_and_adds_hint() {
        let snap = NetSnapshot {
            adapters: vec![tailscale([100, 82, 101, 53], NetworkCategory::Private)],
            mdns_hostname: None,
            tailscale_serve: ServeStatus::Conflict,
            legacy_tailscale_ip: None,
        };
        let p = plan(&snap, 7390, &EndpointsFile::Missing, ConnectMode::Auto);
        assert_eq!(p.reach, Reach::NeedsSetup);
        assert!(p.bind_ips.is_empty());
        assert_eq!(p.hints, vec![NetHint::TailscaleConflict]);
    }

    #[test]
    fn public_and_domain_lan_and_public_vpn_are_blocked_with_hints() {
        let snap = NetSnapshot {
            adapters: vec![
                wifi([192, 168, 1, 20], NetworkCategory::Public),
                AdapterInfo { if_index: 14, friendly_name: "Ethernet".into(), ..wifi([10, 0, 0, 5], NetworkCategory::Domain) },
                wireguard([10, 66, 0, 2], NetworkCategory::Public),
            ],
            mdns_hostname: Some("PC".into()),
            tailscale_serve: ServeStatus::None,
            legacy_tailscale_ip: None,
        };
        let p = plan(&snap, 7390, &EndpointsFile::Missing, ConnectMode::Auto);
        assert_eq!(p.reach, Reach::NeedsSetup);
        assert!(p.bind_ips.is_empty());
        assert!(!p.register_mdns);
        assert_eq!(p.hints, vec![NetHint::PublicLan, NetHint::DomainLan, NetHint::PublicVpn { if_index: 31 }]);
    }

    #[test]
    fn external_hyperv_vswitch_with_gateway_is_allowed_as_lan() {
        let mut ext = wsl_vswitch();
        ext.has_gateway = true;
        ext.ipv4s = vec![Ipv4Addr::new(192, 168, 1, 50)];
        let snap = NetSnapshot {
            adapters: vec![ext],
            mdns_hostname: None,
            tailscale_serve: ServeStatus::None,
            legacy_tailscale_ip: None,
        };
        let p = plan(&snap, 7390, &EndpointsFile::Missing, ConnectMode::Auto);
        assert_eq!(p.reach, Reach::Ready);
        assert_eq!(p.bind_ips, vec![Ipv4Addr::new(192, 168, 1, 50)]);
    }

    #[test]
    fn manual_endpoints_stays_loopback_only_unless_local_ip_listed() {
        let snap = NetSnapshot {
            adapters: vec![wifi([192, 168, 51, 14], NetworkCategory::Private)],
            mdns_hostname: Some("NORMANDY".into()),
            tailscale_serve: ServeStatus::None,
            legacy_tailscale_ip: None,
        };
        let remote = EndpointsFile::Valid(vec![Endpoint { host: "vpn.example.com".into(), port: 7390 }]);
        let p1 = plan(&snap, 7390, &remote, ConnectMode::Custom);
        assert_eq!(p1.reach, Reach::Ready);
        assert!(p1.bind_ips.is_empty());
        assert_eq!(p1.transports, vec![Transport::Manual]);

        let local = EndpointsFile::Valid(vec![Endpoint { host: "192.168.51.14".into(), port: 7390 }]);
        let p2 = plan(&snap, 7390, &local, ConnectMode::Custom);
        assert_eq!(p2.bind_ips, vec![Ipv4Addr::new(192, 168, 51, 14)]);

        // Manual own `<hostname>.local` binds Private LAN IPs and registers mDNS.
        let mdns = EndpointsFile::Valid(vec![Endpoint { host: "normandy.local".into(), port: 7390 }]);
        let p3 = plan(&snap, 7390, &mdns, ConnectMode::Custom);
        assert_eq!(p3.reach, Reach::Ready);
        assert_eq!(p3.bind_ips, vec![Ipv4Addr::new(192, 168, 51, 14)]);
        assert!(p3.register_mdns);

        // Manual IP pointing at this PC's Public LAN adapter reports NeedsSetup instead of false Ready.
        let pub_snap = NetSnapshot {
            adapters: vec![wifi([192, 168, 51, 14], NetworkCategory::Public)],
            mdns_hostname: Some("NORMANDY".into()),
            tailscale_serve: ServeStatus::None,
            legacy_tailscale_ip: None,
        };
        let p4 = plan(&pub_snap, 7390, &local, ConnectMode::Custom);
        assert_eq!(p4.reach, Reach::NeedsSetup);
        assert!(p4.bind_ips.is_empty());
        assert_eq!(p4.hints, vec![NetHint::PublicLan]);

        // Manual own `<hostname>.local` with no adapters reports NeedsSetup (not false Ready).
        let empty_snap = NetSnapshot {
            adapters: vec![],
            mdns_hostname: Some("NORMANDY".into()),
            tailscale_serve: ServeStatus::None,
            legacy_tailscale_ip: None,
        };
        let p5 = plan(&empty_snap, 7390, &mdns, ConnectMode::Custom);
        assert_eq!(p5.reach, Reach::NeedsSetup);
        assert!(p5.bind_ips.is_empty());
    }

    #[test]
    fn vpn_only_mode_never_binds_lan_or_registers_mdns() {
        let snap = NetSnapshot {
            adapters: vec![
                wifi([192, 168, 51, 14], NetworkCategory::Private),
                tailscale([100, 82, 101, 53], NetworkCategory::Private),
            ],
            mdns_hostname: Some("NORMANDY".into()),
            tailscale_serve: ServeStatus::None,
            legacy_tailscale_ip: None,
        };
        let p = plan(&snap, 7390, &EndpointsFile::Missing, ConnectMode::VpnOnly);
        assert_eq!(p.reach, Reach::Ready);
        assert_eq!(p.bind_ips, vec![Ipv4Addr::new(100, 82, 101, 53)]);
        assert_eq!(format_endpoints(&p.endpoints), "100.82.101.53:7390");
        assert_eq!(p.transports, vec![Transport::Tailscale]);
        assert!(!p.register_mdns);
    }

    #[test]
    fn invalid_manual_endpoints_does_not_fall_back_to_auto() {
        let snap = NetSnapshot {
            adapters: vec![wifi([192, 168, 51, 14], NetworkCategory::Private)],
            mdns_hostname: Some("NORMANDY".into()),
            tailscale_serve: ServeStatus::None,
            legacy_tailscale_ip: None,
        };
        let p = plan(&snap, 7390, &EndpointsFile::Invalid { line: 3 }, ConnectMode::Custom);
        assert_eq!(p.reach, Reach::ManualInvalid);
        assert!(p.bind_ips.is_empty());
        assert!(p.endpoints.is_empty());
        assert_eq!(p.hints, vec![NetHint::ManualInvalid { line: 3 }]);
    }
}
