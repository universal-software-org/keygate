use keygate_wire::qr::{Endpoint, Qr, format_endpoints, parse_endpoints};

#[test]
fn single_ipv4_uses_v1_for_backward_compatibility() {
    let qr = Qr {
        endpoints: vec![Endpoint::parse("100.64.0.1:7390").unwrap()],
        fingerprint: [1; 32],
        secret: [2; 32],
    };
    let text = qr.text();
    assert!(text.starts_with("keygate-pair-1|100.64.0.1:7390|"), "{text}");
    assert_eq!(Qr::parse(&text), Some(qr));
}

#[test]
fn ipv6_hostname_and_multi_endpoint_use_v2() {
    let eps = parse_endpoints("10.0.0.5:7390,PC.Example.COM:8443,[fd00::1]:7390").unwrap();
    assert_eq!(format_endpoints(&eps), "10.0.0.5:7390,pc.example.com:8443,[fd00::1]:7390");

    let qr = Qr { endpoints: eps, fingerprint: [3; 32], secret: [4; 32] };
    let text = qr.text();
    assert!(text.starts_with("keygate-pair-2|10.0.0.5:7390,pc.example.com:8443,[fd00::1]:7390|"), "{text}");
    assert_eq!(Qr::parse(&text), Some(qr));

    // Single hostname also uses v2
    let dns_qr = Qr {
        endpoints: vec![Endpoint::parse("home.example.net:7390").unwrap()],
        fingerprint: [5; 32],
        secret: [6; 32],
    };
    assert!(dns_qr.text().starts_with("keygate-pair-2|home.example.net:7390|"));
    assert_eq!(Qr::parse(&dns_qr.text()), Some(dns_qr));
}

#[test]
fn invalid_endpoints_and_qrs_are_rejected() {
    for bad in [
        "",
        "10.0.0.1:0",
        "10.0.0.1",
        "[fe80::1%eth0]:7390",
        "bad host:7390",
        "bad|host:7390",
        "-bad.example:7390",
        "bad-.example:7390",
        "10.0.0.1:7390,10.0.0.2:7390,10.0.0.3:7390,10.0.0.4:7390,10.0.0.5:7390",
    ] {
        assert!(parse_endpoints(bad).is_none(), "expected rejection for {bad:?}");
    }
    // v1 must reject hostnames or multi-endpoints
    let v2 = Qr {
        endpoints: parse_endpoints("10.0.0.1:7390,10.0.0.2:7390").unwrap(),
        fingerprint: [1; 32],
        secret: [2; 32],
    }
    .text();
    let forged_v1 = v2.replacen("keygate-pair-2|", "keygate-pair-1|", 1);
    assert!(Qr::parse(&forged_v1).is_none());
}
