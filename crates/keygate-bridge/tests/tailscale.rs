//! What is read from Tailscale's command line. The JSON is that of `ipn.ServeConfig`.

use keygate_bridge::{forwards_to, parse_address};

#[test]
fn only_a_tailnet_address_is_taken() {
    assert_eq!(parse_address("100.64.0.1\r\n"), Some([100, 64, 0, 1].into()));
    assert_eq!(parse_address("100.127.0.1\n100.64.0.2\n"), Some([100, 127, 0, 1].into()));
    for other in ["", "100.63.0.1", "100.128.0.1", "192.168.1.2", "not running", "fd7a::1"] {
        assert_eq!(parse_address(other), None, "{other}");
    }
}

#[test]
fn a_tcp_forward_to_this_port_counts_and_nothing_else_does() {
    let yes = [
        r#"{"TCP":{"7390":{"TCPForward":"127.0.0.1:7390"}}}"#,
        r#"{"TCP":{"7390":{"TCPForward":"localhost:7390"},"8443":{"HTTPS":true}}}"#,
        r#"{"Foreground":{"session":{"TCP":{"7390":{"TCPForward":"127.0.0.1:7390"}}}}}"#,
    ];
    for status in yes {
        assert!(forwards_to(status, 7390, 7390), "{status}");
    }
    let no = [
        "{}",
        "",
        r#"{"TCP":{"8443":{"HTTPS":true}}}"#,
        r#"{"TCP":{"7390":{"HTTPS":true}}}"#,
        r#"{"TCP":{"7390":{"TCPForward":"127.0.0.1:7391"}}}"#,
        r#"{"TCP":{"7391":{"TCPForward":"127.0.0.1:7390"}}}"#,
        r#"{"TCP":{"7390":{"TCPForward":"10.0.0.2:7390"}}}"#,
        r#"{"TCP":{"7390":{"TCPForward":"127.0.0.1:7390","TerminateTLS":"host.ts.net"}}}"#,
    ];
    for status in no {
        assert!(!forwards_to(status, 7390, 7390), "{status}");
    }
}
