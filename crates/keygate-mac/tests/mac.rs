use keygate_mac::lock::parse_ioreg_plist;

#[test]
fn darwin_lock_parser_fails_closed() {
    let unlocked = r#"
        <dict>
            <key>kCGSSessionOnConsoleKey</key>
            <true/>
        </dict>
    "#;
    assert!(!parse_ioreg_plist(unlocked), "on-console without locked key is unlocked");

    let unlocked_explicit = r#"
        <dict>
            <key>kCGSSessionOnConsoleKey</key>
            <true/>
            <key>CGSSessionScreenIsLocked</key>
            <false/>
        </dict>
    "#;
    assert!(!parse_ioreg_plist(unlocked_explicit));

    let locked = r#"
        <dict>
            <key>kCGSSessionOnConsoleKey</key>
            <true/>
            <key>CGSSessionScreenIsLocked</key>
            <true/>
        </dict>
    "#;
    assert!(parse_ioreg_plist(locked));

    let off_console = r#"
        <dict>
            <key>kCGSSessionOnConsoleKey</key>
            <false/>
        </dict>
    "#;
    assert!(parse_ioreg_plist(off_console));

    assert!(parse_ioreg_plist(""));
    assert!(parse_ioreg_plist("<plist></plist>"));
}
