use keygate_mac::lock::parse_ioreg_plist;

const ME: u32 = 501;

/// `ioreg -n Root -d1 -a` with these `IOConsoleUsers` entries, keys sorted as macOS writes them.
fn root(users: &[&str]) -> String {
    format!(
        "<plist><dict>\n<key>IOConsoleLocked</key>\n<false/>\n<key>IOConsoleUsers</key>\n<array>\n{}</array>\n\
         <key>IORegistryEntryName</key>\n<string>Root</string>\n</dict></plist>",
        users.concat()
    )
}

fn user(uid: u32, on_console: bool, locked: Option<bool>) -> String {
    let flag = |b: bool| if b { "<true/>" } else { "<false/>" };
    let locked = locked.map_or(String::new(), |l| format!("<key>CGSSessionScreenIsLocked</key>\n{}\n", flag(l)));
    format!(
        "<dict>\n{locked}<key>kCGSSessionOnConsoleKey</key>\n{}\n<key>kCGSSessionUserIDKey</key>\n<integer>{uid}</integer>\n\
         <key>kCGSSessionUserNameKey</key>\n<string>u{uid}</string>\n</dict>\n",
        flag(on_console)
    )
}

#[test]
fn darwin_lock_parser_fails_closed() {
    assert!(!parse_ioreg_plist(&root(&[&user(ME, true, None)]), ME), "on-console without locked key is unlocked");
    assert!(!parse_ioreg_plist(&root(&[&user(ME, true, Some(false))]), ME));
    assert!(parse_ioreg_plist(&root(&[&user(ME, true, Some(true))]), ME));
    assert!(parse_ioreg_plist(&root(&[&user(ME, false, None)]), ME));
    assert!(parse_ioreg_plist(&root(&[]), ME));
    assert!(parse_ioreg_plist("", ME));
    assert!(parse_ioreg_plist("<plist></plist>", ME));
}

#[test]
fn only_this_users_console_entry_counts() {
    // Fast user switching: someone else is at the screen, unlocked; this user's session is in the background, locked.
    let switched = root(&[&user(502, true, None), &user(ME, false, Some(true))]);
    assert!(parse_ioreg_plist(&switched, ME));
    // This user locked the screen with another user's session also logged in.
    let other_listed_first = root(&[&user(502, false, None), &user(ME, true, Some(true))]);
    assert!(parse_ioreg_plist(&other_listed_first, ME));
    // This user unlocked at the screen, another logged in behind.
    assert!(!parse_ioreg_plist(&root(&[&user(ME, true, None), &user(502, false, Some(true))]), ME));
    // A dict inside an entry does not end the entry early.
    let nested = user(ME, true, None).replacen(
        "<key>kCGSSessionOnConsoleKey",
        "<key>a</key>\n<dict>\n</dict>\n<key>kCGSSessionOnConsoleKey",
        1,
    );
    assert!(!parse_ioreg_plist(&root(&[&nested, &user(502, false, None)]), ME));
    // No entry for this user, or two of them.
    assert!(parse_ioreg_plist(&root(&[&user(502, true, None)]), ME));
    assert!(parse_ioreg_plist(&root(&[&user(ME, true, None), &user(ME, true, None)]), ME));
}
