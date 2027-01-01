use keygate_host::cmdline::{display, display_argv, tag, tag_argv};

const T: &str = "kg2.QUJD_-.ZGVm";

#[test]
fn every_form_of_the_option_is_found() {
    for line in [
        format!(r#"ssh.exe -o Tag={T} git@github.com"#),
        format!(r#"ssh.exe -oTag={T} git@github.com"#),
        format!(r#"ssh.exe -o "Tag {T}" git@github.com"#),
        format!(r#"ssh.exe -o "Tag={T}" git@github.com"#),
        format!(r#"ssh.exe -o "Tag = {T}" git@github.com"#),
        format!(r#"ssh.exe "-oTag {T}" git@github.com"#),
        format!(r#"ssh.exe -o tag={T} git@github.com"#),
        format!(r#""C:\Program Files\OpenSSH\ssh.exe" -p 22 -o BatchMode=yes -o Tag={T} host"#),
        format!(r#"ssh.exe -o Ta"g="{T} host"#),
        format!(r#"ssh.exe host -o Tag={T} uptime"#),
    ] {
        assert_eq!(tag(&line).as_deref(), Some(T), "{line}");
    }
}

#[test]
fn what_is_not_a_tag_option() {
    for line in [
        "ssh.exe host".to_string(),
        format!("Tag={T}"),
        format!("ssh.exe {T}"),
        format!("ssh.exe host echo Tag={T}"),
        format!("ssh.exe -- -o Tag={T}"),
        "ssh.exe -o Tag=hello host".into(),
        "ssh.exe -o".into(),
        "ssh.exe -o Tag= host".into(),
        // ssh takes the first tag, so a later proof is not the session's.
        format!("ssh.exe -o Tag=hello -o Tag={T} host"),
        format!(r#"ssh.exe -o "Tag={T} and more" host"#),
    ] {
        assert_eq!(tag(&line), None, "{line}");
    }
}

#[test]
fn quotes_and_backslashes_split_as_windows_does() {
    // \" is a literal quote, so the option is not closed early.
    assert_eq!(tag(&format!(r#"ssh.exe "a\" -oTag={T}" host"#)), None);
    assert_eq!(tag(&format!(r#"ssh.exe "a\\" -oTag={T} host"#)).as_deref(), Some(T));
}

#[test]
fn the_proof_is_never_shown() {
    for line in [
        format!("ssh.exe -o Tag={T} host"),
        format!("ssh.exe -oTag={T} host"),
        format!(r#"ssh.exe -o "Tag {T}" host"#),
        format!("ssh.exe host echo {T}"),
        format!("ssh.exe -o Tag=x -o Tag={T} host"),
        "ssh.exe host x=kg\u{200b}2.QUJD_-.ZGVm".into(),
    ] {
        let shown = display(&line);
        assert!(!shown.contains("QUJD") && !shown.contains("ZGVm"), "{shown}");
        assert!(shown.contains("host"), "{shown}");
    }
    assert_eq!(
        display(&format!("ssh.exe -o Tag={T} git@github.com git-upload-pack 'a b'")),
        "ssh.exe git@github.com git-upload-pack 'a b'"
    );
}

#[test]
fn control_and_bidi_characters_go() {
    let shown = display("ssh.exe host \"rm\u{202e}fdp.exe\r\nKey: other\t\u{7}\"");
    assert_eq!(shown, "ssh.exe host \"rmfdp.exe  Key: other \"");
}

#[test]
fn long_lines_keep_both_ends() {
    let shown = display(&format!("ssh.exe host {} the-end", "é".repeat(5000)));
    assert!(shown.chars().count() <= 400, "{}", shown.chars().count());
    assert!(shown.starts_with("ssh.exe host"));
    assert!(shown.ends_with("the-end"));
    assert!(shown.contains(" […] "));
}

#[test]
fn argv_variants_extract_and_hide_proofs_directly() {
    let args = ["ssh", "-o", &format!("Tag={T}"), "git@github.com", "git-upload-pack 'a b'"].map(String::from);
    assert_eq!(tag_argv(&args).as_deref(), Some(T));
    assert_eq!(display_argv(&args), "ssh git@github.com \"git-upload-pack 'a b'\"");
}
