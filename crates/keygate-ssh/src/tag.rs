//! Parses OpenSSH client options for `Tag` (so ours does not replace the user's) and non-interactive flags.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

/// Option facts extracted from a single OpenSSH-compatible argument walk.
pub struct Parsed {
    pub given_tag: bool,
    pub detach_tty_stdin: bool,
}

/// Reads `args` (without the program name) as the program's own option parser does.
pub fn parse(name: &str, args: &[OsString]) -> Parsed {
    // The option letters that take a value, in OpenSSH 10.
    let valued: &[u8] = match name {
        "scp.exe" => b"cDFiJloPSX",
        "sftp.exe" => b"BbcDFiJloPRSsX",
        _ => b"BbcDEeFIiJLlmOoPpQRSWw",
    };
    let ssh = name == "ssh.exe";
    let scp = name == "scp.exe";
    let mut iter = args.iter().map(|a| a.as_bytes());
    // ssh reads options after the host too; what follows the next word is the remote command.
    let mut words = if ssh { 2 } else { 1 };
    let mut given_tag = false;
    let mut has_n = false;
    let mut no_tty = false;
    let mut force_tty = false;
    let mut batch_mode = false;
    let mut has_command = false;

    while let Some(arg) = iter.next() {
        if arg == b"--" {
            if ssh && iter.count() >= words {
                has_command = true;
            }
            break;
        }
        let Some(letters) = arg.strip_prefix(b"-").filter(|l| !l.is_empty()) else {
            words -= 1;
            if words == 0 {
                if ssh {
                    has_command = true;
                }
                break;
            }
            continue;
        };
        let split = letters.iter().position(|c| valued.contains(c));
        let flags = split.map_or(letters, |at| &letters[..at]);
        if ssh {
            has_n |= flags.contains(&b'n');
            no_tty |= flags.contains(&b'T');
            force_tty |= flags.contains(&b't');
        } else if scp {
            batch_mode |= flags.contains(&b'B');
        }
        if let Some(at) = split {
            let attached = &letters[at + 1..];
            let value = if attached.is_empty() { iter.next().unwrap_or_default() } else { attached };
            if letters[at] == b'o' {
                if is_tag(value) {
                    given_tag = true;
                } else if is_batch_mode_enabled(value) {
                    batch_mode = true;
                }
            } else if ssh && letters[at] == b'P' {
                // `ssh -P` sets the tag as well.
                given_tag = true;
            }
        }
    }

    let detach_tty_stdin = if ssh {
        has_n || (batch_mode && !force_tty && (has_command || no_tty))
    } else if scp {
        batch_mode
    } else {
        false
    };
    Parsed { given_tag, detach_tty_stdin }
}

/// `Tag=x` or `Tag x`, as the value of `-o`.
fn is_tag(setting: &[u8]) -> bool {
    let mut words = setting.split(|&b| b == b'=' || b.is_ascii_whitespace()).filter(|w| !w.is_empty());
    words.next().is_some_and(|keyword| keyword.eq_ignore_ascii_case(b"tag"))
}

/// `BatchMode=yes` / `BatchMode true`, as the value of `-o`.
fn is_batch_mode_enabled(setting: &[u8]) -> bool {
    let mut words = setting.split(|&b| b == b'=' || b.is_ascii_whitespace()).filter(|w| !w.is_empty());
    let key = words.next().is_some_and(|k| k.eq_ignore_ascii_case(b"batchmode"));
    let val = words.next().is_some_and(|v| v.eq_ignore_ascii_case(b"yes") || v.eq_ignore_ascii_case(b"true"));
    key && val
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(name: &str, args: &[&str]) -> bool {
        parse(name, &args.iter().map(OsString::from).collect::<Vec<_>>()).given_tag
    }

    fn detach(name: &str, args: &[&str]) -> bool {
        parse(name, &args.iter().map(OsString::from).collect::<Vec<_>>()).detach_tty_stdin
    }

    #[test]
    fn every_way_of_giving_one() {
        for args in [
            &["-o", "Tag=x", "host"][..],
            &["-oTag=x", "host"],
            &["-o", " tag x", "host"],
            &["-oTAG = x", "host"],
            &["-vo", "Tag=x", "host"],
            &["-4oTag=x", "host"],
            &["-p", "22", "host", "-o", "Tag=x", "command"],
            &["-P", "x", "host"],
            &["-vPx", "host"],
        ] {
            assert!(given("ssh.exe", args), "{args:?}");
        }
        assert!(given("scp.exe", &["-P", "22", "-o", "Tag=x", "a", "b"]));
        assert!(given("sftp.exe", &["-oTag=x", "host"]));
    }

    #[test]
    fn what_only_looks_like_one() {
        for args in [
            &["host"][..],
            &["-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-upload-pack 'x'"],
            // Belongs to the remote command.
            &["host", "grep", "-o", "Tag=x"],
            &["host", "--", "-o", "Tag=x"],
            &["--", "-oTag=x"],
            // The value of another option.
            &["-i", "-oTag=x", "host"],
            &["-l", "-P", "host"],
            &["-o", "Tagged=x", "host"],
            &["-p", "22", "host"],
        ] {
            assert!(!given("ssh.exe", args), "{args:?}");
        }
        // `-P` is the port there.
        assert!(!given("scp.exe", &["-P", "22", "a", "b"]));
        assert!(!given("sftp.exe", &["-P", "22", "host"]));
        // Copies of files with such names.
        assert!(!given("scp.exe", &["a", "-oTag=x"]));
    }

    #[test]
    fn detects_non_interactive_stdin_detach() {
        for args in [
            &["-n", "host"][..],
            &["-vn", "host"],
            &["-o", "BatchMode=yes", "host", "echo ok"],
            &["-oBatchMode=true", "--", "host", "echo ok"],
            &["-o", "batchmode yes", "host", "--", "echo ok"],
            &["-o", "BatchMode=yes", "-T", "host"],
            &["-o", "BatchMode=yes", "host", "-o", "Tag=x", "cmd"],
        ] {
            assert!(detach("ssh.exe", args), "expected detach for {args:?}");
        }
        assert!(detach("scp.exe", &["-B", "src", "host:dst"]));
        assert!(detach("scp.exe", &["-o", "BatchMode=yes", "src", "host:dst"]));

        for args in [
            &["host"][..],
            &["host", "echo ok"],
            &["-o", "BatchMode=yes", "host"],
            &["-o", "BatchMode=yes", "--", "host"],
            &["-o", "BatchMode=yes", "-t", "host", "top"],
            &["-o", "BatchMode=no", "host", "echo ok"],
            // `-n` belongs to the remote command, not ssh.
            &["host", "echo", "-n", "hi"],
        ] {
            assert!(!detach("ssh.exe", args), "unexpected detach for {args:?}");
        }
        assert!(!detach("scp.exe", &["src", "host:dst"]));
        assert!(!detach("sftp.exe", &["-o", "BatchMode=yes", "host"]));
    }
}
