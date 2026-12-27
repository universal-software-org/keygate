//! Whether the user already gave a `Tag`. ssh takes the first one, so ours in front would replace theirs.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

/// Reads `args` (without the program name) as the program's own option parser does.
pub fn given_tag(name: &str, args: &[OsString]) -> bool {
    // The option letters that take a value, in OpenSSH 10.
    let valued: &[u8] = match name {
        "scp.exe" => b"cDFiJloPSX",
        "sftp.exe" => b"BbcDFiJloPRSsX",
        _ => b"BbcDEeFIiJLlmOoPpQRSWw",
    };
    let ssh = name == "ssh.exe";
    let mut args = args.iter().map(|a| a.as_bytes());
    // ssh reads options after the host too; what follows the next word is the remote command.
    let mut words = if ssh { 2 } else { 1 };
    while let Some(arg) = args.next() {
        if arg == b"--" {
            return false;
        }
        let Some(letters) = arg.strip_prefix(b"-").filter(|l| !l.is_empty()) else {
            words -= 1;
            if words == 0 {
                return false;
            }
            continue;
        };
        if let Some(at) = letters.iter().position(|c| valued.contains(c)) {
            let attached = &letters[at + 1..];
            let value = if attached.is_empty() { args.next().unwrap_or_default() } else { attached };
            // `ssh -P` sets the tag as well.
            if (letters[at] == b'o' && is_tag(value)) || (ssh && letters[at] == b'P') {
                return true;
            }
        }
    }
    false
}

/// `Tag=x` or `Tag x`, as the value of `-o`.
fn is_tag(setting: &[u8]) -> bool {
    let mut words = setting.split(|&b| b == b'=' || b.is_ascii_whitespace()).filter(|w| !w.is_empty());
    words.next().is_some_and(|keyword| keyword.eq_ignore_ascii_case(b"tag"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(name: &str, args: &[&str]) -> bool {
        given_tag(name, &args.iter().map(OsString::from).collect::<Vec<_>>())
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
}
