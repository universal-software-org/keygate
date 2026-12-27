//! A client's command line: where the session proof is, and what of it may be shown.

use keygate_core::proof::{MAX_TAG_LEN, display_name};

/// Characters shown in the prompt, at most.
pub const MAX_SHOWN: usize = 400;
const HEAD: usize = 250;
const GAP: &str = " […] ";
const PROOF_PREFIX: &str = "kg1.";

/// Splits as the Windows C runtime does, which is how `ssh.exe` reads its arguments.
pub fn split(cmdline: &str) -> Vec<String> {
    let blank = |c: char| c == ' ' || c == '\t';
    let mut chars = cmdline.chars().peekable();
    let mut args = vec![];
    // The program name has its own rule: no backslash escapes.
    let mut program = String::new();
    let mut quoted = false;
    for c in chars.by_ref() {
        match c {
            '"' => quoted = !quoted,
            c if blank(c) && !quoted => break,
            c => program.push(c),
        }
    }
    args.push(program);
    loop {
        while chars.next_if(|&c| blank(c)).is_some() {}
        if chars.peek().is_none() {
            return args;
        }
        let mut arg = String::new();
        let mut quoted = false;
        loop {
            let mut slashes = 0;
            while chars.next_if_eq(&'\\').is_some() {
                slashes += 1;
            }
            if chars.peek() == Some(&'"') {
                chars.next();
                arg.extend(std::iter::repeat_n('\\', slashes / 2));
                if slashes % 2 == 1 || (quoted && chars.next_if_eq(&'"').is_some()) {
                    arg.push('"');
                } else {
                    quoted = !quoted;
                }
                continue;
            }
            arg.extend(std::iter::repeat_n('\\', slashes));
            match chars.next() {
                None => break,
                Some(c) if blank(c) && !quoted => break,
                Some(c) => arg.push(c),
            }
        }
        args.push(arg);
    }
}

/// The value of a `Tag` setting given as the value of `-o`: `Tag=x` or `Tag x`.
fn tag_setting(setting: &str) -> Option<&str> {
    let setting = setting.trim_start();
    let end = setting.find(|c: char| c == '=' || c.is_whitespace()).unwrap_or(setting.len());
    let (keyword, rest) = setting.split_at(end);
    let rest = rest.trim_start();
    let value = rest.strip_prefix('=').unwrap_or(rest).trim();
    keyword.eq_ignore_ascii_case("tag").then_some(value)
}

/// The tag options of an argument list, as (first index, number of arguments, value).
fn tag_options(args: &[String]) -> Vec<(usize, usize, &str)> {
    let mut found = vec![];
    let mut at = 1;
    while at < args.len() && args[at] != "--" {
        let (value, used) = match args[at].strip_prefix("-o") {
            Some("") => (args.get(at + 1).map(String::as_str), 2),
            attached => (attached, 1),
        };
        match value.and_then(tag_setting) {
            Some(tag) => {
                found.push((at, used, tag));
                at += used;
            }
            None => at += 1,
        }
    }
    found
}

/// The value of the first tag option in an argv slice, if it has the shape of a proof. Never log or show it.
pub fn tag_argv(args: &[String]) -> Option<String> {
    // ssh takes the first one, so no later one counts.
    let &(_, _, value) = tag_options(args).first()?;
    let shaped = value.starts_with(PROOF_PREFIX) && value.len() <= MAX_TAG_LEN && value.chars().all(proof_char);
    shaped.then(|| value.to_owned())
}

/// The value of the first tag option, if it has the shape of a proof. Never log or show it.
pub fn tag(cmdline: &str) -> Option<String> {
    tag_argv(&split(cmdline))
}

fn proof_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

/// Text from outside, made safe to show on one paragraph: no control, bidirectional or invisible characters.
pub fn clean(text: &str) -> String {
    display_name(&text.replace(['\r', '\n', '\t'], " "))
}

/// An argv slice without the tag, safe to put in the prompt.
pub fn display_argv(argv: &[String]) -> String {
    let mut args = argv.to_vec();
    let options: Vec<(usize, usize)> = tag_options(&args).iter().map(|&(at, used, _)| (at, used)).collect();
    for (at, used) in options.into_iter().rev() {
        args.drain(at..(at + used).min(args.len()));
    }
    let quoted: Vec<String> =
        args.into_iter().map(|a| if a.is_empty() || a.contains(char::is_whitespace) { format!("\"{a}\"") } else { a }).collect();
    // Cleaned before the search, so that invisible characters cannot hide a proof from it.
    let text = clean(&quoted.join(" "));
    let mut parts = text.split(PROOF_PREFIX);
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        out.push_str("[proof]");
        out.push_str(part.trim_start_matches(proof_char));
    }
    shorten(out)
}

/// The command line without the tag, safe to put in the prompt.
pub fn display(cmdline: &str) -> String {
    display_argv(&split(cmdline))
}

/// Keeps both ends: the server is near the start and the remote command at the end.
fn shorten(text: String) -> String {
    let len = text.chars().count();
    if len <= MAX_SHOWN {
        return text;
    }
    let tail = MAX_SHOWN - HEAD - GAP.chars().count();
    let head: String = text.chars().take(HEAD).collect();
    let end: String = text.chars().skip(len - tail).collect();
    format!("{head}{GAP}{end}")
}
