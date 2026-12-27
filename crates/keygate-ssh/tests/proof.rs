//! Proofs from real helper processes in real session trees.

#![cfg(target_os = "linux")]

mod common;

use common::{Fixture, Kind, proof};

const THREAD: (&str, &str) = ("T3CODE_THREAD_ID", "mcp:22222222-3333-4444-5555-666666666666");

#[test]
fn a_session_keeps_its_key_and_another_session_has_another() {
    let f = Fixture::new();
    let mut one = f.session(Kind::Agent("claude"), &[THREAD]);
    let mut two = f.session(Kind::Agent("claude"), &[("T3CODE_THREAD_ID", "11111111-2222-3333-4444-555555555555")]);
    let tags: Vec<String> = (0..2).map(|_| one.run(r#""$SSH" git@host"#).stdout).collect();
    assert_ne!(tags[0], tags[1], "a proof works once, so every command needs a new one");
    let (first, name) = common::read(&tags[0]);
    assert_eq!(name, "claude T3 22222222");
    assert_eq!(common::read(&tags[1]).0, first);
    let (other, name) = proof(&mut two);
    assert_eq!(name, "claude T3 11111111");
    assert_ne!(other, first);
    assert_eq!(f.helpers().len(), 2);
}

#[test]
fn each_thread_of_one_agent_is_a_session_of_its_own() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("codex"), &[]);
    let in_thread =
        |s: &mut common::Session, id: &str| common::read(&s.run(&format!(r#"T3CODE_THREAD_ID={id} "$SSH" host"#)).stdout);
    let one = in_thread(&mut s, "11111111-0000-0000-0000-000000000000");
    let two = in_thread(&mut s, "22222222-0000-0000-0000-000000000000");
    assert_ne!(one.0, two.0);
    assert_eq!(one.1, "codex T3 11111111");
    assert_eq!(in_thread(&mut s, "11111111-0000-0000-0000-000000000000").0, one.0);
}

#[test]
fn a_terminal_is_a_session() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Terminal, &[]);
    let (key, name) = proof(&mut s);
    assert!(name.starts_with("bash pts/") && name.ends_with(s.dir().file_name().unwrap().to_str().unwrap()), "{name}");
    // A script between the shell and the call changes nothing.
    assert_eq!(common::read(&s.run(r#"bash -c '"$SSH" host; :'"#).stdout).0, key);
}

#[test]
fn without_a_session_there_is_no_proof_and_no_helper() {
    let f = Fixture::new();
    // As a job started by a timer.
    let mut bare = f.session(Kind::Bare, &[]);
    assert_eq!(bare.run(r#""$SSH" host"#).stdout, "none");
    // Detached from a terminal.
    let mut terminal = f.session(Kind::Terminal, &[]);
    assert_eq!(terminal.run(r#"setsid -w "$SSH" host"#).stdout, "none");
    // Reparented away from its agent.
    let mut agent = f.session(Kind::Agent("claude"), &[]);
    let ran = agent.run(r#"(bash -c 'sleep 0.2; "$SSH" host > late; echo >> late' &); sleep 0.6; cat late"#);
    assert_eq!(ran.stdout, "none\n");
    assert_eq!(f.helpers(), Vec::<i32>::new());
    assert_eq!(f.files(), Vec::<std::path::PathBuf>::new());
}

#[test]
fn a_tag_of_the_users_own_is_left_alone() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Agent("claude"), &[]);
    let ran = s.run(r#"STUB='printf "%s|" "$@"' "$SSH" -o Tag=mine host"#);
    assert_eq!(ran.stdout, "-o|Tag=mine|host|");
    assert_eq!(f.helpers(), Vec::<i32>::new());
}

#[test]
fn a_reason_is_given_only_when_asked_for() {
    let f = Fixture::new();
    let mut s = f.session(Kind::Bare, &[]);
    let ran = s.run(r#""$SSH" host"#);
    assert_eq!((ran.stderr.as_str(), ran.status), ("", 0));
    let ran = s.run(r#"KEYGATE_DEBUG=1 "$SSH" host"#);
    assert!(ran.stderr.starts_with("keygate-ssh: no session proof: ") && ran.stderr.contains("session"), "{}", ran.stderr);
    assert_eq!(ran.stdout, "none");
}
