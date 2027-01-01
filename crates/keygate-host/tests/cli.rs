use keygate_core::machine::WindowTime;
use keygate_host::cli::*;

fn p(line: &str) -> Result<Command, String> {
    parse(&line.split_whitespace().map(String::from).collect::<Vec<_>>())
}

#[test]
fn run_serves_the_test_pipe_unless_told_otherwise() {
    assert_eq!(p("run"), Ok(Command::Run { pipe: "keygate-test".into(), tray: false }));
    assert_eq!(p("run --tray"), Ok(Command::Run { pipe: "keygate-test".into(), tray: true }));
    assert_eq!(p("run --pipe openssh-ssh-agent"), Ok(Command::Run { pipe: "openssh-ssh-agent".into(), tray: false }));
    assert_eq!(p("run --pipe openssh-ssh-agent --tray"), Ok(Command::Run { pipe: "openssh-ssh-agent".into(), tray: true }));
    for bad in ["run --pipe", r"run --pipe \\.\pipe\x", "run --pipe a/b", "run openssh-ssh-agent", "run --pipes x", "", "serve"] {
        assert!(p(bad).is_err(), "{bad}");
    }
}

#[test]
fn import_and_policy() {
    assert_eq!(
        p("import --comment me --time 20h --host tower --host [faye]:22 --end-on-lock"),
        Ok(Command::Import(ImportArgs {
            comment: "me".into(),
            time: WindowTime::Hours20,
            hosts: vec!["tower".into(), "[faye]:22".into()],
            end_on_lock: true,
            replace: false,
        }))
    );
    assert_eq!(
        p("policy me --time 15m --no-hosts --end-on-lock no"),
        Ok(Command::Policy {
            key: "me".into(),
            changes: Changes {
                time: Some(WindowTime::Minutes15),
                hosts: Some(vec![]),
                end_on_lock: Some(false),
                ..Changes::default()
            },
        })
    );
    let shared = |yes| Ok(Command::Policy { key: "me".into(), changes: Changes { shared: Some(yes), ..Changes::default() } });
    assert_eq!(p("policy me --shared yes"), shared(true));
    assert_eq!(p("policy me --shared no"), shared(false));
    for bad in [
        "import --time 1h",
        "import --comment me --time 21h",
        "import --comment me key-file",
        "policy me",
        "policy --time 1h",
        "policy me --host a --no-hosts",
        "policy me --shared",
        "policy me --shared maybe",
        "list all",
    ] {
        assert!(p(bad).is_err(), "{bad}");
    }
    assert_eq!(p("list"), Ok(Command::List));
    assert_eq!(p("selftest-hello"), Ok(Command::SelftestHello));
}

#[test]
fn the_file_picker_takes_nothing() {
    assert_eq!(p("pick-key-file"), Ok(Command::PickKeyFile));
    assert!(p("pick-key-file x").is_err());
}

#[test]
fn version_and_update_commands() {
    assert_eq!(p("--version"), Ok(Command::Version));
    assert_eq!(p("-V"), Ok(Command::Version));
    assert!(p("--version extra").is_err());
    assert!(p("-V extra").is_err());

    assert_eq!(p("check-update"), Ok(Command::CheckUpdate));
    assert!(p("check-update extra").is_err());

    assert_eq!(p("update"), Ok(Command::Update));
    assert!(p("update extra").is_err());

    assert_eq!(
        p("open-url https://github.com/universal-software-org/keygate"),
        Ok(Command::OpenUrl("https://github.com/universal-software-org/keygate".into()))
    );
    assert!(p("open-url").is_err());
    assert!(p("open-url http://example.com").is_err());
    assert!(p("open-url https://evil.example/foo").is_err());
    assert!(p("open-url https://github.com/universal-software-org/keygate/../../other/repo").is_err());
    assert!(p("open-url https://github.com/universal-software-org/keygate/%2e%2e/other").is_err());

    assert_eq!(p("open-notices"), Ok(Command::OpenNotices));
    assert!(p("open-notices extra").is_err());

    let hex = "0".repeat(128);
    assert_eq!(
        p(&format!("launch-update --file C:\\tmp\\setup.exe --sha512 {hex}")),
        Ok(Command::LaunchUpdate { file: "C:\\tmp\\setup.exe".into(), sha512: hex })
    );
    assert!(p("launch-update --file a").is_err());
    assert!(p("launch-update --file a --sha512 nothex").is_err());
}
