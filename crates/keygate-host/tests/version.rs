use keygate_host::version::{Channel, Version, build_version, current};

#[test]
fn parses_stable_and_nightly_versions() {
    assert_eq!(Version::parse("0.1.0"), Ok(Version::stable(0, 1, 0)));
    assert_eq!(Version::parse("v0.1.0"), Ok(Version::stable(0, 1, 0)));
    assert_eq!(Version::parse("0.1.1-nightly.42"), Ok(Version::nightly(0, 1, 1, 42)));
    assert_eq!(Version::parse("v0.1.1-nightly.1"), Ok(Version::nightly(0, 1, 1, 1)));

    for bad in ["", "0.1", "0.1.0.0", "0.1.0-beta.1", "0.1.1-nightly.0", "0.1.1-nightly.", "abc", "0.1.0+extra"] {
        assert!(Version::parse(bad).is_err(), "should reject {bad}");
    }
}

#[test]
fn ordering_places_nightly_between_previous_and_next_stable() {
    let v010 = Version::parse("0.1.0").unwrap();
    let n1 = Version::parse("0.1.1-nightly.1").unwrap();
    let n42 = Version::parse("0.1.1-nightly.42").unwrap();
    let v011 = Version::parse("0.1.1").unwrap();
    let v020 = Version::parse("0.2.0").unwrap();

    assert!(v010 < n1);
    assert!(n1 < n42);
    assert!(n42 < v011);
    assert!(v011 < v020);
}

#[test]
fn formatting_and_current_build_version() {
    assert_eq!(Version::stable(0, 1, 0).to_string(), "0.1.0");
    assert_eq!(Version::nightly(0, 1, 1, 42).to_string(), "0.1.1-nightly.42");
    assert_eq!(Version::stable(0, 1, 0).channel(), Channel::Stable);
    assert_eq!(Version::nightly(0, 1, 1, 42).channel(), Channel::Nightly);
    assert_eq!(current(), Version::parse(build_version()).unwrap());
}
