//! Build version identity and strict Stable / Nightly version comparison.

use std::cmp::Ordering;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Stable,
    Nightly,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Nightly => "nightly",
        }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        match text {
            "stable" => Ok(Channel::Stable),
            "nightly" => Ok(Channel::Nightly),
            other => Err(format!("channel must be stable or nightly, not {other}")),
        }
    }
}

/// A Keygate release version: either `X.Y.Z` (Stable) or `X.Y.Z-nightly.N` (Nightly, `N >= 1`).
/// SemVer ordering places `X.Y.Z-nightly.N` strictly before `X.Y.Z` and strictly after any lower `X.Y.(Z-1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    /// `None` for Stable; `Some(n)` (`n >= 1`) for Nightly pre-release of `major.minor.patch`.
    pub nightly: Option<u32>,
}

impl Version {
    pub const fn stable(major: u16, minor: u16, patch: u16) -> Self {
        Self { major, minor, patch, nightly: None }
    }

    pub const fn nightly(major: u16, minor: u16, patch: u16, number: u32) -> Self {
        Self { major, minor, patch, nightly: Some(number) }
    }

    pub fn channel(self) -> Channel {
        if self.nightly.is_some() { Channel::Nightly } else { Channel::Stable }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.strip_prefix('v').unwrap_or(raw);
        let (core, nightly) = match s.split_once('-') {
            Some((core, pre)) => {
                let num_str = pre.strip_prefix("nightly.").ok_or_else(|| format!("unsupported prerelease in version: {raw}"))?;
                if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid nightly number in version: {raw}"));
                }
                let n: u32 = num_str.parse().map_err(|_| format!("invalid nightly number in version: {raw}"))?;
                if n == 0 {
                    return Err(format!("nightly number must be >= 1 in version: {raw}"));
                }
                (core, Some(n))
            }
            None => (s, None),
        };
        let mut parts = core.split('.');
        let major = parse_part(parts.next(), raw)?;
        let minor = parse_part(parts.next(), raw)?;
        let patch = parse_part(parts.next(), raw)?;
        if parts.next().is_some() {
            return Err(format!("too many version components: {raw}"));
        }
        Ok(Self { major, minor, patch, nightly })
    }
}

fn parse_part(part: Option<&str>, raw: &str) -> Result<u16, String> {
    let p = part.ok_or_else(|| format!("missing version component: {raw}"))?;
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid version component in {raw}"));
    }
    p.parse::<u16>().map_err(|_| format!("version component out of range in {raw}"))
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)).then_with(|| {
            match (self.nightly, other.nightly) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => a.cmp(&b),
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.nightly {
            Some(n) => write!(f, "{}.{}.{}-nightly.{n}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

/// The version compiled into this binary (`KEYGATE_BUILD_VERSION` or `CARGO_PKG_VERSION`).
pub fn build_version() -> &'static str {
    match option_env!("KEYGATE_BUILD_VERSION") {
        Some(v) if !v.is_empty() => v,
        _ => env!("CARGO_PKG_VERSION"),
    }
}

/// Optional short git commit embedded by release CI (`KEYGATE_BUILD_COMMIT`).
pub fn build_commit() -> Option<&'static str> {
    option_env!("KEYGATE_BUILD_COMMIT").filter(|s| !s.is_empty())
}

/// True for official CI release builds (`KEYGATE_OFFICIAL_BUILD=1`); dev builds disable automatic update checks.
pub fn is_official_build() -> bool {
    option_env!("KEYGATE_OFFICIAL_BUILD") == Some("1")
}

pub fn current() -> Version {
    Version::parse(build_version())
        .unwrap_or_else(|_| Version::parse(env!("CARGO_PKG_VERSION")).expect("valid CARGO_PKG_VERSION"))
}

/// Human-readable line printed by `--version` / `-V`.
pub fn cli_line(program: &str) -> String {
    match build_commit() {
        Some(commit) => format!("{program} {} ({commit})", build_version()),
        None => format!("{program} {}", build_version()),
    }
}
