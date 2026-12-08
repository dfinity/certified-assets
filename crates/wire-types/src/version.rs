//! Bundle version: the semver release identity shared by the canister and its
//! paired sync plugin.
//!
//! The canister and the sync plugin ship together as one bundle and are upgraded
//! as a locked pair. Both compile [`VERSION`] in: the canister exposes it via the
//! `version` query, and the plugin refuses to sync unless the canister reports
//! the identical version. A mismatch means the deployed canister wasn't paired
//! with this plugin — most often `icp sync` after bumping the recipe without
//! re-installing the canister.
//!
//! # What the number means
//!
//! The single workspace version (`CARGO_PKG_VERSION`, e.g. `0.1.0`) doubles as
//! the on-chain release identity, so the version *value* also tells you whether
//! moving the canister between two releases keeps its state:
//!
//! - **Non-breaking** — the canister can be upgraded in place
//!   (`install_code` mode `upgrade`); `post_upgrade` runs and recovers assets and
//!   redirect rules from stable memory.
//! - **Breaking** — the canister must be reinstalled (`install_code` mode
//!   `reinstall`); `post_upgrade` does *not* run, so all state is wiped and a
//!   fresh sync re-uploads every asset and redirect rule.
//!
//! We follow Cargo's 0.x convention to encode that distinction (see
//! [`Version::series`]):
//!
//! - while `major == 0`: a **minor** bump is breaking (`0.1.x → 0.2.0`,
//!   reinstall), a **patch** bump is non-breaking (`0.1.0 → 0.1.1`, upgrade);
//! - from `1.0.0` on: a **major** bump is breaking, minor/patch are non-breaking.
//!
//! One exception bridges the two: the `0.4` series belongs to series `1`.
//! `1.0.0` was cut from `0.4.3` without touching stable state, so a `0.4.x`
//! canister upgrades to any `1.x` in place, just as `1.0.0` would.
//!
//! Bumping is a deliberate human decision — the relevant axis is canister *state*
//! upgradability, which a conventional-commit marker can't infer on its own.
//!
//! The value comes from `CARGO_PKG_VERSION` at compile time, so every build —
//! dev or release — knows its own version; there is no "unstamped" build. The
//! release pipeline tags the commit `v<version>` and verifies it matches the
//! workspace version (see the `Makefile` `tag` target and the release workflow).

use candid::CandidType;
use serde::{Deserialize, Serialize};

/// Semver version this artifact was built from, taken verbatim from the
/// workspace `version` in `Cargo.toml`.
///
/// [`Ord`] is semver precedence: by major, minor and patch, and then a beta
/// before the release it leads up to (`1.1.0-beta.2 < 1.1.0`). It derives
/// [`CandidType`] so the canister can return it from the `version` query and the
/// plugin can decode and compare it.
#[derive(CandidType, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    /// `Some(n)` for the pre-release `major.minor.patch-beta.n`, `None` for a
    /// release. The only pre-release form there is. Optional on the wire, so a
    /// canister built before betas existed reads as a release.
    pub beta: Option<u32>,
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        // A release sorts after every beta of the same triple, so `None` is
        // the greatest `beta`, which is the reverse of `Option`'s own order.
        let key = |v: &Version| (v.major, v.minor, v.patch, v.beta.is_none(), v.beta);
        key(self).cmp(&key(other))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// This artifact's version, parsed from `CARGO_PKG_VERSION` at compile time.
///
/// `CARGO_PKG_VERSION` is always set by cargo to this crate's version, which
/// inherits the single workspace version — so the canister and plugin built from
/// the same checkout always agree, and bumping the version in `Cargo.toml`
/// recompiles everything downstream.
pub const VERSION: Version = parse_version(env!("CARGO_PKG_VERSION"));

/// Parse a `major.minor.patch` or `major.minor.patch-beta.n` string into a
/// [`Version`] at compile time. Anything else fails the build: `-beta.n` is the
/// only pre-release suffix we publish, and we never publish build metadata, so
/// the parser stays this strict on purpose.
const fn parse_version(s: &str) -> Version {
    const BETA: &[u8] = b"-beta.";
    let bytes = s.as_bytes();
    let mut parts = [0u32; 3];
    let mut idx = 0; // which field we're filling: 0=major, 1=minor, 2=patch
    let mut seen_digit = false;
    let mut i = 0;
    while i < bytes.len() && bytes[i] != b'-' {
        let b = bytes[i];
        if b == b'.' {
            assert!(seen_digit, "CARGO_PKG_VERSION field must contain digits");
            assert!(idx < 2, "CARGO_PKG_VERSION must be major.minor.patch");
            idx += 1;
            seen_digit = false;
        } else {
            assert!(
                b >= b'0' && b <= b'9',
                "CARGO_PKG_VERSION must be numeric major.minor.patch"
            );
            parts[idx] = parts[idx] * 10 + (b - b'0') as u32;
            seen_digit = true;
        }
        i += 1;
    }
    assert!(
        idx == 2 && seen_digit,
        "CARGO_PKG_VERSION must be major.minor.patch"
    );

    let mut beta = None;
    if i < bytes.len() {
        let mut j = 0;
        while j < BETA.len() {
            assert!(
                i + j < bytes.len() && bytes[i + j] == BETA[j],
                "the only pre-release suffix CARGO_PKG_VERSION may carry is -beta.<n>"
            );
            j += 1;
        }
        i += BETA.len();
        assert!(i < bytes.len(), "-beta. must be followed by a number");
        let mut n = 0u32;
        while i < bytes.len() {
            let b = bytes[i];
            assert!(
                b >= b'0' && b <= b'9',
                "-beta. must be followed by a number"
            );
            n = n * 10 + (b - b'0') as u32;
            i += 1;
        }
        beta = Some(n);
    }
    Version {
        major: parts[0],
        minor: parts[1],
        patch: parts[2],
        beta,
    }
}

impl Version {
    /// The breaking-change series this version belongs to. Two versions keep the
    /// canister's state across a switch (a plain `upgrade`) iff their series
    /// match; crossing a series boundary is breaking and requires a reinstall
    /// plus a full re-upload. Cargo's 0.x rule: pre-1.0 the minor is the breaking
    /// axis so the series is `(0, minor)`; from 1.0 the major alone is, so it's
    /// `(major, 0)`. The `0.4` series is the exception: its stable state is
    /// exactly what `1.0.0` shipped, so it belongs to series `(1, 0)`.
    ///
    /// A beta is in the series of the release it leads up to, so stable state
    /// a beta wrote must stay readable by that release and its successors.
    pub const fn series(self) -> (u32, u32) {
        if self.major == 0 && self.minor == 4 {
            (1, 0)
        } else if self.major == 0 {
            (0, self.minor)
        } else {
            (self.major, 0)
        }
    }

    /// Whether switching the canister between `self` and `other` is non-breaking
    /// (an in-place `upgrade` preserves state), as opposed to a breaking change
    /// that needs a reinstall and full re-upload.
    pub const fn upgrade_compatible_with(self, other: Version) -> bool {
        let a = self.series();
        let b = other.series();
        a.0 == b.0 && a.1 == b.1
    }
}

impl core::fmt::Display for Version {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        match self.beta {
            Some(n) => write!(f, "-beta.{n}"),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn v(major: u32, minor: u32, patch: u32) -> Version {
        Version {
            major,
            minor,
            patch,
            beta: None,
        }
    }

    const fn beta(major: u32, minor: u32, patch: u32, n: u32) -> Version {
        Version {
            major,
            minor,
            patch,
            beta: Some(n),
        }
    }

    #[test]
    fn parse_version_reads_major_minor_patch() {
        assert_eq!(parse_version("0.1.0"), v(0, 1, 0));
        assert_eq!(parse_version("12.34.56"), v(12, 34, 56));
    }

    #[test]
    fn parse_version_reads_a_beta_suffix() {
        assert_eq!(parse_version("1.1.0-beta.1"), beta(1, 1, 0, 1));
        assert_eq!(parse_version("1.1.0-beta.12"), beta(1, 1, 0, 12));
        assert_eq!(parse_version("1.1.0-beta.0"), beta(1, 1, 0, 0));
    }

    #[test]
    fn parse_version_refuses_any_other_suffix() {
        for bad in [
            "1.1.0-rc.1",
            "1.1.0-beta",
            "1.1.0-beta.",
            "1.1.0-beta.x",
            "1.1.0-beta.1.2",
            "1.1.0-beta.1+build",
            "1.1.0+build",
            "1.1-beta.1",
            "1.1.0-",
        ] {
            let parsed = std::panic::catch_unwind(|| parse_version(bad));
            assert!(parsed.is_err(), "{bad} parsed as {parsed:?}");
        }
    }

    #[test]
    fn a_beta_sorts_before_its_release_and_after_the_previous_one() {
        assert!(v(1, 0, 9) < beta(1, 1, 0, 1));
        assert!(beta(1, 1, 0, 1) < beta(1, 1, 0, 2));
        assert!(beta(1, 1, 0, 2) < beta(1, 1, 0, 10));
        assert!(beta(1, 1, 0, 10) < v(1, 1, 0));
        assert!(v(1, 1, 0) < beta(1, 1, 1, 1));
    }

    #[test]
    fn a_beta_is_a_different_version_in_the_same_series_as_its_release() {
        assert_ne!(beta(1, 1, 0, 1), v(1, 1, 0));
        assert_ne!(beta(1, 1, 0, 1), beta(1, 1, 0, 2));
        assert!(beta(1, 1, 0, 1).upgrade_compatible_with(v(1, 0, 0)));
        assert!(v(1, 1, 0).upgrade_compatible_with(beta(1, 1, 0, 1)));
        assert!(!beta(2, 0, 0, 1).upgrade_compatible_with(v(1, 9, 0)));
    }

    #[test]
    fn a_version_without_the_beta_field_decodes_as_a_release() {
        // What a canister built before betas existed returns from `version`.
        #[derive(CandidType)]
        struct Old {
            major: u32,
            minor: u32,
            patch: u32,
        }
        let bytes = candid::encode_one(Old {
            major: 1,
            minor: 0,
            patch: 0,
        })
        .unwrap();
        assert_eq!(candid::decode_one::<Version>(&bytes).unwrap(), v(1, 0, 0));
    }

    #[test]
    fn cargo_pkg_version_parses() {
        // The build-time constant must parse, i.e. Cargo.toml stays a plain
        // triple or a `-beta.n` of one.
        assert_eq!(VERSION, parse_version(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn display_renders_dotted_triple() {
        assert_eq!(v(0, 1, 0).to_string(), "0.1.0");
        assert_eq!(v(1, 20, 3).to_string(), "1.20.3");
        assert_eq!(beta(1, 1, 0, 1).to_string(), "1.1.0-beta.1");
    }

    #[test]
    fn ord_follows_semver_precedence() {
        assert!(v(0, 1, 0) < v(0, 1, 1));
        assert!(v(0, 1, 9) < v(0, 2, 0));
        assert!(v(0, 9, 9) < v(1, 0, 0));
    }

    #[test]
    fn upgrade_compatibility_follows_0x_rule() {
        // Pre-1.0: patch-only is non-breaking, minor is breaking.
        assert!(v(0, 1, 0).upgrade_compatible_with(v(0, 1, 5)));
        assert!(!v(0, 1, 0).upgrade_compatible_with(v(0, 2, 0)));
        // From 1.0: minor/patch are non-breaking, major is breaking.
        assert!(v(1, 0, 0).upgrade_compatible_with(v(1, 4, 2)));
        assert!(!v(1, 9, 0).upgrade_compatible_with(v(2, 0, 0)));
    }

    #[test]
    fn the_0_4_series_upgrades_in_place_to_1x() {
        // 1.0.0 kept 0.4's stable state, so 0.4.x joins series 1 ...
        assert!(v(1, 0, 0).upgrade_compatible_with(v(0, 4, 0)));
        assert!(v(1, 0, 0).upgrade_compatible_with(v(0, 4, 3)));
        assert!(v(1, 7, 2).upgrade_compatible_with(v(0, 4, 3)));
        // ... and stays out of every other series.
        assert!(!v(1, 0, 0).upgrade_compatible_with(v(0, 3, 9)));
        assert!(!v(0, 4, 3).upgrade_compatible_with(v(0, 3, 0)));
        assert!(!v(2, 0, 0).upgrade_compatible_with(v(0, 4, 3)));
    }
}
