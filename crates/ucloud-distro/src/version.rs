//! Version parsing, ordering, and constraint evaluation for cluster packages.

use std::cmp::Ordering;
use std::fmt;

use crate::schema::VersionConstraint;

/// Parsed semantic-ish version (`major.minor.patch`, optional prerelease and
/// build metadata such as `+k3s1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ParsedVersion {
    /// Major version component.
    pub major: u32,
    /// Minor version component.
    pub minor: u32,
    /// Patch version component.
    pub patch: u32,
    /// Optional numeric k3s / build revision suffix (e.g. `k3s1` -> `1`).
    pub build_rev: Option<u32>,
    /// Optional prerelease label (sorted lower than a final release).
    pub prerelease: Option<String>,
}

impl ParsedVersion {
    /// Returns `(major, minor)`.
    #[must_use]
    pub const fn major_minor(&self) -> (u32, u32) {
        (self.major, self.minor)
    }

    /// Returns `(major, minor, patch)`.
    #[must_use]
    pub const fn triple(&self) -> (u32, u32, u32) {
        (self.major, self.minor, self.patch)
    }
}

impl Ord for ParsedVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => a.cmp(b),
            })
            .then_with(|| self.build_rev.cmp(&other.build_rev))
    }
}

impl PartialOrd for ParsedVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ParsedVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.prerelease {
            write!(f, "-{pre}")?;
        }
        if let Some(rev) = self.build_rev {
            write!(f, "+k3s{rev}")?;
        }
        Ok(())
    }
}

/// Parses a version string such as `0.2.2`, `v1.37.4+k3s1`, `24.04`, or
/// `k3s version v1.34.13+k3s1 (hash)`.
#[must_use]
pub fn parse_version(raw: &str) -> Option<ParsedVersion> {
    let token = extract_version_token(raw)?;
    let trimmed = token.trim_start_matches('v');

    let (without_build, build_part) = match trimmed.split_once('+') {
        Some((l, r)) => (l, Some(r)),
        None => (trimmed, None),
    };
    let (core, prerelease) = match without_build.split_once('-') {
        Some((l, r)) if !r.is_empty() => (l, Some(r.to_string())),
        _ => (without_build, None),
    };

    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    let build_rev = build_part.and_then(|b| {
        b.strip_prefix("k3s")
            .unwrap_or(b)
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .ok()
    });

    Some(ParsedVersion {
        major,
        minor,
        patch,
        build_rev,
        prerelease,
    })
}

/// Parses `(major, minor)` from a version string.
#[must_use]
pub fn parse_major_minor(raw: &str) -> Option<(u32, u32)> {
    parse_version(raw).map(|v| v.major_minor())
}

/// Compares two version strings using [`parse_version`], falling back to
/// lexicographic ordering when either string is non-numeric.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (parse_version(a), parse_version(b)) {
        (Some(va), Some(vb)) => va.cmp(&vb),
        _ => a.cmp(b),
    }
}

/// Returns `true` when `installed_version` satisfies `constraint`.
#[must_use]
pub fn satisfies_constraint(
    installed_version: &str,
    constraint: &VersionConstraint,
) -> bool {
    if let Some(exact) = &constraint.exact_version {
        if compare_versions(installed_version, exact) != Ordering::Equal {
            return false;
        }
    }
    if let Some(min_v) = &constraint.min_version {
        if compare_versions(installed_version, min_v) == Ordering::Less {
            return false;
        }
    }
    if let Some(max_v) = &constraint.max_version {
        if compare_versions(installed_version, max_v) == Ordering::Greater {
            return false;
        }
    }
    true
}

fn extract_version_token(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("k3s version ")
        .or_else(|| trimmed.strip_prefix("etcd Version: "))
        .unwrap_or(trimmed);
    stripped.split_whitespace().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_k3s_and_semver_versions_and_orders_them() {
        assert_eq!(
            compare_versions("v1.33.13+k3s1", "v1.33.13+k3s2"),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("v1.34.0+k3s1", "v1.33.13+k3s2"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("1.12.2", "1.13.1"), Ordering::Less);
        assert_eq!(compare_versions("0.2.2", "0.3.0"), Ordering::Less);
        assert_eq!(
            parse_major_minor("k3s version v1.34.13+k3s1 (deadbeef)"),
            Some((1, 34))
        );
    }

    #[test]
    fn evaluates_version_constraints() {
        let c = VersionConstraint {
            package: "k3s".into(),
            min_version: Some("1.34.0".into()),
            max_version: Some("1.37.99".into()),
            exact_version: None,
        };
        assert!(!satisfies_constraint("v1.33.13+k3s2", &c));
        assert!(satisfies_constraint("v1.34.13+k3s1", &c));
        assert!(satisfies_constraint("v1.37.4+k3s1", &c));
        assert!(!satisfies_constraint("v1.38.0+k3s1", &c));
    }
}
