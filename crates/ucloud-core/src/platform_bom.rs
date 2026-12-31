//! Single-source-of-truth Platform Bill of Materials (BOM) shared across
//! `clud` bootstrap, `ucloud-ctl` reconciliation/multi-phase upgrades, `clu`,
//! and `scripts/build-deb.py` (`release-manifest.json`).

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

const RAW_PLATFORM_BOM: &str = include_str!("../platform-bom.json");
static PLATFORM_BOM: OnceLock<PlatformBom> = OnceLock::new();

/// Single verified upstream binary release (`amd64` + `arm64` SHA-256 pins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedBinaryRelease {
    pub version: String,
    pub sha256_amd64: String,
    pub sha256_arm64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertManagerBom {
    pub version: String,
    pub min_k8s_minor: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LonghornBom {
    pub version: String,
    pub step_1_12_version: String,
    pub min_k8s_minor_1_13: u32,
}

/// Complete upstream platform versions and SHA-256 catalogs bundled with this
/// Ulti-cloud release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformBom {
    pub default_release_repo: String,
    pub etcd_version: String,
    pub etcd_catalog: Vec<PinnedBinaryRelease>,
    pub k3s_version: String,
    pub k3s_catalog: Vec<PinnedBinaryRelease>,
    pub cert_manager: CertManagerBom,
    pub longhorn: LonghornBom,
}

/// Compact summary of target platform versions published inside
/// `release-manifest.json` and returned by `GET /v1/upgrades/bom`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformBomSummary {
    pub ucloud_version: String,
    pub etcd_version: String,
    pub k3s_version: String,
    pub cert_manager_version: String,
    pub longhorn_version: String,
}

/// Returns the compile-time embedded [`PlatformBom`].
#[must_use]
pub fn platform_bom() -> &'static PlatformBom {
    PLATFORM_BOM.get_or_init(|| {
        serde_json::from_str(RAW_PLATFORM_BOM)
            .expect("embedded crates/ucloud-core/platform-bom.json is valid")
    })
}

impl PlatformBom {
    #[must_use]
    pub fn summary(
        &self,
        ucloud_version: impl Into<String>,
    ) -> PlatformBomSummary {
        PlatformBomSummary {
            ucloud_version: ucloud_version.into(),
            etcd_version: self.etcd_version.clone(),
            k3s_version: self.k3s_version.clone(),
            cert_manager_version: self.cert_manager.version.clone(),
            longhorn_version: self.longhorn.version.clone(),
        }
    }

    #[must_use]
    pub fn find_etcd(&self, version: &str) -> Option<&PinnedBinaryRelease> {
        self.etcd_catalog.iter().find(|r| r.version == version)
    }

    #[must_use]
    pub fn find_k3s(&self, version: &str) -> Option<&PinnedBinaryRelease> {
        self.k3s_catalog.iter().find(|r| r.version == version)
    }

    #[must_use]
    pub fn etcd_target(&self) -> &PinnedBinaryRelease {
        self.find_etcd(&self.etcd_version)
            .expect("platform-bom etcd_version exists in etcd_catalog")
    }

    #[must_use]
    pub fn k3s_target(&self) -> &PinnedBinaryRelease {
        self.find_k3s(&self.k3s_version)
            .expect("platform-bom k3s_version exists in k3s_catalog")
    }

    /// Computes the ordered `k3s` releases required to step one minor version
    /// at a time from `current_min` up to [`Self::k3s_version`].
    ///
    /// If the cluster is already on the target minor version but on an older
    /// patch (when `current_exact_patch` is provided and differs from
    /// `self.k3s_version`), returns the target release as a single patch step.
    #[must_use]
    pub fn k3s_upgrade_steps(
        &self,
        current_min: (u32, u32),
        current_min_triple: Option<(u32, u32, u32)>,
    ) -> Vec<&PinnedBinaryRelease> {
        let Some(target_mm) = parse_k8s_major_minor(&self.k3s_version) else {
            return Vec::new();
        };
        if current_min.0 != target_mm.0 || current_min.1 > target_mm.1 {
            return Vec::new();
        }
        if current_min.1 == target_mm.1 {
            let target_triple = parse_semver_triple(&self.k3s_version);
            if current_min_triple
                .zip(target_triple)
                .is_some_and(|(cur, tgt)| cur < tgt)
            {
                return vec![self.k3s_target()];
            }
            return Vec::new();
        }
        let mut steps = Vec::new();
        for minor in (current_min.1 + 1)..=target_mm.1 {
            if let Some(rel) = self.k3s_catalog.iter().find(|r| {
                parse_k8s_major_minor(&r.version) == Some((target_mm.0, minor))
            }) {
                steps.push(rel);
            }
        }
        steps
    }
}

/// Parses a semver string (e.g. `v1.31.6+k3s1`, `1.34+`) into `(major, minor)`.
#[must_use]
pub fn parse_k8s_major_minor(raw: &str) -> Option<(u32, u32)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['+', '-']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.trim_end_matches('+').parse::<u32>().ok()?;
    Some((major, minor))
}

/// Parses a semver triple (e.g. `v1.22.0`, `v1.37.4+k3s1`, `0.2.1`) into
/// `(major, minor, patch)`.
#[must_use]
pub fn parse_semver_triple(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['+', '-']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor, patch))
}

/// Parses a node-reported `k3s --version` line (e.g.
/// `k3s version v1.31.6+k3s1 (15f95273)`) or bare version string into
/// `(major, minor)`.
#[must_use]
pub fn parse_k3s_node_version(raw: &str) -> Option<(u32, u32)> {
    parse_k8s_major_minor(extract_k3s_version_token(raw)?)
}

/// Parses a node-reported `k3s --version` line or bare version string into
/// `(major, minor, patch)`.
#[must_use]
pub fn parse_k3s_node_semver(raw: &str) -> Option<(u32, u32, u32)> {
    parse_semver_triple(extract_k3s_version_token(raw)?)
}

fn extract_k3s_version_token(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("k3s version ")
        .unwrap_or(trimmed)
        .split_whitespace()
        .next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_sha256_hex(s: &str) -> bool {
        s.len() == 64
            && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[test]
    fn embedded_bom_is_consistent_and_all_digests_are_valid() {
        let bom = platform_bom();
        assert_eq!(bom.default_release_repo, "jgarzik/ucloud");
        assert_eq!(bom.etcd_target().version, bom.etcd_version);
        assert_eq!(bom.k3s_target().version, bom.k3s_version);
        for rel in bom.etcd_catalog.iter().chain(&bom.k3s_catalog) {
            assert!(is_sha256_hex(&rel.sha256_amd64), "{}", rel.version);
            assert!(is_sha256_hex(&rel.sha256_arm64), "{}", rel.version);
        }
    }

    #[test]
    fn computes_exact_ordered_k3s_minor_and_patch_steps() {
        let bom = platform_bom();
        let from_31: Vec<&str> = bom
            .k3s_upgrade_steps((1, 31), Some((1, 31, 6)))
            .into_iter()
            .map(|r| r.version.as_str())
            .collect();
        assert_eq!(
            from_31,
            vec![
                "v1.32.13+k3s1",
                "v1.33.13+k3s2",
                "v1.34.13+k3s1",
                "v1.35.12+k3s1",
                "v1.36.8+k3s1",
                "v1.37.4+k3s1",
            ]
        );
        let patch_step: Vec<&str> = bom
            .k3s_upgrade_steps((1, 37), Some((1, 37, 0)))
            .into_iter()
            .map(|r| r.version.as_str())
            .collect();
        assert_eq!(patch_step, vec!["v1.37.4+k3s1"]);
        assert_eq!(
            bom.k3s_upgrade_steps((1, 37), Some((1, 37, 4))),
            Vec::<&PinnedBinaryRelease>::new()
        );
        assert_eq!(
            bom.k3s_upgrade_steps((1, 38), Some((1, 38, 0))),
            Vec::<&PinnedBinaryRelease>::new()
        );
    }
}
