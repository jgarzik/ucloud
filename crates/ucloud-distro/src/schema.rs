//! Data model for the Ulti-cloud Cluster Distribution archive and sources.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ucloud_pki::DualRootPublicKey;

use crate::error::DistroError;

/// Current distribution metadata schema version supported by this crate.
pub const SCHEMA_VERSION: u32 = 1;

/// Default official GitHub distribution repository (`owner/repo`).
pub const OFFICIAL_DISTRO_REPO: &str = "jgarzik/dist-ucloud";

/// Default official static archive CDN base URL (GitHub Pages / Fastly).
pub const OFFICIAL_DISTRO_BASE_URL: &str =
    "https://jgarzik.github.io/dist-ucloud";

/// Default GitHub Actions workflow path pinned by Sigstore OIDC trust.
pub const OFFICIAL_PUBLISH_WORKFLOW: &str = ".github/workflows/publish.yml";

/// Default git ref pinned for official `dist-ucloud` publications.
pub const OFFICIAL_PUBLISH_GIT_REF: &str = "refs/heads/main";

/// Distribution stability channel (suite).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    /// Pre-release validation channel for upcoming updates.
    Testing,
    /// Production channel for autonomous fleets.
    Stable,
}

impl Channel {
    /// Returns the lowercase URL/path slug (`"testing"` or `"stable"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Testing => "testing",
            Self::Stable => "stable",
        }
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Channel {
    type Err = DistroError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "testing" => Ok(Self::Testing),
            "stable" => Ok(Self::Stable),
            other => Err(DistroError::InvalidMetadata(format!(
                "unknown channel '{other}' (expected 'testing' or 'stable')"
            ))),
        }
    }
}

/// Debian-style package priority governing install defaults and removal rules.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum PackagePriority {
    /// Required core cluster component; cannot be removed via `clu pkg remove`.
    Essential,
    /// Installed by default unless explicitly disabled/removed.
    Standard,
    /// Installed on demand via `clu pkg install`.
    Optional,
}

/// Typed Rust package driver that executes a package lifecycle phase.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum PackageDriver {
    /// Host Ubuntu OS / APT package prerequisites and coordinated OS updates.
    OsApt,
    /// Host Debian package (`.deb`) installed via `dpkg` with rollback cache.
    HostDeb,
    /// Standalone host binary or tarball (`ucloud-etcd`, `k3s`).
    HostBinary,
    /// Cluster-wide Kubernetes Helm chart (`.tgz` delivered via `HelmChart`).
    HelmChart,
    /// Cluster-wide Kubernetes YAML manifest (`cert-manager`).
    K8sManifest,
    /// Workstation CLI `.deb` / binary (`ucloud-cli`).
    CliDeb,
    /// Coordinated serial host reboot phase when `reboot-required` is set.
    NodeReboot,
}

/// Which cluster targets a package phase applies to.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum TargetScope {
    /// Cluster 0 controller nodes only (`ucloud-etcd`).
    ControllersOnly,
    /// Controllers serially first (quorum-gated), then workers (`ucloud-node`,
    /// `k3s`).
    ControllersFirstThenWorkers,
    /// Every node in the fleet (`os-ubuntu-24.04`, OS prereqs).
    AllNodes,
    /// Applied once against Cluster 0 Kubernetes API (`cert-manager`,
    /// `longhorn`).
    ClusterSingleton,
    /// Workstation-only CLI (`ucloud-cli`, skipped by cluster upgrades).
    Workstation,
}

/// Kubernetes node drain policy during host package rollout.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum DrainPolicy {
    /// Never drain workloads (e.g. `ucloud-etcd` isolated from k3s).
    #[default]
    Never,
    /// Always cordon and drain before applying (`k3s`, reboots).
    Always,
    /// Drain only if the update requires restarting kubelet/containerd.
    OnChange,
}

/// Artifact packaging format for verification and unpacking.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactFormat {
    /// Raw executable binary (e.g. `k3s`).
    #[default]
    Binary,
    /// Debian `.deb` archive (`!<arch>\n`).
    Deb,
    /// Gzipped tar archive (e.g. `etcd-*.tar.gz`).
    TarGz,
    /// Helm chart `.tgz` archive.
    HelmTgz,
    /// Kubernetes multi-document YAML manifest.
    Yaml,
}

/// Immutable, content-addressed upstream artifact reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    /// Ordered download URLs (canonical primary + optional fallback mirrors).
    pub urls: Vec<String>,
    /// Lowercase hex SHA-256 digest of the exact artifact bytes.
    pub sha256: String,
    /// Expected byte length (optional for legacy catalogs, enforced when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Artifact format hint for the driver.
    #[serde(default)]
    pub format: ArtifactFormat,
}

/// Versioned dependency or conflict constraint referencing another package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionConstraint {
    /// Referenced package name (e.g. `"k3s"`, `"os-ubuntu-24.04"`).
    pub package: String,
    /// Inclusive lower bound (e.g. `"1.34.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// Inclusive upper bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
    /// Exact required version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_version: Option<String>,
}

/// Allowed version stepping rule when upgrading across multiple versions.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum StepPolicy {
    /// Jump straight from installed version to target version.
    #[default]
    Direct,
    /// Must traverse every intermediate minor version in `catalog` (+1 minor
    /// per phase, e.g. `k3s` and `longhorn`).
    MinorByMinor,
}

/// Host Ubuntu OS governance parameters carried by an `OsApt` package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsPackageSpec {
    /// Expected `/etc/os-release` `ID` (e.g. `"ubuntu"`).
    pub distro_id: String,
    /// Supported Ubuntu release codenames (e.g. `["noble"]`).
    pub codenames: Vec<String>,
    /// APT packages that must be present on every node.
    #[serde(default)]
    pub required_apt_packages: Vec<String>,
    /// Kernel modules ensured via `modprobe` (e.g. `["iscsi_tcp"]`).
    #[serde(default)]
    pub kernel_modules: Vec<String>,
    /// Optional minimum Linux kernel version floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_kernel: Option<String>,
}

/// One versioned release entry inside a package's step catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageReleaseEntry {
    /// Release version string (e.g. `"v1.34.13+k3s1"` or `"1.12.2"`).
    pub version: String,
    /// Version-specific `Pre-Depends` required before applying this step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_depends: Vec<VersionConstraint>,
    /// Version-specific `Depends` required alongside this step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<VersionConstraint>,
    /// Architecture-keyed (`"amd64"`, `"arm64"`, or `"noarch"`) artifact pins.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifacts: BTreeMap<String, ArtifactRef>,
}

/// Declarative definition of one cluster distribution package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSpec {
    /// Unique package identifier (e.g. `"ucloud-node"`, `"k3s"`,
    /// `"longhorn"`).
    pub name: String,
    /// Target version in this channel release.
    pub version: String,
    /// Short one-line human description.
    #[serde(default)]
    pub summary: String,
    /// Priority tier (`essential`, `standard`, `optional`).
    pub priority: PackagePriority,
    /// Typed driver responsible for executing upgrades/installs.
    pub driver: PackageDriver,
    /// Fleet rollout scope.
    pub target_scope: TargetScope,
    /// Node drain behavior.
    #[serde(default)]
    pub drain_policy: DrainPolicy,
    /// Whether Cluster 0 HA quorum must be verified before each controller.
    #[serde(default)]
    pub quorum_gate: bool,
    /// Whether applying this package may require a coordinated node reboot.
    #[serde(default)]
    pub triggers_reboot: bool,
    /// Strict `Pre-Depends` that must converge before this package begins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_depends: Vec<VersionConstraint>,
    /// Standard `Depends` that must be satisfied in the cluster.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<VersionConstraint>,
    /// Incompatible package version ranges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub breaks: Vec<VersionConstraint>,
    /// Version stepping strategy across multi-minor upgrades.
    #[serde(default)]
    pub step_policy: StepPolicy,
    /// Optional phased rollout override (`0..=100`); defaults to release
    /// `phased_percent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phased_percent: Option<u8>,
    /// Ordered catalog of supported releases (must include `self.version`
    /// unless `OsApt` / `NodeReboot`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub catalog: Vec<PackageReleaseEntry>,
    /// Host OS specification (used when `driver == PackageDriver::OsApt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_spec: Option<OsPackageSpec>,
    /// Helm chart name (used when `driver == PackageDriver::HelmChart`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chart_name: Option<String>,
    /// Target Kubernetes namespace for cluster add-ons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_namespace: Option<String>,
}

impl PackageSpec {
    /// Looks up a specific release entry in `catalog` by version string.
    #[must_use]
    pub fn find_release(&self, version: &str) -> Option<&PackageReleaseEntry> {
        self.catalog.iter().find(|entry| entry.version == version)
    }

    /// Returns the catalog entry corresponding to `self.version`, if present.
    #[must_use]
    pub fn target_release(&self) -> Option<&PackageReleaseEntry> {
        self.find_release(&self.version)
    }
}

/// Emergency recall entry forbidding installation/upgrade into a broken
/// version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YankedVersion {
    /// Package name.
    pub package: String,
    /// Recalled version string.
    pub version: String,
    /// Human-readable reason for the recall.
    pub reason: String,
}

/// Security or operational advisory urgency level.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisorySeverity {
    /// Normal feature or maintenance update.
    Routine,
    /// Standard security fix.
    Security,
    /// Emergency / actively exploited vulnerability.
    Critical,
}

/// Structured security or release advisory attached to a `DistroRelease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    /// Advisory identifier (e.g. `"UDSA-2026-0001"`).
    pub id: String,
    /// Urgency classification.
    pub severity: AdvisorySeverity,
    /// Affected package names.
    pub packages: Vec<String>,
    /// Short summary of impact and fix.
    pub summary: String,
    /// Publication timestamp.
    pub published_at: DateTime<Utc>,
}

/// Top-level signed release descriptor (`dists/<channel>/Release.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroRelease {
    /// Format schema version (must equal [`SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Repository identifier embedded in signed payload to block cross-repo
    /// mix-and-match attacks (e.g. `"jgarzik/dist-ucloud"`).
    pub repo: String,
    /// Distribution channel embedded in signed payload to block cross-channel
    /// swaps.
    pub channel: Channel,
    /// Human-readable release identifier (e.g. `"2026.12.31-1"`).
    pub release_id: String,
    /// Strictly monotonic release counter for TUF rollback protection.
    pub serial: u64,
    /// Publication timestamp.
    pub published_at: DateTime<Utc>,
    /// Bounded validity expiry for TUF freeze protection.
    pub valid_until: DateTime<Utc>,
    /// Minimum `ucloud-node` version required to interpret and execute this
    /// release's package graph.
    pub min_ucloud_version: String,
    /// Global Ubuntu-style phased rollout percentage (`0..=100`).
    #[serde(default = "default_phased_percent")]
    pub phased_percent: u8,
    /// Relative path to the package index (e.g. `"packages.json"`).
    pub packages_index_path: String,
    /// Lowercase hex SHA-256 of the exact `packages.json` bytes.
    pub packages_index_sha256: String,
    /// Exact byte size of `packages.json` (blocks truncation/endless-data).
    pub packages_index_size: u64,
    /// Emergency-recalled package versions refused by all clusters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yanked: Vec<YankedVersion>,
    /// Security and operational advisories for this release.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<Advisory>,
}

const fn default_phased_percent() -> u8 {
    100
}

/// Complete catalog of cluster packages (`dists/<channel>/packages.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageIndex {
    /// Format schema version (must equal [`SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// All packages published in this channel snapshot.
    pub packages: Vec<PackageSpec>,
}

impl PackageIndex {
    /// Finds a package by exact name.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&PackageSpec> {
        self.packages.iter().find(|pkg| pkg.name == name)
    }
}

/// Cryptographic trust policy pinned for a [`DistroSource`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TrustPolicy {
    /// Secret-free GitHub Actions Keyless Sigstore OIDC verification against
    /// the pinned repository, workflow path, and git ref.
    SigstoreOidc {
        /// GitHub `owner/repo` (e.g. `"jgarzik/dist-ucloud"`).
        repo: String,
        /// Workflow path inside the repository.
        workflow: String,
        /// Expected git ref (e.g. `"refs/heads/main"`).
        git_ref: String,
    },
    /// Native Ulti-cloud ECDSA P-384 + ML-DSA-87 archive signing keys for
    /// private or air-gapped mirrors.
    UcloudDualKey {
        /// Expected repo identifier string inside `Release.json`.
        repo: String,
        /// One or more trusted archive signing public keys (allows rotation).
        public_keys: Vec<DualRootPublicKey>,
    },
    /// Test-only unauthenticated source (refused unless explicitly opted into
    /// in local test harnesses).
    InsecureLocalTest {
        /// Expected repo identifier string inside `Release.json`.
        repo: String,
    },
}

impl TrustPolicy {
    /// Returns the expected `Release.repo` string pinned by this trust policy.
    #[must_use]
    pub fn expected_repo(&self) -> &str {
        match self {
            Self::SigstoreOidc { repo, .. }
            | Self::UcloudDualKey { repo, .. }
            | Self::InsecureLocalTest { repo } => repo,
        }
    }
}

/// One configured distribution archive source (analogous to an entry in
/// `/etc/apt/sources.list.d/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroSource {
    /// Unique local source name (e.g. `"official"`).
    pub name: String,
    /// Archive base URL (without trailing slash or `dists/<channel>`).
    pub base_url: String,
    /// Active channel (`testing` or `stable`).
    pub channel: Channel,
    /// Precedence when merging multiple sources (higher wins).
    #[serde(default = "default_source_priority")]
    pub priority: i32,
    /// Whether this source participates in updates.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Cryptographic verification policy for this source.
    pub trust: TrustPolicy,
}

const fn default_source_priority() -> i32 {
    500
}

const fn default_true() -> bool {
    true
}

impl DistroSource {
    /// Returns the URL to `Release.json` for this source's channel.
    #[must_use]
    pub fn release_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        format!("{base}/dists/{}/Release.json", self.channel.as_str())
    }

    /// Returns the URL to the companion signature file for this source's trust
    /// policy (`Release.json.sigstore.json` or `Release.json.ucloud-sig.json`).
    #[must_use]
    pub fn signature_url(&self) -> Option<String> {
        let base = self.base_url.trim_end_matches('/');
        let ch = self.channel.as_str();
        match self.trust {
            TrustPolicy::SigstoreOidc { .. } => {
                Some(format!("{base}/dists/{ch}/Release.json.sigstore.json"))
            }
            TrustPolicy::UcloudDualKey { .. } => {
                Some(format!("{base}/dists/{ch}/Release.json.ucloud-sig.json"))
            }
            TrustPolicy::InsecureLocalTest { .. } => None,
        }
    }

    /// Returns the URL to the package index referenced by `release`.
    #[must_use]
    pub fn packages_index_url(&self, release: &DistroRelease) -> String {
        let base = self.base_url.trim_end_matches('/');
        let rel = release.packages_index_path.trim_start_matches('/');
        format!("{base}/dists/{}/{rel}", self.channel.as_str())
    }
}

/// Persisted TUF monotonicity and polling health state for one source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroSourceState {
    /// Highest verified `Release.serial` ever accepted for this source.
    pub last_seen_serial: u64,
    /// Last HTTP `ETag` received for `Release.json` (for HTTP 304 polling).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// Timestamp of the last successful verified refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ok_at: Option<DateTime<Utc>>,
    /// Timestamp of the last refresh attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    /// Most recent verification or transport error (cleared on next success).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Constructs the default official `jgarzik/dist-ucloud` [`DistroSource`].
#[must_use]
pub fn default_official_source(channel: Channel) -> DistroSource {
    DistroSource {
        name: "official".into(),
        base_url: OFFICIAL_DISTRO_BASE_URL.into(),
        channel,
        priority: 500,
        enabled: true,
        trust: TrustPolicy::SigstoreOidc {
            repo: OFFICIAL_DISTRO_REPO.into(),
            workflow: OFFICIAL_PUBLISH_WORKFLOW.into(),
            git_ref: OFFICIAL_PUBLISH_GIT_REF.into(),
        },
    }
}
