//! HTTPS/JSON API contract for Ulti-cloud Cluster Distribution management
//! (`/v1/distro/*`) and typed host package directives.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ucloud_core::NodeId;
use ucloud_distro::{
    Advisory, ArtifactRef, Channel, DistroRelease, DistroSource,
    DistroSourceState, InstalledPackageInfo, OsPackageSpec, PackageDriver,
    PackagePriority, PackageSpec, PlannedPhase, SolveMode, SolvePlan,
    TargetScope,
};

use crate::types::NodeUpgradeProgress;

/// Configured source paired with its persisted TUF/polling health state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroSourceEntry {
    /// Configured source definition.
    pub source: DistroSource,
    /// Monotonic serial, ETag, and last poll health state.
    pub state: DistroSourceState,
}

/// Response from `GET /v1/distro/sources`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroSourcesResponse {
    /// Ordered distribution sources.
    pub sources: Vec<DistroSourceEntry>,
    /// Active highest-priority cached release, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_release: Option<DistroRelease>,
    /// Timestamp of the last successful verified refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_at: Option<DateTime<Utc>>,
    /// Stale or signature verification warning surfaced in `clu status`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_warning: Option<String>,
}

/// Request body for `POST /v1/distro/sources`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddDistroSourceRequest {
    /// Source definition to add or replace by name.
    pub source: DistroSource,
}

/// Request body for `POST /v1/distro/channel`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetDistroChannelRequest {
    /// Source name to update (defaults to `"official"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    /// Target stability channel (`testing` or `stable`).
    pub channel: Channel,
}

/// Signed offline archive bundle pushed by `clu update --from <file|dir>` for
/// air-gapped clusters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineArchiveBundle {
    /// Configured source name this bundle authenticates against.
    pub source_name: String,
    /// Raw `Release.json` UTF-8 bytes (verified verbatim against signature).
    pub release_json: String,
    /// Companion `Release.json.sigstore.json` (or legacy fallback signature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_json: Option<String>,
    /// Optional companion `Release.json.ucloud-sig.json` P-384 + ML-DSA-87
    /// dual signature when both Sigstore and dual-key signatures exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dual_signature_json: Option<String>,
    /// Raw `packages.json` UTF-8 bytes (verified against size + SHA-256).
    pub packages_index_json: String,
}

/// Response from `POST /v1/distro/artifacts/{sha256}` air-gapped upload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroArtifactUploadResponse {
    /// Verified lowercase SHA-256 hex digest.
    pub sha256: String,
    /// Stored byte size.
    pub size: u64,
}

/// Request body for `POST /v1/distro/update`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistroUpdateRequest {
    /// Optional single source name to refresh (refreshes all enabled if `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    /// Optional air-gapped signed archive bundle pushed from `clu`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_bundle: Option<OfflineArchiveBundle>,
}

/// Response from `POST /v1/distro/update`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroUpdateResponse {
    /// Names of sources refreshed or confirmed unchanged (HTTP 304).
    pub updated_sources: Vec<String>,
    /// Active verified release after refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_release: Option<DistroRelease>,
    /// Number of cluster packages with a newer candidate version available.
    pub upgradable_count: usize,
    /// Non-fatal warnings (e.g. a secondary mirror unreachable).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// One row returned by `GET /v1/distro/packages` (`clu pkg list`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageSummaryItem {
    /// Package name.
    pub name: String,
    /// Currently installed version across the cluster, if installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    /// Candidate version in the active distribution catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_version: Option<String>,
    /// Debian-style priority (`essential`, `standard`, `optional`).
    pub priority: PackagePriority,
    /// Typed package driver.
    pub driver: PackageDriver,
    /// Fleet rollout scope.
    pub target_scope: TargetScope,
    /// Whether the package is currently held (`clu pkg hold`).
    pub held: bool,
    /// Whether `candidate_version > installed_version`.
    pub upgradable: bool,
    /// Winning source name providing this candidate.
    pub source_name: String,
    /// One-line description.
    pub summary: String,
    /// Matching advisories from the active release.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<Advisory>,
}

/// Response from `GET /v1/distro/packages`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroPackagesResponse {
    /// Active verified release descriptor, if cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<DistroRelease>,
    /// All packages known across the merged catalog and installed state.
    pub packages: Vec<PackageSummaryItem>,
}

/// Detailed view returned by `GET /v1/distro/packages/{name}` (`clu pkg info`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroPackageDetailResponse {
    /// Package catalog specification, if present in active sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<PackageSpec>,
    /// Installed version and hold state, if installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<InstalledPackageInfo>,
    /// Per-package configuration overrides stored in cluster state.
    #[serde(default)]
    pub config: BTreeMap<String, serde_json::Value>,
    /// Winning source name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
}

/// Request body for `POST /v1/distro/packages/{name}/config`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SetPackageConfigRequest {
    /// Configuration key/value overrides to merge (supports dotted paths).
    #[serde(default)]
    pub values: BTreeMap<String, serde_json::Value>,
    /// Configuration keys to remove (supports dotted paths).
    #[serde(default)]
    pub unset: Vec<String>,
}

/// Request body for `POST /v1/distro/upgrade` and `GET /v1/distro/plan`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistroUpgradeRequest {
    /// Include host Ubuntu OS updates and coordinated node reboots.
    #[serde(default)]
    pub include_os: bool,
    /// Override Ubuntu-style `phased_percent` deferral (`--force-phased`).
    #[serde(default)]
    pub force_phased: bool,
    /// Explicit node drain override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_nodes: Option<bool>,
}

/// Dry-run upgrade preview returned by `GET /v1/distro/plan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroPlanResponse {
    /// Active verified release, if cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<DistroRelease>,
    /// Solved multi-phase plan.
    pub plan: SolvePlan,
    /// Health or stale-index warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Lifecycle state of a durable [`DistroTransaction`] in `ucloud-etcd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DistroTransactionState {
    /// Actively executing phases across nodes and cluster add-ons.
    Running,
    /// Circuit breaker tripped; awaits operator inspection + `retry`/`abort`.
    Paused,
    /// All phases converged cleanly.
    Completed,
    /// Aborted by operator.
    Aborted,
}

impl std::fmt::Display for DistroTransactionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Running => f.write_str("running"),
            Self::Paused => f.write_str("paused"),
            Self::Completed => f.write_str("completed"),
            Self::Aborted => f.write_str("aborted"),
        }
    }
}

/// Node an upgrade went on without because it was offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedNode {
    /// Skipped node.
    pub node_id: NodeId,
    /// Hostname shown to admins.
    pub hostname: String,
    /// First phase the node missed (index into `phases`). It sits out every
    /// later phase too, so packages never upgrade out of order.
    pub from_phase_index: usize,
}

/// Durable solver-driven cluster package transaction stored in `ucloud-etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroTransaction {
    /// Unique transaction identifier (`tx_<uuid>`).
    pub tx_id: String,
    /// Release ID that produced this transaction.
    pub release_id: String,
    /// Current transaction state.
    pub state: DistroTransactionState,
    /// Admin principal that initiated the transaction.
    pub created_by: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last state transition timestamp.
    pub updated_at: DateTime<Utc>,
    /// Zero-based index into `phases` currently executing.
    pub current_phase_index: usize,
    /// Ordered solver phases.
    pub phases: Vec<PlannedPhase>,
    /// Per-node execution progress for the active host-scoped phase.
    #[serde(default)]
    pub current_nodes: Vec<NodeUpgradeProgress>,
    /// Workers left behind because they were offline.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_nodes: Vec<SkippedNode>,
    /// Set when this transaction upgrades only one worker that was offline
    /// during an earlier upgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catch_up_node: Option<NodeId>,
    /// Diagnostic explanation when `state == Paused`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    /// Explicit admin `--drain` override preserved across phases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_override: Option<bool>,
    /// Whether host OS updates & coordinated reboots were requested.
    #[serde(default)]
    pub include_os: bool,
    /// Whether phased rollout deferral was overridden.
    #[serde(default)]
    pub force_phased: bool,
    /// If `true`, once Phase 0 (`ucloud-node`) finishes, the restarted
    /// controller automatically re-solves and queues remaining phases.
    #[serde(default)]
    pub requires_self_upgrade_first: bool,
    /// Original requested [`SolveMode`] preserved across Phase 0 self-upgrade
    /// re-solves so `clu pkg install X` never turns into a full upgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solve_mode: Option<SolveMode>,
}

/// Response from `GET /v1/distro/transactions/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroTransactionStatusResponse {
    /// Currently running or paused transaction, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<DistroTransaction>,
    /// Most recently completed or aborted transaction, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<DistroTransaction>,
    /// Workers that upgrade once they reconnect.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub awaiting_catch_up: Vec<AwaitingCatchUp>,
    /// Why the active transaction is not moving right now, if it is waiting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_for: Option<String>,
}

/// Worker that missed an upgrade and has not caught up yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwaitingCatchUp {
    /// Hostname shown to admins.
    pub hostname: String,
    /// Why it may not upgrade even after reconnecting, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
}

/// Host-scoped distro phase directive sent to `clud` on heartbeat responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatDistroDirective {
    /// Transaction ID + phase token (`<tx_id>:p<idx>`).
    pub phase_token: String,
    /// Package name (`os-ubuntu-24.04`, `ucloud-node`, `ucloud-etcd`, `k3s`,
    /// `node-reboot`).
    pub package: String,
    /// Target version (`None` for `node-reboot` or removal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    /// Typed host driver to execute.
    pub driver: PackageDriver,
    /// Whether to apply Ubuntu security upgrades during `OsApt`.
    #[serde(default)]
    pub upgrade_os_packages: bool,
    /// Architecture-keyed verified artifact references (nodes prefer controller
    /// mTLS pull-through cache `/v1/distro/artifacts/{sha256}`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifacts: BTreeMap<String, ArtifactRef>,
    /// Host OS spec when `driver == PackageDriver::OsApt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_spec: Option<OsPackageSpec>,
}

/// Result reported by `clud` via `POST /v1/nodes/{node_id}/distro/result`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportDistroPhaseResultRequest {
    /// Matching `phase_token` from [`HeartbeatDistroDirective`].
    pub phase_token: String,
    /// Whether the host driver converged cleanly.
    pub succeeded: bool,
    /// Whether the host driver rolled back to the prior version on failure.
    #[serde(default)]
    pub rolled_back: bool,
    /// Diagnostic error message on failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Observed post-apply package versions (`pkg -> version`).
    #[serde(default)]
    pub applied_versions: BTreeMap<String, String>,
    /// Whether the host now requires a reboot (`/var/run/reboot-required`).
    #[serde(default)]
    pub reboot_required: bool,
}
