use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ucloud_bundle::{NodeJoinBundle, UserInviteBundle};
use ucloud_core::platform_bom::PlatformBomSummary;
use ucloud_core::{
    ClusterConfig, DiskMediaType, ElevationFactorKind, ElevationLeaseRecord,
    HaMode, MaintenancePolicy, MaintenanceState, NodeCapabilities, NodeId,
    NodeRecord, NodeRole, NodeState, OrgId, PolicyConstraints, PrincipalKind,
    PrincipalRecord, RebootLockRecord, Role, StorageMediaFilter,
    StoragePoolRecord, UserQuotaDefaults, WgDeviceRecord, WireGuardPeer,
};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::{DualCmsSignature, IssuedCertBundle};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub org_name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: Option<String>,
    pub kind: PrincipalKind,
    pub role: Role,
    pub constraints: PolicyConstraints,
}

/// Request to set or reset a per-user Kubernetes resource quota override.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SetUserQuotaRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_requests: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limits: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_requests: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limits: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pods: Option<u32>,
    /// When `true`, removes the per-user override and restores the cluster
    /// default quota.
    #[serde(default)]
    pub reset: bool,
}

/// Effective Kubernetes resource quota reported for a principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserQuotaResponse {
    pub username: String,
    pub k8s_namespace: String,
    pub effective: UserQuotaDefaults,
    pub is_override: bool,
    pub cluster_default: UserQuotaDefaults,
    /// `true` when the quota was applied to Kubernetes (or no k3s apiserver
    /// is attached). When `false`, the change is persisted in `ucloud-etcd`
    /// and will be retried automatically in the background.
    #[serde(default = "default_true")]
    pub k8s_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_error: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreateUserResponse {
    pub principal: PrincipalRecord,
    pub invite: UserInviteBundle,
    pub invite_compact: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEnrollRequest {
    pub enroll_token: String,
    pub csr_pem: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct UserEnrollResponse {
    pub cert: IssuedCertBundle,
    pub manifest: GlobalManifest,
    pub k8s_namespace: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertRenewRequest {
    pub csr_pem: String,
}

/// Signed payload proving possession of the offline Org Root keypair to mint
/// a fresh certificate for a human `org-admin` whose 7-day cert expired.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRecoveryPayload {
    pub org_id: OrgId,
    pub username: String,
    pub csr_pem: String,
    pub nonce: String,
    pub issued_at: DateTime<Utc>,
    /// When `true`, resets the admin's enrolled elevation auth factors and
    /// clears any brute-force lockout so they can re-enroll after loss.
    #[serde(default)]
    pub reset_elevation_auth: bool,
}

/// Offline Org-Root dual-signed admin certificate recovery request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminRecoveryRequest {
    pub payload_json: String,
    pub signature: DualCmsSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateNodeRequest {
    pub hostname: String,
    pub role: NodeRole,
    pub endpoint: Option<String>,
    pub keep_breakglass_ssh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
}

/// Request to update a node's site label (`PUT /v1/nodes/{id}/site`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetNodeSiteRequest {
    pub site: String,
}

/// Request to create a declarative cluster storage pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateStoragePoolRequest {
    pub name: String,
    pub site: String,
    #[serde(default)]
    pub media: StorageMediaFilter,
    pub replicas: u8,
    #[serde(default)]
    pub set_default: bool,
}

/// Request to update an existing declarative storage pool.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateStoragePoolRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<StorageMediaFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_default: Option<bool>,
}

/// Response from mutating a storage pool (create/update/set-default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePoolMutationResponse {
    pub pool: StoragePoolRecord,
    pub storage_class: String,
    #[serde(default = "default_true")]
    pub k8s_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_error: Option<String>,
}

/// Aggregated capacity and health for one declarative storage pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePoolStatus {
    pub pool: StoragePoolRecord,
    pub storage_class: String,
    pub eligible_nodes: usize,
    pub ready_nodes: usize,
    pub effective_replicas: u8,
    pub raw_capacity_bytes: u64,
    pub usable_capacity_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub volume_count: usize,
}

/// Per-node honest filesystem summary returned by `GET /v1/storage/df`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStorageSummary {
    pub node_id: NodeId,
    pub hostname: String,
    pub role: NodeRole,
    pub state: NodeState,
    pub site: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<DiskMediaType>,
    pub fs_total_bytes: u64,
    pub fs_used_bytes: u64,
    pub fs_available_bytes: u64,
    pub reserved_bytes: u64,
    pub pool_available_bytes: u64,
    #[serde(default)]
    pub pools: Vec<String>,
}

/// Volume/PVC summary returned by `GET /v1/storage/df`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSummary {
    pub namespace: String,
    pub pvc_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pv_name: Option<String>,
    pub storage_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_name: Option<String>,
    pub size_bytes: u64,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_replicas: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthy_replicas: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub robustness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_node: Option<String>,
    #[serde(default)]
    pub access_modes: Vec<String>,
}

/// Cluster-wide storage inventory returned by `GET /v1/storage/df`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDfResponse {
    pub engine: String,
    pub engine_ready: bool,
    pub pools: Vec<StoragePoolStatus>,
    pub nodes: Vec<NodeStorageSummary>,
    pub volumes: Vec<VolumeSummary>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreateNodeResponse {
    pub node_id: NodeId,
    pub join_bundle: NodeJoinBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeJoinRequest {
    pub join_token: String,
    pub csr_pem: String,
    pub wireguard_pubkey: String,
    pub endpoint: Option<String>,
    pub pq_encapsulation_key_b64: Option<String>,
    pub capabilities: NodeCapabilities,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NodeJoinResponse {
    pub node: NodeRecord,
    pub node_cert: IssuedCertBundle,
    pub manifest: GlobalManifest,
    pub wireguard_peers: Vec<WireGuardPeer>,
    pub k3s_server_url: String,
    pub k3s_token: String,
    pub pq_psk_ciphertext_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHeartbeatRequest {
    pub capabilities: NodeCapabilities,
    pub k3s_ready: bool,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default)]
    pub reboot_required_pkgs: Vec<String>,
    /// Answers to [`NodeHeartbeatResponse::measure_delay_to`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delays: Vec<NodeDelay>,
}

/// How long it takes to reach another node and get an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDelay {
    pub wireguard_ip: Ipv4Addr,
    pub round_trip_us: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHeartbeatResponse {
    pub manifest: GlobalManifest,
    pub wireguard_peers: Vec<WireGuardPeer>,
    #[serde(default)]
    pub peer_psks: BTreeMap<NodeId, String>,
    #[serde(default)]
    pub reboot_lease_granted: bool,
    #[serde(default)]
    pub reboot_lock_id: Option<String>,
    #[serde(default)]
    pub maintenance_policy: Option<MaintenancePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promotion: Option<HeartbeatPromotionDirective>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<HeartbeatUpgradeDirective>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro_phase: Option<crate::distro::HeartbeatDistroDirective>,
    /// WireGuard addresses of nodes to measure the delay to, while the cluster
    /// works out where this node is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measure_delay_to: Vec<Ipv4Addr>,
}

/// Lifecycle phase of a zero-SSH in-place worker -> controller HA promotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromotionPhase {
    KeygenRequested,
    CsrsReady,
    ApplyReady,
    Completed,
    Failed,
}

/// Directive Piggybacked onto `NodeHeartbeatResponse` to drive zero-SSH
/// worker -> controller promotion entirely over mTLS + WireGuard.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum HeartbeatPromotionDirective {
    GenerateCsrs {
        org_id: OrgId,
        hostname: String,
    },
    ApplyController {
        payload: Box<ucloud_bundle::ControllerApplyPayload>,
        ctl_binary_sha256: String,
    },
}

impl std::fmt::Debug for HeartbeatPromotionDirective {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GenerateCsrs { org_id, hostname } => f
                .debug_struct("GenerateCsrs")
                .field("org_id", org_id)
                .field("hostname", hostname)
                .finish(),
            Self::ApplyController {
                ctl_binary_sha256, ..
            } => f
                .debug_struct("ApplyController")
                .field("ctl_binary_sha256", ctl_binary_sha256)
                .field("payload", &"<redacted>")
                .finish(),
        }
    }
}

/// Durable promotion state stored in `ucloud-etcd` at `/ucloud/promotions/{id}`.
#[derive(Clone, Serialize, Deserialize)]
pub struct NodePromotionRecord {
    pub node_id: NodeId,
    pub hostname: String,
    pub phase: PromotionPhase,
    pub requested_by: String,
    pub requested_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csr_report: Option<ucloud_bundle::ControllerCsrReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_payload: Option<Box<ucloud_bundle::ControllerApplyPayload>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctl_binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl std::fmt::Debug for NodePromotionRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodePromotionRecord")
            .field("node_id", &self.node_id)
            .field("hostname", &self.hostname)
            .field("phase", &self.phase)
            .field("requested_by", &self.requested_by)
            .field("requested_at", &self.requested_at)
            .field("updated_at", &self.updated_at)
            .field("ctl_binary_sha256", &self.ctl_binary_sha256)
            .field("has_csr_report", &self.csr_report.is_some())
            .field("has_apply_payload", &self.apply_payload.is_some())
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePromotionStatusResponse {
    pub record: NodePromotionRecord,
    pub node: NodeRecord,
    pub config: ClusterConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitPromotionCsrsRequest {
    pub csr_report: ucloud_bundle::ControllerCsrReport,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CommitNodePromoteRequest {
    pub updated_manifest: GlobalManifest,
    pub identity_ca_cert_pem: String,
    pub infra_ca_cert_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportPromotionResultRequest {
    pub succeeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenanceStatusResponse {
    pub policy: MaintenancePolicy,
    pub in_window_now: bool,
    pub state: MaintenanceState,
    pub active_locks: Vec<RebootLockRecord>,
    pub pending_reboot_nodes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PauseMaintenanceRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResumeMaintenanceRequest {
    #[serde(default)]
    pub clear_locks: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeRebootRequest {
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRebootResponse {
    pub node_id: NodeId,
    pub hostname: String,
    pub scheduled: bool,
    pub force: bool,
}

/// Request to commit an Org-Root-signed authoritative Global Manifest update
/// (used by `clu cluster enable-ha` and HA controller promotion).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifestRequest {
    pub manifest: GlobalManifest,
}

/// Request to reserve a collision-free WireGuard IP for a new HA controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllocateControllerIpRequest {
    pub hostname: String,
}

/// Server-allocated WireGuard IP reserved for an incoming HA controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllocateControllerIpResponse {
    pub wireguard_ip: Ipv4Addr,
}

/// Request to revoke a Cluster 0 controller node along with an
/// Org-Root-signed Global Manifest marking its Identity/Infra CAs revoked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeControllerRequest {
    pub updated_manifest: GlobalManifest,
}

/// Request to register a new HA Cluster 0 controller node after `enable-ha`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterControllerRequest {
    pub node_id: NodeId,
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    pub wireguard_ip: Ipv4Addr,
    pub wireguard_pubkey: String,
    pub endpoint: Option<String>,
    pub updated_manifest: GlobalManifest,
}

/// Response with Raft and k3s join material for a newly promoted HA controller.
#[derive(Clone, Serialize, Deserialize)]
pub struct RegisterControllerResponse {
    pub etcd_initial_cluster: String,
    pub k3s_server_url: String,
    pub k3s_token: String,
    #[serde(default)]
    pub k3s_agent_token: String,
    pub manifest: GlobalManifest,
    pub peer_psks: BTreeMap<NodeId, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnableHaResponse {
    pub ha_mode: HaMode,
    pub authoritative_revision: u64,
}

/// Default emergency SSH unseal window (30 minutes).
pub const DEFAULT_SSH_UNSEAL_TTL_SECS: u64 = 30 * 60;
/// Hard server-enforced ceiling for emergency SSH unseal windows (2 hours).
pub const MAX_SSH_UNSEAL_TTL_SECS: u64 = 2 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SealClusterSshRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UnsealClusterSshRequest {
    /// Mandatory TTL in seconds (default 1800s / 30m, hard cap 7200s / 2h).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSshPolicyResponse {
    pub ssh_sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_unsealed_until: Option<DateTime<Utc>>,
    pub manifest_cache_rev: u64,
}

/// Default TTL ceiling for one-shot `clu sudo -- <cmd>` leases (5 minutes).
pub const DEFAULT_ELEVATION_CMD_TTL_SECS: u64 = 5 * 60;
/// Default TTL for interactive `clu sudo shell` leases (15 minutes).
pub const DEFAULT_ELEVATION_SHELL_TTL_SECS: u64 = 15 * 60;
/// Hard server-enforced ceiling for any `clu sudo` elevation lease (60 minutes).
pub const MAX_ELEVATION_TTL_SECS: u64 = 60 * 60;
/// Maximum consecutive failed step-up attempts before lockout cooldown.
pub const ELEVATION_MAX_FAILED_ATTEMPTS: u32 = 5;
/// Base cooldown duration after exceeding failed elevation attempts (15 minutes).
pub const ELEVATION_LOCKOUT_SECS: u64 = 15 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevationAuthStatusResponse {
    pub username: String,
    pub enrolled: bool,
    pub factors: Vec<ElevationFactorKind>,
    pub eligible_roles: Vec<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<DateTime<Utc>>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BeginTotpEnrollResponse {
    pub secret_b32: String,
    pub otpauth_uri: String,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EnrollElevationFactorRequest {
    #[zeroize(skip)]
    pub factor: ElevationFactorKind,
    /// Passphrase (>= 12 chars) when `factor == Passphrase`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    /// 6-digit TOTP verification code confirming a pending `totp/begin`
    /// secret when `factor == Totp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CreateElevationLeaseRequest {
    #[zeroize(skip)]
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[zeroize(skip)]
    pub factor: ElevationFactorKind,
    pub credential: String,
    pub csr_pem: String,
    #[serde(default = "default_true")]
    pub include_kubeconfig: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CreateElevationLeaseResponse {
    #[zeroize(skip)]
    pub lease: ElevationLeaseRecord,
    pub cert: IssuedCertBundle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubeconfig_yaml: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListElevationLeasesResponse {
    pub leases: Vec<ElevationLeaseRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueServiceCertRequest {
    pub common_name: String,
    pub dns_names: Vec<String>,
    pub ip_addrs: Vec<IpAddr>,
    pub csr_pem: String,
    pub ttl_days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeResponse {
    pub revoked: bool,
    pub target: String,
    /// Access is revoked, but some cleanup is still being retried.
    #[serde(default)]
    pub cleanup_pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterWgDeviceRequest {
    pub device_name: String,
    pub wireguard_pubkey: String,
    pub pq_encapsulation_key_b64: Option<String>,
}

/// Where a workstation resolves the cluster's private service names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateDns {
    /// Cluster DNS server, reachable over WireGuard.
    pub server: Ipv4Addr,
    /// Domain that holds the names, such as `svc.acme.ucloud`.
    pub domain: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RegisterWgDeviceResponse {
    pub device: WgDeviceRecord,
    pub wireguard_prefix_len: u8,
    pub routes: Vec<String>,
    pub relay_peers: Vec<WireGuardPeer>,
    pub pq_psk_ciphertext_b64: Option<String>,
    /// Absent when the controller predates private names.
    #[serde(default)]
    pub private_dns: Option<PrivateDns>,
    pub manifest: GlobalManifest,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KubeconfigResponse {
    pub kubeconfig_yaml: String,
    pub server_url: String,
    pub namespace: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeDirectoryMeta {
    #[serde(rename = "externalAccountRequired")]
    pub external_account_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    pub new_nonce: String,
    #[serde(rename = "newAccount")]
    pub new_account: String,
    #[serde(rename = "newOrder")]
    pub new_order: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<AcmeDirectoryMeta>,
}

/// Target software component managed by zero-SSH rolling cluster upgrades.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpgradeComponent {
    UcloudNodeDeb,
    Etcd,
    K3s,
}

impl std::fmt::Display for UpgradeComponent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UcloudNodeDeb => f.write_str("ucloud-node"),
            Self::Etcd => f.write_str("etcd"),
            Self::K3s => f.write_str("k3s"),
        }
    }
}

/// Where `clud` fetches a SHA-256-pinned upgrade artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UpgradeArtifactSource {
    /// Content-addressed artifact staged on Cluster 0 controllers and served
    /// over `wg0` mTLS (`GET /v1/upgrades/artifacts/{artifact_id}`).
    Staged { artifact_id: String },
    /// HTTPS download URL (e.g. GitHub Releases) verified against `sha256`.
    Url { url: String },
}

/// Per-architecture upgrade artifact with mandatory SHA-256 digest pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeArchArtifact {
    pub sha256: String,
    pub source: UpgradeArtifactSource,
}

/// Single component upgrade specification inside a `ClusterUpgradePlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeTarget {
    pub component: UpgradeComponent,
    pub version: String,
    /// Map of Debian architecture (`amd64`, `arm64`) -> verified artifact.
    pub artifacts: BTreeMap<String, UpgradeArchArtifact>,
}

/// Cluster-wide rollout state for an active or historical upgrade plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpgradePlanState {
    Running,
    WaitingAddons,
    Paused,
    Completed,
    Aborted,
}

impl std::fmt::Display for UpgradePlanState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Running => f.write_str("running"),
            Self::WaitingAddons => f.write_str("waiting-addons"),
            Self::Paused => f.write_str("paused"),
            Self::Completed => f.write_str("completed"),
            Self::Aborted => f.write_str("aborted"),
        }
    }
}

/// Queued phase inside a multi-phase `ClusterUpgradePlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePhaseSpec {
    pub label: String,
    pub targets: Vec<UpgradeTarget>,
    #[serde(default)]
    pub drain_nodes: bool,
}

/// Per-node execution phase inside a `ClusterUpgradePlan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeUpgradePhase {
    Pending,
    Draining,
    Applying,
    Completed,
    RolledBack,
    Failed,
}

impl std::fmt::Display for NodeUpgradePhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => f.write_str("pending"),
            Self::Draining => f.write_str("draining"),
            Self::Applying => f.write_str("applying"),
            Self::Completed => f.write_str("completed"),
            Self::RolledBack => f.write_str("rolled-back"),
            Self::Failed => f.write_str("failed"),
        }
    }
}

/// Progress of a single node within a `ClusterUpgradePlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeUpgradeProgress {
    pub node_id: NodeId,
    pub hostname: String,
    pub role: NodeRole,
    pub phase: NodeUpgradePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub rolled_back: bool,
}

/// Durable cluster-wide rolling upgrade plan stored in `ucloud-etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterUpgradePlan {
    pub plan_id: String,
    pub state: UpgradePlanState,
    pub targets: Vec<UpgradeTarget>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub nodes: Vec<NodeUpgradeProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default)]
    pub drain_nodes: bool,
    /// Explicit admin `--drain` override preserved across multi-phase
    /// convergence steps computed after Phase 1 (`ucloud-node.deb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_override: Option<bool>,
    /// When `true`, `ucloud-ctl` automatically converges any lagging platform
    /// components (`etcd`, `k3s` minor steps, `cert-manager`, `Longhorn`) to
    /// its embedded Platform BOM after the initial target phase completes.
    #[serde(default)]
    pub converge_platform: bool,
    /// 1-indexed active phase number for multi-phase plans (0 = legacy).
    #[serde(default)]
    pub phase_index: usize,
    /// Total planned phases across the current plan (0 = legacy single phase).
    #[serde(default)]
    pub total_phases: usize,
    /// Human-readable label for the current phase (e.g. `k3s v1.34.13+k3s1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_label: Option<String>,
    /// Remaining queued phases executed serially after the active phase.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_phases: Vec<UpgradePhaseSpec>,
    /// Timestamp when the plan entered [`UpgradePlanState::WaitingAddons`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addon_wait_started_at: Option<DateTime<Utc>>,
    /// Human-readable explanation of which add-on convergence gate is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addon_wait_reason: Option<String>,
}

/// Directive Piggybacked on `NodeHeartbeatResponse` telling `clud` to execute
/// the active upgrade plan on this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatUpgradeDirective {
    pub plan_id: String,
    pub targets: Vec<UpgradeTarget>,
}

/// Response from `POST /v1/upgrades/stage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageUpgradeArtifactResponse {
    pub artifact_id: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Request body for `POST /v1/upgrades/plan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUpgradePlanRequest {
    #[serde(default)]
    pub targets: Vec<UpgradeTarget>,
    #[serde(default)]
    pub drain_nodes: Option<bool>,
    /// Converge all lagging platform components (`etcd`, `k3s`, `cert-manager`,
    /// `Longhorn`) to the controller's embedded Platform BOM automatically.
    #[serde(default)]
    pub converge_platform: bool,
}

/// Live cluster software versions vs. the controller's embedded Platform BOM,
/// returned by `GET /v1/upgrades/bom` (powers `clu upgrade --check`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterBomResponse {
    pub default_release_repo: String,
    pub target_bom: PlatformBomSummary,
    #[serde(default)]
    pub current_ucloud_versions: Vec<String>,
    #[serde(default)]
    pub current_etcd_versions: Vec<String>,
    #[serde(default)]
    pub current_k3s_versions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_cert_manager_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_longhorn_version: Option<String>,
    pub active_node_count: usize,
    pub active_controller_count: usize,
    #[serde(default)]
    pub k3s_steps_remaining: Vec<String>,
    pub platform_converged: bool,
}

/// Response body for `GET /v1/upgrades/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeStatusResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_plan: Option<ClusterUpgradePlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_plan: Option<ClusterUpgradePlan>,
}

/// Request body for `POST /v1/nodes/{node_id}/upgrade/result`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportUpgradeResultRequest {
    pub plan_id: String,
    pub succeeded: bool,
    #[serde(default)]
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub applied_versions: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use ucloud_core::{
        DiskMediaType, NodeCapabilities, UserQuotaDefaults, UserQuotaMode,
    };

    #[test]
    fn v010_legacy_disk_and_quota_json_deserialize_cleanly() {
        let legacy_caps = r#"{
            "cpu_cores": 8,
            "memory_bytes": 34359738368,
            "gpu_count": 0,
            "os_pretty_name": "Ubuntu 24.04 LTS",
            "kernel_version": "6.8.0",
            "k3s_version": "v1.31.6+k3s1",
            "disks": [
                {"path": "/dev/nvme0n1", "size_bytes": 1000000000, "rotational": false, "mounted": false}
            ]
        }"#;
        let caps: NodeCapabilities =
            serde_json::from_str(legacy_caps).unwrap();
        assert_eq!(caps.gpus.len(), 0);
        assert_eq!(caps.effective_gpu_count(), 0);
        assert_eq!(caps.disks[0].effective_media_type(), DiskMediaType::Nvme);
        // Legacy v0.1.0 disks (without media_type from tree-aware lsblk) must
        // NEVER be treated as unclaimed/free (#5).
        assert!(!caps.disks[0].is_unclaimed());

        let legacy_quota = r#"{
            "cpu_requests": "4",
            "cpu_limits": "8",
            "memory_requests": "8Gi",
            "memory_limits": "16Gi",
            "max_pods": 32
        }"#;
        // Legacy v0.1.0 persisted [user_quotas] without `mode` MUST preserve
        // Fixed limits on upgrade (never silently dropping tenant caps).
        let q: UserQuotaDefaults = serde_json::from_str(legacy_quota).unwrap();
        assert_eq!(q.mode, UserQuotaMode::Fixed);
        assert_eq!(q.cpu_limits, "8");
        assert_eq!(q.memory_limits, "16Gi");

        // Fresh configs omitting [user_quotas] default to Unlimited fair-share.
        let fresh = ucloud_core::ClusterConfig::from_toml(
            "org_name = \"lab\"\nadmin_username = \"alice\"\n",
        )
        .unwrap();
        assert_eq!(fresh.user_quotas.mode, UserQuotaMode::Unlimited);

        // Legacy v0.1.0/v0.1.1 NodeRecord JSON without `site` or `root_fs`
        // must default to site="default" and root_fs=None.
        let legacy_node = r#"{
            "node_id": "node_01a2c59a-94a8-765f-bd0c-d09f92383eaa",
            "cluster_id": "clu_01a2c589-ca1a-7336-a57e-c3cc06c38542",
            "hostname": "node1",
            "role": "controller",
            "state": "ready",
            "wireguard_ip": "10.81.0.1",
            "wireguard_pubkey": "pk",
            "endpoint": null,
            "capabilities": {
                "cpu_cores": 8,
                "memory_bytes": 34359738368,
                "gpu_count": 0,
                "os_pretty_name": "Ubuntu 24.04 LTS",
                "kernel_version": "6.8.0",
                "k3s_version": "v1.31.6+k3s1",
                "disks": []
            },
            "enrolled_at": "2026-12-30T00:00:00Z",
            "last_seen": "2026-12-30T00:00:00Z"
        }"#;
        let node: ucloud_core::NodeRecord =
            serde_json::from_str(legacy_node).unwrap();
        assert_eq!(node.site, "default");
        assert!(node.capabilities.root_fs.is_none());
    }
}
