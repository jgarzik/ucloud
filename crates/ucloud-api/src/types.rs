use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ucloud_bundle::{NodeJoinBundle, UserInviteBundle};
use ucloud_core::{
    ClusterConfig, ElevationFactorKind, ElevationLeaseRecord, HaMode,
    MaintenancePolicy, MaintenanceState, NodeCapabilities, NodeId, NodeRecord,
    NodeRole, OrgId, PolicyConstraints, PrincipalKind, PrincipalRecord,
    RebootLockRecord, Role, WgDeviceRecord, WireGuardPeer,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterWgDeviceRequest {
    pub device_name: String,
    pub wireguard_pubkey: String,
    pub pq_encapsulation_key_b64: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RegisterWgDeviceResponse {
    pub device: WgDeviceRecord,
    pub wireguard_prefix_len: u8,
    pub routes: Vec<String>,
    pub relay_peers: Vec<WireGuardPeer>,
    pub pq_psk_ciphertext_b64: Option<String>,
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
