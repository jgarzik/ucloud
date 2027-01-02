use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    ClusterId, HaMode, NodeId, OrgId, PolicyConstraints, PrincipalId,
    PrincipalKind, Role,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeRole {
    Controller,
    Worker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeState {
    Pending,
    Ready,
    Draining,
    Offline,
    Revoked,
}

/// WireGuard peer descriptor synchronized across Cluster 0 and nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardPeer {
    pub node_id: NodeId,
    pub hostname: String,
    pub public_key: String,
    pub preshared_key_id: Option<String>,
    pub wireguard_ip: Ipv4Addr,
    pub endpoint: Option<String>,
    pub is_relay: bool,
    #[serde(default)]
    pub is_workstation: bool,
}

/// Default site label assigned when no explicit `--site` is specified.
pub const DEFAULT_NODE_SITE: &str = "default";

/// Site of a node that the cluster has yet to place. No pool uses it.
pub const DETECTING_SITE: &str = "detecting";

/// Serde default helper returning `"default"` for `NodeRecord.site` and
/// `Node0Config.site`.
#[must_use]
pub fn default_node_site() -> String {
    DEFAULT_NODE_SITE.to_string()
}

/// Validates a node/pool site label (lowercase DNS label, 1..=48 chars,
/// excluding the reserved built-in `scratch` pool name).
pub fn validate_site_name(site: &str) -> Result<(), crate::CoreError> {
    crate::validate_dns_label(site, "site")?;
    if site.len() > 48 {
        return Err(crate::CoreError::InvalidConfig(format!(
            "site `{site}` exceeds 48 characters"
        )));
    }
    if site == DETECTING_SITE {
        return Err(crate::CoreError::InvalidConfig(format!(
            "site name `{site}` is reserved for nodes not placed yet"
        )));
    }
    if site == "scratch" {
        return Err(crate::CoreError::InvalidConfig(
            "site name `scratch` is reserved for the built-in local scratch \
             pool"
                .to_string(),
        ));
    }
    Ok(())
}

/// Validates a storage pool name (lowercase DNS label, 1..=48 chars).
pub fn validate_pool_name(name: &str) -> Result<(), crate::CoreError> {
    crate::validate_dns_label(name, "storage pool name")?;
    if name.len() > 48 {
        return Err(crate::CoreError::InvalidConfig(format!(
            "storage pool name `{name}` exceeds 48 characters"
        )));
    }
    Ok(())
}

/// Computes the per-node OS/container storage reserve bytes for Longhorn.
///
/// Uses 15% of root filesystem size clamped to `[15 GiB, 100 GiB]`, or 20%
/// on small `< 40 GiB` filesystems (e.g. lightweight KVM E2E VMs) so the
/// storage pool always sits safely above kubelet's 5% `nodefs` eviction line
/// without wasting >1 TiB on multi-terabyte nodes.
#[must_use]
pub fn compute_storage_reserve_bytes(total_bytes: u64) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    const SMALL_FS_THRESHOLD: u64 = 40 * GIB;
    const MIN_RESERVE: u64 = 15 * GIB;
    const MAX_RESERVE: u64 = 100 * GIB;
    if total_bytes == 0 {
        return 0;
    }
    if total_bytes < SMALL_FS_THRESHOLD {
        return total_bytes / 5;
    }
    let pct = (total_bytes / 100)
        .saturating_mul(15)
        .saturating_add((total_bytes % 100).saturating_mul(15) / 100);
    pct.clamp(MIN_RESERVE, MAX_RESERVE)
}

/// Honest root (`/`) filesystem capacity reported by `clud`, reflecting
/// actual mounted/RAID usable space rather than summed raw block devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootFilesystemStats {
    pub mountpoint: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub reserved_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<DiskMediaType>,
}

impl RootFilesystemStats {
    /// The folder that takes volumes on a filesystem other than the main one.
    /// Other files next to it stay untouched.
    #[must_use]
    pub fn volumes_path(&self) -> String {
        format!("{}/ucloud-storage", self.mountpoint.trim_end_matches('/'))
    }

    /// Total filesystem capacity allocatable to cluster storage pools after
    /// subtracting the OS/container reserve.
    #[must_use]
    pub const fn pool_capacity_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.reserved_bytes)
    }

    /// Remaining free filesystem capacity schedulable by Longhorn before
    /// hitting the per-node reserve floor (`available_bytes - reserved_bytes`).
    #[must_use]
    pub const fn pool_available_bytes(&self) -> u64 {
        self.available_bytes.saturating_sub(self.reserved_bytes)
    }
}

/// Media selector for a declarative [`StoragePoolRecord`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum StorageMediaFilter {
    #[default]
    Any,
    Nvme,
    Ssd,
    Hdd,
}

impl StorageMediaFilter {
    /// Returns `true` if a node whose root filesystem uses `media` matches
    /// this pool filter.
    #[must_use]
    pub fn matches(self, media: Option<DiskMediaType>) -> bool {
        match self {
            Self::Any => true,
            Self::Nvme => media == Some(DiskMediaType::Nvme),
            Self::Ssd => media == Some(DiskMediaType::Ssd),
            Self::Hdd => media == Some(DiskMediaType::Hdd),
        }
    }

    /// Longhorn disk tag matching this filter (`None` when `Any`).
    /// Uses hyphenated format (`media-nvme`) because Longhorn's admission
    /// webhook forbids colons in node and disk tags.
    #[must_use]
    pub const fn longhorn_disk_tag(self) -> Option<&'static str> {
        match self {
            Self::Any => None,
            Self::Nvme => Some("media-nvme"),
            Self::Ssd => Some("media-ssd"),
            Self::Hdd => Some("media-hdd"),
        }
    }
}

impl std::fmt::Display for StorageMediaFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => f.write_str("any"),
            Self::Nvme => f.write_str("nvme"),
            Self::Ssd => f.write_str("ssd"),
            Self::Hdd => f.write_str("hdd"),
        }
    }
}

impl std::str::FromStr for StorageMediaFilter {
    type Err = crate::CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "any" => Ok(Self::Any),
            "nvme" => Ok(Self::Nvme),
            "ssd" => Ok(Self::Ssd),
            "hdd" => Ok(Self::Hdd),
            other => Err(crate::CoreError::InvalidConfig(format!(
                "unknown storage media `{other}` (expected `any`, `nvme`, `ssd`, or `hdd`)"
            ))),
        }
    }
}

/// First-class declarative storage pool stored in `ucloud-etcd` and reconciled
/// 1:1 into a Kubernetes `StorageClass` backed by Longhorn node/disk tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePoolRecord {
    pub name: String,
    /// Site selector (`"default"`, `"us"`, `"sgp"`, ...) or `"*"` for
    /// cluster-wide 1-copy local pools (e.g. `scratch`).
    pub site: String,
    #[serde(default)]
    pub media: StorageMediaFilter,
    /// Target replica count (`1..=3`). On single-node pools, effective
    /// replicas scale dynamically to `min(replicas, ready_nodes)` and
    /// auto-promote once additional nodes join.
    pub replicas: u8,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub auto_managed: bool,
    pub created_at: DateTime<Utc>,
}

impl StoragePoolRecord {
    /// Kubernetes `StorageClass` name reconciled for this pool.
    #[must_use]
    pub fn storage_class_name(&self) -> String {
        if self.name == DEFAULT_NODE_SITE {
            "ucloud".to_string()
        } else {
            format!("ucloud-{}", self.name)
        }
    }

    /// Returns `true` when `node` is non-revoked and matches this pool's site
    /// and media selectors.
    #[must_use]
    pub fn matches_node(&self, node: &NodeRecord) -> bool {
        if node.state == NodeState::Revoked {
            return false;
        }
        let site_ok = self.site == "*" || node.site == self.site;
        let caps = &node.capabilities;
        site_ok
            && (self.media.matches(caps.root_media_type())
                || caps.filesystems_for(self.media).next().is_some())
    }
}

/// Physical storage media classification reported by `clud`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskMediaType {
    Nvme,
    Ssd,
    Hdd,
}

impl std::fmt::Display for DiskMediaType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nvme => f.write_str("NVMe"),
            Self::Ssd => f.write_str("SSD"),
            Self::Hdd => f.write_str("HDD"),
        }
    }
}

/// Disk capability discovered by `clud` for inventory and storage pooling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDevice {
    pub path: String,
    pub size_bytes: u64,
    pub rotational: bool,
    pub mounted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<DiskMediaType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mountpoints: Vec<String>,
    #[serde(default)]
    pub os_disk: bool,
    /// `true` when the disk or any child carries a filesystem signature,
    /// partition table, child partitions, RAID/LVM/DM holders, or ZFS pool
    /// membership — even when nothing is directly mounted.
    #[serde(default)]
    pub has_data: bool,
}

impl DiskDevice {
    /// Returns the classified storage media type, falling back to `path` and
    /// `rotational` for legacy `v0.1.0` heartbeats.
    #[must_use]
    pub fn effective_media_type(&self) -> DiskMediaType {
        if let Some(media) = self.media_type {
            return media;
        }
        if self.path.contains("nvme") {
            DiskMediaType::Nvme
        } else if self.rotational {
            DiskMediaType::Hdd
        } else {
            DiskMediaType::Ssd
        }
    }

    /// Returns `true` ONLY when this disk came from a v0.2+ tree-aware probe
    /// (`media_type.is_some()`), is not an OS disk, has no mountpoints, and
    /// carries no filesystem signature, partition table, children, or holders.
    /// Legacy v0.1.0 records (`media_type.is_none()`) are treated as unknown
    /// and never reported as free/unclaimed.
    #[must_use]
    pub fn is_unclaimed(&self) -> bool {
        self.media_type.is_some()
            && !self.mounted
            && !self.os_disk
            && !self.has_data
            && self.mountpoints.is_empty()
    }
}

/// GPU / accelerator vendor reported by `clud`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuVendor {
    Amd,
    Nvidia,
    Intel,
    Other,
}

impl std::fmt::Display for GpuVendor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Amd => f.write_str("amd"),
            Self::Nvidia => f.write_str("nvidia"),
            Self::Intel => f.write_str("intel"),
            Self::Other => f.write_str("other"),
        }
    }
}

/// Discrete or integrated compute GPU discovered by `clud` via PCI sysfs
/// (excluding BMC and virtual display adapters).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuDevice {
    pub vendor: GpuVendor,
    pub model: String,
    pub pci_address: String,
    #[serde(default)]
    pub vendor_id: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vram_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default)]
    pub compute_ready: bool,
}

/// Hardware and software version telemetry reported by `clud` heartbeats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NodeCapabilities {
    pub cpu_cores: u32,
    pub memory_bytes: u64,
    pub gpu_count: u32,
    pub os_pretty_name: String,
    pub kernel_version: String,
    pub k3s_version: Option<String>,
    pub disks: Vec<DiskDevice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpus: Vec<GpuDevice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ucloud_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etcd_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_fs: Option<RootFilesystemStats>,
    /// Further filesystems that take volumes, besides the one in `root_fs`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_filesystems: Vec<RootFilesystemStats>,
    /// Devices that hold no volumes, and why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unused_devices: Vec<UnusedDevice>,
}

/// A disk, partition or array that adds nothing to the storage pools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnusedDevice {
    pub path: String,
    pub size_bytes: u64,
    /// Short explanation for admins.
    pub reason: String,
}

impl NodeCapabilities {
    /// The filesystems that take volumes of a pool with this media filter.
    pub fn filesystems_for(
        &self,
        media: StorageMediaFilter,
    ) -> impl Iterator<Item = &RootFilesystemStats> {
        let main_matches = media.matches(self.root_media_type());
        self.root_fs.iter().filter(move |_| main_matches).chain(
            self.data_filesystems
                .iter()
                .filter(move |fs| media.matches(fs.media_type)),
        )
    }

    /// Returns the discovered GPU count (preferring `gpus.len()` when
    /// populated, falling back to `gpu_count` for legacy telemetry).
    #[must_use]
    pub fn effective_gpu_count(&self) -> u32 {
        if self.gpus.is_empty() {
            self.gpu_count
        } else {
            u32::try_from(self.gpus.len()).unwrap_or(u32::MAX)
        }
    }

    /// Returns the media type backing the node's root (`/`) filesystem,
    /// preferring `root_fs.media_type`, then the disk mounted at `/`, and
    /// finally OS-disk metadata.
    #[must_use]
    pub fn root_media_type(&self) -> Option<DiskMediaType> {
        if let Some(m) = self.root_fs.as_ref().and_then(|fs| fs.media_type) {
            return Some(m);
        }
        self.disks
            .iter()
            .find(|d| d.mountpoints.iter().any(|m| m == "/"))
            .or_else(|| self.disks.iter().find(|d| d.os_disk))
            .or_else(|| self.disks.first())
            .map(DiskDevice::effective_media_type)
    }
}

impl NodeRecord {
    /// Whether the node belongs to the cluster and its site is known.
    #[must_use]
    pub fn is_placed(&self) -> bool {
        self.state != NodeState::Revoked && self.site != DETECTING_SITE
    }
}

/// Registered cluster node stored in `ucloud-etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub node_id: NodeId,
    pub cluster_id: ClusterId,
    pub hostname: String,
    pub role: NodeRole,
    pub state: NodeState,
    #[serde(default = "default_node_site")]
    pub site: String,
    /// Whether an admin chose the site or the cluster detected it. Otherwise
    /// the node may still move to the site it turns out to be in.
    #[serde(default)]
    pub site_settled: bool,
    pub wireguard_ip: Ipv4Addr,
    pub wireguard_pubkey: String,
    pub endpoint: Option<String>,
    pub capabilities: NodeCapabilities,
    pub enrolled_at: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default)]
    pub reboot_required_pkgs: Vec<String>,
    #[serde(default)]
    pub cordoned: bool,
    #[serde(default)]
    pub reboot_requested_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub reboot_force: bool,
}

/// Mutable host heartbeat telemetry stored separately from the authoritative
/// `NodeRecord` (`/ucloud/node-status/{node_id}`) so high-frequency heartbeats
/// never race with control-plane revocations or metadata updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatusRecord {
    pub node_id: NodeId,
    pub capabilities: NodeCapabilities,
    pub last_seen: DateTime<Utc>,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default)]
    pub reboot_required_pkgs: Vec<String>,
    #[serde(default)]
    pub k3s_ready: bool,
}

/// Lifecycle phase of a cluster-coordinated node reboot lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RebootPhase {
    Draining,
    Rebooting,
}

/// Durable per-node reboot lock stored in `ucloud-etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebootLockRecord {
    pub lock_id: String,
    pub node_id: NodeId,
    pub hostname: String,
    pub role: NodeRole,
    pub phase: RebootPhase,
    pub pre_reboot_boot_id: Option<String>,
    pub reason: String,
    pub acquired_at: DateTime<Utc>,
    pub reboot_issued_at: Option<DateTime<Utc>>,
}

/// Cluster-wide maintenance pause and circuit-breaker state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MaintenanceState {
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub paused_by: Option<String>,
    pub paused_at: Option<DateTime<Utc>>,
}

/// Registered admin or user workstation WireGuard peer stored in `ucloud-etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgDeviceRecord {
    pub device_id: NodeId,
    pub owner_username: String,
    pub device_name: String,
    pub wireguard_ip: Ipv4Addr,
    pub wireguard_pubkey: String,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Registered organizational principal (human, AI agent, or service).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRecord {
    pub principal_id: PrincipalId,
    pub username: String,
    pub email: Option<String>,
    pub kind: PrincipalKind,
    pub role: Role,
    pub k8s_namespace: String,
    pub constraints: PolicyConstraints,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// Optional per-user Kubernetes resource quota override set by an
    /// elevated admin (`clu sudo clu user quota set`). When `None`, the
    /// cluster's auto-scaled or configured default quota applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_override: Option<crate::UserQuotaDefaults>,
}

impl PrincipalRecord {
    /// Returns `true` when this principal is eligible to elevate to
    /// `ClusterAdmin` or `OrgAdmin` via `clu sudo`.
    pub fn is_admin_eligible(&self) -> bool {
        matches!(self.role, Role::OrgAdmin | Role::ClusterAdmin)
    }

    /// Standing (non-elevated) role used day-to-day under Zero Standing
    /// Privileges (ZSP). Admin-eligible humans default to `Developer` on
    /// `ucloud-ctl` (read-only cluster observability + own namespace/certs/WG,
    /// with zero standing maintenance, node, user, SSH-seal, or HA mutations).
    pub fn standing_role(&self) -> Role {
        if self.is_admin_eligible() {
            Role::Developer
        } else {
            self.role
        }
    }

    /// Roles this principal may temporarily elevate into via `clu sudo`.
    pub fn eligible_elevation_roles(&self) -> Vec<Role> {
        match self.role {
            Role::OrgAdmin => vec![Role::ClusterAdmin, Role::OrgAdmin],
            Role::ClusterAdmin => vec![Role::ClusterAdmin],
            _ => Vec::new(),
        }
    }

    /// Returns `true` if `target` is an allowed elevation target for this
    /// principal.
    pub fn can_elevate_to(&self, target: Role) -> bool {
        self.eligible_elevation_roles().contains(&target)
    }
}

/// Supported server-verified step-up authentication factors for `clu sudo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ElevationFactorKind {
    Passphrase,
    Totp,
}

impl std::fmt::Display for ElevationFactorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase => f.write_str("passphrase"),
            Self::Totp => f.write_str("totp"),
        }
    }
}

impl std::str::FromStr for ElevationFactorKind {
    type Err = crate::CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "passphrase" => Ok(Self::Passphrase),
            "totp" => Ok(Self::Totp),
            other => Err(crate::CoreError::InvalidConfig(format!(
                "unknown elevation factor `{other}` (expected `passphrase` or `totp`)"
            ))),
        }
    }
}

/// Time-boxed, instantly revocable privilege elevation lease stored in
/// `ucloud-etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationLeaseRecord {
    pub lease_id: String,
    pub principal_id: PrincipalId,
    pub username: String,
    pub elevated_role: Role,
    pub cert_serial_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_service_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub factor: ElevationFactorKind,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Single-use time-bounded token for enrolling a user or joining a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenPurpose {
    UserEnroll {
        principal_id: PrincipalId,
        username: String,
    },
    NodeJoin {
        node_id: NodeId,
        hostname: String,
        role: NodeRole,
        assigned_wg_ip: Ipv4Addr,
    },
}

/// Stored hash of a single-use enrollment token (plaintext is never stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentTokenRecord {
    pub token_id: String,
    pub token_sha384_hex: String,
    pub purpose: TokenPurpose,
    pub issued_by: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// Issued X.509 certificate metadata recorded in `ucloud-etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedCertRecord {
    pub serial_hex: String,
    pub subject_cn: String,
    pub owner_username: String,
    #[serde(default)]
    pub owner_principal_id: Option<PrincipalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_node_id: Option<NodeId>,
    pub dns_names: Vec<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Cluster-wide break-glass SSH seal policy stored in `ucloud-etcd` and
/// propagated to all nodes via the signed Global Manifest bootstrap cache.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSshPolicy {
    /// When `true`, `clud` drops inbound TCP 22 on all interfaces (public and
    /// `wg0`) unless `unsealed_until` is in the future.
    #[serde(default)]
    pub sealed: bool,
    /// Optional temporary break-glass unseal expiry (UTC). Once passed, `clud`
    /// automatically re-seals TCP 22 locally even if `ucloud-ctl` is offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsealed_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Parses a compact human-readable duration such as `"30m"`, `"2h"`, `"900s"`,
/// `"1h30m"`, or plain seconds `"600"` into total seconds.
pub fn parse_duration_secs(raw: &str) -> Result<u64, crate::CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(crate::CoreError::InvalidConfig(
            "duration cannot be empty".to_string(),
        ));
    }
    if let Ok(plain_secs) = trimmed.parse::<u64>() {
        if plain_secs == 0 {
            return Err(crate::CoreError::InvalidConfig(
                "duration must be greater than zero".to_string(),
            ));
        }
        return Ok(plain_secs);
    }

    let mut total: u64 = 0;
    let mut digits = String::new();
    for ch in trimmed.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
            continue;
        }
        if digits.is_empty() {
            return Err(crate::CoreError::InvalidConfig(format!(
                "invalid duration `{raw}` (expected e.g. `15m`, `30m`, `1h30m`, `900s`)"
            )));
        }
        let val: u64 = digits.parse().map_err(|_| {
            crate::CoreError::InvalidConfig(format!(
                "duration `{raw}` overflows"
            ))
        })?;
        digits.clear();
        let mult: u64 = match ch {
            's' | 'S' => 1,
            'm' | 'M' => 60,
            'h' | 'H' => 3600,
            'd' | 'D' => 86_400,
            _ => {
                return Err(crate::CoreError::InvalidConfig(format!(
                    "unknown duration unit `{ch}` in `{raw}` (use s, m, h, or d)"
                )));
            }
        };
        let part = val.checked_mul(mult).ok_or_else(|| {
            crate::CoreError::InvalidConfig(format!(
                "duration `{raw}` overflows"
            ))
        })?;
        total = total.checked_add(part).ok_or_else(|| {
            crate::CoreError::InvalidConfig(format!(
                "duration `{raw}` overflows"
            ))
        })?;
    }
    if !digits.is_empty() {
        return Err(crate::CoreError::InvalidConfig(format!(
            "trailing number without unit in duration `{raw}`"
        )));
    }
    if total == 0 {
        return Err(crate::CoreError::InvalidConfig(
            "duration must be greater than zero".to_string(),
        ));
    }
    Ok(total)
}

/// High-level cluster summary returned by `clu status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterStatus {
    pub org_id: OrgId,
    pub org_name: String,
    pub org_domain: String,
    pub cluster_id: ClusterId,
    pub ha_mode: HaMode,
    pub controller_nodes: usize,
    pub ready_controllers: usize,
    pub manifest_authoritative_rev: u64,
    pub manifest_cache_rev: u64,
    pub total_nodes: usize,
    pub ready_nodes: usize,
    pub total_principals: usize,
    pub active_certs: usize,
    pub k3s_healthy: bool,
    pub cert_manager_ready: bool,
    #[serde(default)]
    pub ssh_sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_unsealed_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub total_cpu_cores: u64,
    #[serde(default)]
    pub total_memory_bytes: u64,
    #[serde(default)]
    pub total_storage_bytes: u64,
    #[serde(default)]
    pub unclaimed_storage_bytes: u64,
    #[serde(default)]
    pub total_fs_bytes: u64,
    #[serde(default)]
    pub available_fs_bytes: u64,
    #[serde(default)]
    pub storage_pool_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_engine: Option<String>,
    #[serde(default)]
    pub storage_engine_ready: bool,
    #[serde(default)]
    pub total_gpus: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_user_quota: Option<crate::UserQuotaDefaults>,
    /// Things an admin should know about, one sentence each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use chrono::Utc;

    use super::*;
    use crate::{
        compute_auto_user_quotas, validate_k8s_cpu_quantity,
        validate_k8s_memory_quantity, ClusterId, NodeId, UserQuotaDefaults,
        UserQuotaMode,
    };

    fn fake_node(
        hostname: &str,
        state: NodeState,
        cpu_cores: u32,
        mem_gib: u64,
    ) -> NodeRecord {
        NodeRecord {
            node_id: NodeId::new(),
            cluster_id: ClusterId::new(),
            hostname: hostname.to_string(),
            role: NodeRole::Worker,
            state,
            site: default_node_site(),
            site_settled: false,
            wireguard_ip: Ipv4Addr::new(10, 81, 0, 10),
            wireguard_pubkey: "pk".to_string(),
            endpoint: None,
            capabilities: NodeCapabilities {
                cpu_cores,
                memory_bytes: mem_gib * 1024 * 1024 * 1024,
                ..NodeCapabilities::default()
            },
            enrolled_at: Utc::now(),
            last_seen: Utc::now(),
            boot_id: None,
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            cordoned: false,
            reboot_requested_at: None,
            reboot_force: false,
        }
    }

    #[test]
    fn parses_human_durations_and_rejects_invalid_inputs() {
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_duration_secs("1h30m").unwrap(), 5400);
        assert_eq!(parse_duration_secs("900s").unwrap(), 900);
        assert_eq!(parse_duration_secs("600").unwrap(), 600);
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("0m").is_err());
        assert!(parse_duration_secs("15x").is_err());
        assert!(parse_duration_secs("1h30").is_err());
    }

    #[test]
    fn auto_user_quotas_scale_with_heterogeneous_fleet_and_ignore_revoked() {
        // Default mode is Unlimited (Linux single-server fair-share model).
        let default_q = UserQuotaDefaults::default();
        assert!(default_q.is_unlimited());
        let small = vec![fake_node("n1", NodeState::Ready, 4, 16)];
        assert!(compute_auto_user_quotas(&small, &default_q).is_unlimited());

        // Auto mode hits floor (16Gi / 8 CPU) on small fleets with requests == limits.
        let floor = UserQuotaDefaults {
            mode: UserQuotaMode::Auto,
            ..UserQuotaDefaults::default()
        };
        let q_small = compute_auto_user_quotas(&small, &floor);
        assert_eq!(q_small.cpu_requests, "8");
        assert_eq!(q_small.cpu_limits, "8");
        assert_eq!(q_small.memory_requests, "16Gi");
        assert_eq!(q_small.memory_limits, "16Gi");

        // Large heterogeneous fleet (including a temporarily offline node
        // and a revoked outlier that must be ignored).
        let fleet = vec![
            fake_node("n1", NodeState::Ready, 8, 32),
            fake_node("n2", NodeState::Ready, 16, 64),
            fake_node("n3", NodeState::Offline, 32, 128),
            fake_node("rev", NodeState::Revoked, 128, 1024),
        ];
        // Avg across n1..n3: CPU = 56/3 = 18 -> /2 = 9; RAM = 224/3 = 74 -> /2 = 37Gi
        let q = compute_auto_user_quotas(&fleet, &floor);
        assert_eq!(q.cpu_requests, "9");
        assert_eq!(q.cpu_limits, "9");
        assert_eq!(q.memory_requests, "37Gi");
        assert_eq!(q.memory_limits, "37Gi");

        // Fixed mode preserves explicit static limits unchanged.
        let fixed = UserQuotaDefaults {
            mode: UserQuotaMode::Fixed,
            cpu_requests: "2".to_string(),
            cpu_limits: "4".to_string(),
            memory_requests: "4Gi".to_string(),
            memory_limits: "8Gi".to_string(),
            max_pods: 16,
        };
        assert_eq!(compute_auto_user_quotas(&fleet, &fixed), fixed);
    }

    #[test]
    fn validates_k8s_resource_quantities() {
        for ok in ["1", "24", "500m", "2500m"] {
            assert!(
                validate_k8s_cpu_quantity(ok).is_ok(),
                "cpu `{ok}` should pass"
            );
        }
        for bad in ["", "0", "0m", "-1", "16Gi", "512Mi", " 8", "8 ", "8\nfoo"]
        {
            assert!(
                validate_k8s_cpu_quantity(bad).is_err(),
                "cpu `{bad}` should fail"
            );
        }
        for ok in ["16Mi", "512Mi", "64Gi", "1Ti", "10G", "100000k"] {
            assert!(
                validate_k8s_memory_quantity(ok).is_ok(),
                "mem `{ok}` should pass"
            );
        }
        for bad in [
            "",
            "0",
            "0Gi",
            "-4Gi",
            "96",
            "1Mi",
            "500m",
            "100000K",
            "16gb",
            "16Gi\nfoo",
            " 16Gi",
        ] {
            assert!(
                validate_k8s_memory_quantity(bad).is_err(),
                "mem `{bad}` should fail"
            );
        }
    }

    #[test]
    fn storage_reserve_clamps_small_medium_and_large_filesystems() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(compute_storage_reserve_bytes(0), 0);
        // Tiny 20 GiB KVM VM uses 20% = 4 GiB.
        assert_eq!(compute_storage_reserve_bytes(20 * GIB), 4 * GIB);
        // 60 GiB node hits 15 GiB floor (15% would be 9 GiB).
        assert_eq!(compute_storage_reserve_bytes(60 * GIB), 15 * GIB);
        // 500 GiB NVMe node gets 15% (75 GiB).
        assert_eq!(compute_storage_reserve_bytes(500 * GIB), 75 * GIB);
        // 8000 GiB node hits 100 GiB cap instead of wasting >1 TiB.
        assert_eq!(compute_storage_reserve_bytes(8000 * GIB), 100 * GIB);
    }

    #[test]
    fn storage_pool_matching_and_naming_handle_sites_media_and_revoked() {
        let mut east_nvme = fake_node("east-1", NodeState::Ready, 8, 32);
        east_nvme.site = "east".to_string();
        east_nvme.capabilities.root_fs = Some(RootFilesystemStats {
            mountpoint: "/".to_string(),
            total_bytes: 500_000_000_000,
            used_bytes: 10_000_000_000,
            available_bytes: 490_000_000_000,
            reserved_bytes: 75_000_000_000,
            media_type: Some(DiskMediaType::Nvme),
        });

        let mut east_hdd = fake_node("east-2", NodeState::Ready, 16, 64);
        east_hdd.site = "east".to_string();
        east_hdd.capabilities.root_fs = Some(RootFilesystemStats {
            mountpoint: "/".to_string(),
            total_bytes: 4_000_000_000_000,
            used_bytes: 20_000_000_000,
            available_bytes: 3_980_000_000_000,
            reserved_bytes: 107_374_182_400,
            media_type: Some(DiskMediaType::Hdd),
        });

        let mut west_hdd = fake_node("west-1", NodeState::Ready, 8, 32);
        west_hdd.site = "west".to_string();
        west_hdd.capabilities.root_fs = Some(RootFilesystemStats {
            mountpoint: "/".to_string(),
            total_bytes: 2_000_000_000_000,
            used_bytes: 10_000_000_000,
            available_bytes: 1_990_000_000_000,
            reserved_bytes: 107_374_182_400,
            media_type: Some(DiskMediaType::Hdd),
        });

        let mut rev = fake_node("old", NodeState::Revoked, 8, 32);
        rev.site = "east".to_string();

        let default_pool = StoragePoolRecord {
            name: "default".to_string(),
            site: "default".to_string(),
            media: StorageMediaFilter::Any,
            replicas: 2,
            is_default: true,
            auto_managed: true,
            created_at: Utc::now(),
        };
        assert_eq!(default_pool.storage_class_name(), "ucloud");

        let east_any = StoragePoolRecord {
            name: "east".to_string(),
            site: "east".to_string(),
            media: StorageMediaFilter::Any,
            replicas: 2,
            is_default: true,
            auto_managed: true,
            created_at: Utc::now(),
        };
        assert_eq!(east_any.storage_class_name(), "ucloud-east");
        assert!(east_any.matches_node(&east_nvme));
        assert!(east_any.matches_node(&east_hdd));
        assert!(!east_any.matches_node(&west_hdd));
        assert!(!east_any.matches_node(&rev));

        let east_fast = StoragePoolRecord {
            name: "fast".to_string(),
            site: "east".to_string(),
            media: StorageMediaFilter::Nvme,
            replicas: 2,
            is_default: false,
            auto_managed: false,
            created_at: Utc::now(),
        };
        assert!(east_fast.matches_node(&east_nvme));
        assert!(!east_fast.matches_node(&east_hdd));

        let scratch = StoragePoolRecord {
            name: "scratch".to_string(),
            site: "*".to_string(),
            media: StorageMediaFilter::Any,
            replicas: 1,
            is_default: false,
            auto_managed: true,
            created_at: Utc::now(),
        };
        assert!(scratch.matches_node(&east_nvme));
        assert!(scratch.matches_node(&west_hdd));
        assert!(!scratch.matches_node(&rev));

        assert!(validate_site_name("east").is_ok());
        assert!(validate_site_name("eu-west-1").is_ok());
        assert!(validate_site_name("*").is_err());
        assert!(validate_site_name("scratch").is_err());
        assert!(validate_site_name(DETECTING_SITE).is_err());
        assert!(validate_site_name(&"a".repeat(49)).is_err());
        assert!(validate_pool_name("fast-nvme").is_ok());
        assert!(validate_pool_name("BAD_NAME").is_err());
    }

    #[test]
    fn root_media_type_prefers_root_mountpoint_over_boot_disk() {
        let caps = NodeCapabilities {
            disks: vec![
                DiskDevice {
                    path: "/dev/sda".to_string(),
                    size_bytes: 100_000_000_000,
                    rotational: true,
                    mounted: true,
                    media_type: Some(DiskMediaType::Hdd),
                    model: None,
                    mountpoints: vec!["/boot".to_string()],
                    os_disk: true,
                    has_data: true,
                },
                DiskDevice {
                    path: "/dev/nvme0n1".to_string(),
                    size_bytes: 500_000_000_000,
                    rotational: false,
                    mounted: true,
                    media_type: Some(DiskMediaType::Nvme),
                    model: None,
                    mountpoints: vec!["/".to_string()],
                    os_disk: true,
                    has_data: true,
                },
            ],
            ..NodeCapabilities::default()
        };
        assert_eq!(caps.root_media_type(), Some(DiskMediaType::Nvme));
    }
}
