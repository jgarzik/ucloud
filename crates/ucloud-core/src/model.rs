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

/// Disk capability discovered by `clud` for future storage pooling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDevice {
    pub path: String,
    pub size_bytes: u64,
    pub rotational: bool,
    pub mounted: bool,
}

/// Hardware telemetry reported by `clud` heartbeats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NodeCapabilities {
    pub cpu_cores: u32,
    pub memory_bytes: u64,
    pub gpu_count: u32,
    pub os_pretty_name: String,
    pub kernel_version: String,
    pub k3s_version: Option<String>,
    pub disks: Vec<DiskDevice>,
}

/// Registered cluster node stored in `ucloud-etcd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub node_id: NodeId,
    pub cluster_id: ClusterId,
    pub hostname: String,
    pub role: NodeRole,
    pub state: NodeState,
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
    pub dns_names: Vec<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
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
}
