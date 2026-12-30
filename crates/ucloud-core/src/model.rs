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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ucloud_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etcd_version: Option<String>,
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
}

#[cfg(test)]
mod tests {
    use super::parse_duration_secs;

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
}
