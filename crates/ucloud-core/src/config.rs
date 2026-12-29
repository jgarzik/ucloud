use std::net::IpAddr;

use chrono::{DateTime, Timelike, Utc};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::CoreError;

/// Delivery method for emitting the signed Cluster 0 bootstrap bundle.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum BootstrapDelivery {
    #[default]
    CloudInit,
    Autoinstall,
    Script,
    Ssh,
}

/// Host operating system target owned by `clud`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum HostOs {
    #[default]
    Ubuntu2404Lts,
}

/// Opinionated storage engine configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub phase1_local_path: bool,
    pub distributed_block_engine: String,
    pub object_storage_engine: String,
    pub auto_enable_distributed_min_nodes: u16,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            phase1_local_path: true,
            distributed_block_engine: "longhorn".to_string(),
            object_storage_engine: "garage".to_string(),
            auto_enable_distributed_min_nodes: 2,
        }
    }
}

/// Inclusive range of second octets in `10.<x>.0.0/16` reserved for automatic
/// per-organization supernet allocation (avoids common `10.0..63`, `172.16..31`,
/// and `192.168` corporate/home LAN ranges).
pub const AUTO_SUPERNET_MIN_OCTET: u8 = 64;
pub const AUTO_SUPERNET_MAX_OCTET: u8 = 254;
const AUTO_SUPERNET_SLOTS: u64 =
    (AUTO_SUPERNET_MAX_OCTET - AUTO_SUPERNET_MIN_OCTET) as u64 + 1;

/// Network CIDR allocations for WireGuard and k3s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub wireguard_cidr: Ipv4Net,
    pub wireguard_port: u16,
    pub pod_cidr: Ipv4Net,
    pub service_cidr: Ipv4Net,
    pub api_port: u16,
    pub expose_external_api: bool,
    pub expose_public_ingress: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            wireguard_cidr: "10.90.0.0/16".parse().expect("valid CIDR"),
            wireguard_port: 51820,
            pod_cidr: "10.91.0.0/16".parse().expect("valid CIDR"),
            service_cidr: "10.92.0.0/16".parse().expect("valid CIDR"),
            api_port: 8443,
            expose_external_api: true,
            expose_public_ingress: false,
        }
    }
}

impl NetworkConfig {
    /// Carves a single contiguous `10.<octet>.0.0/16` supernet into non-overlapping
    /// WireGuard (`/20`, 4,094 peers), Service (`/20`, 4,094 services), and Pod
    /// (`/17`, 128 nodes x `/24`) subnets, leaving `/19` + `/18` for future growth.
    pub fn from_supernet_octet(second_octet: u8) -> Self {
        let wg =
            Ipv4Net::new(std::net::Ipv4Addr::new(10, second_octet, 0, 0), 20)
                .expect("valid /20");
        let svc =
            Ipv4Net::new(std::net::Ipv4Addr::new(10, second_octet, 16, 0), 20)
                .expect("valid /20");
        let pod = Ipv4Net::new(
            std::net::Ipv4Addr::new(10, second_octet, 128, 0),
            17,
        )
        .expect("valid /17");
        Self {
            wireguard_cidr: wg,
            pod_cidr: pod,
            service_cidr: svc,
            ..Self::default()
        }
    }

    /// Allocates a `10.<64..=254>.0.0/16` supernet starting from `seed` that does
    /// not overlap any network in `avoid`.
    pub fn allocate_non_overlapping(
        avoid: &[Ipv4Net],
        seed: u64,
    ) -> Result<Self, CoreError> {
        let start = seed % AUTO_SUPERNET_SLOTS;
        for offset in 0..AUTO_SUPERNET_SLOTS {
            let slot = (start + offset) % AUTO_SUPERNET_SLOTS;
            let octet =
                AUTO_SUPERNET_MIN_OCTET + u8::try_from(slot).unwrap_or(0);
            let supernet =
                Ipv4Net::new(std::net::Ipv4Addr::new(10, octet, 0, 0), 16)
                    .expect("valid /16");
            if !avoid.iter().any(|&used| cidrs_overlap(supernet, used)) {
                return Ok(Self::from_supernet_octet(octet));
            }
        }
        // Fallback: if all full /16 supernets have partial overlap, accept any
        // octet whose three active subnets (WG, Services, Pods) are all clear.
        for offset in 0..AUTO_SUPERNET_SLOTS {
            let slot = (start + offset) % AUTO_SUPERNET_SLOTS;
            let octet =
                AUTO_SUPERNET_MIN_OCTET + u8::try_from(slot).unwrap_or(0);
            let candidate = Self::from_supernet_octet(octet);
            if !candidate
                .cidrs()
                .iter()
                .any(|&c| avoid.iter().any(|&used| cidrs_overlap(c, used)))
            {
                return Ok(candidate);
            }
        }
        Err(CoreError::InvalidConfig(
            "no non-overlapping 10.64..254.0.0/16 supernet available; pass \
             explicit CIDRs via `--advanced` or `--config`"
                .to_string(),
        ))
    }

    /// Returns `[wireguard_cidr, service_cidr, pod_cidr]`.
    pub fn cidrs(&self) -> [Ipv4Net; 3] {
        [self.wireguard_cidr, self.service_cidr, self.pod_cidr]
    }

    /// Compact human-readable summary of the allocated network CIDRs.
    pub fn supernet_summary(&self) -> String {
        let wg = self.wireguard_cidr.network().octets();
        let svc = self.service_cidr.network().octets();
        let pod = self.pod_cidr.network().octets();
        if wg[0] == 10
            && svc[0] == 10
            && pod[0] == 10
            && wg[1] == svc[1]
            && wg[1] == pod[1]
        {
            format!(
                "10.{}.0.0/16 (wg {}, svc {}, pod {})",
                wg[1], self.wireguard_cidr, self.service_cidr, self.pod_cidr
            )
        } else {
            format!(
                "wg {}, svc {}, pod {}",
                self.wireguard_cidr, self.service_cidr, self.pod_cidr
            )
        }
    }
}

/// PKI and certificate lifetime policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PkiPolicy {
    pub root_ca_ttl_days: u32,
    pub intermediate_ca_ttl_days: u32,
    pub user_cert_ttl_days: u32,
    pub node_cert_ttl_days: u32,
    pub service_cert_ttl_days: u32,
    pub shamir_threshold: Option<u8>,
    pub shamir_shares: Option<u8>,
}

impl Default for PkiPolicy {
    fn default() -> Self {
        Self {
            root_ca_ttl_days: 3650,
            intermediate_ca_ttl_days: 1095,
            user_cert_ttl_days: 7,
            node_cert_ttl_days: 30,
            service_cert_ttl_days: 14,
            shamir_threshold: None,
            shamir_shares: None,
        }
    }
}

/// Autonomous OS and cluster maintenance window policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MaintenancePolicy {
    pub unattended_upgrades: bool,
    pub auto_reboot: bool,
    pub window_utc: String,
    pub max_concurrent_nodes: u16,
}

impl Default for MaintenancePolicy {
    fn default() -> Self {
        Self {
            unattended_upgrades: true,
            auto_reboot: true,
            window_utc: "03:00-05:00".to_string(),
            max_concurrent_nodes: 1,
        }
    }
}

impl MaintenancePolicy {
    /// Returns `true` when `now` (UTC) falls inside `self.window_utc`.
    ///
    /// Supports `HH:MM-HH:MM` ranges (including midnight-wrapping ranges like
    /// `23:00-02:00`), `00:00-24:00`, and `"always"`.
    #[must_use]
    pub fn is_in_window(&self, now: DateTime<Utc>) -> bool {
        let w = self.window_utc.trim();
        if w.eq_ignore_ascii_case("always") || w == "00:00-24:00" {
            return true;
        }
        let Some((start_s, end_s)) = w.split_once('-') else {
            return false;
        };
        let (Some(start), Some(end)) =
            (parse_hhmm(start_s), parse_hhmm(end_s))
        else {
            return false;
        };
        let cur = now.hour() * 60 + now.minute();
        if start == end {
            return true;
        }
        if start < end {
            cur >= start && cur < end
        } else {
            cur >= start || cur < end
        }
    }
}

fn parse_hhmm(raw: &str) -> Option<u32> {
    let (h_s, m_s) = raw.trim().split_once(':')?;
    let h: u32 = h_s.parse().ok()?;
    let m: u32 = m_s.parse().ok()?;
    if h == 24 && m == 0 {
        return Some(24 * 60);
    }
    if h < 24 && m < 60 {
        Some(h * 60 + m)
    } else {
        None
    }
}

/// Default per-user Kubernetes resource quota applied to user namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserQuotaDefaults {
    pub cpu_requests: String,
    pub cpu_limits: String,
    pub memory_requests: String,
    pub memory_limits: String,
    pub max_pods: u32,
}

impl Default for UserQuotaDefaults {
    fn default() -> Self {
        Self {
            cpu_requests: "4".to_string(),
            cpu_limits: "8".to_string(),
            memory_requests: "8Gi".to_string(),
            memory_limits: "16Gi".to_string(),
            max_pods: 32,
        }
    }
}

/// Cluster 0 availability mode.
///
/// Clusters always bootstrap in `SingleNode` mode. Flipping to `Ha` is a
/// permanent one-way transition via `clu cluster enable-ha`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum HaMode {
    #[default]
    SingleNode,
    Ha,
}

impl std::fmt::Display for HaMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SingleNode => f.write_str("single-node"),
            Self::Ha => f.write_str("ha"),
        }
    }
}

/// Initial Cluster 0 controller node parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node0Config {
    pub hostname: String,
    pub endpoint: String,
    pub ssh_user: String,
    /// Optional SSH public key to inject in Stage-1 cloud-init. Leave unset
    /// on OVH/AWS/Hetzner where the vendor injects your SSH key into `ubuntu`.
    pub ssh_pubkey: Option<String>,
    pub keep_breakglass_ssh: bool,
    pub delivery: BootstrapDelivery,
    pub host_os: HostOs,
}

impl Default for Node0Config {
    fn default() -> Self {
        Self {
            hostname: "node1".to_string(),
            endpoint: String::new(),
            ssh_user: "ubuntu".to_string(),
            ssh_pubkey: None,
            keep_breakglass_ssh: true,
            delivery: BootstrapDelivery::CloudInit,
            host_os: HostOs::Ubuntu2404Lts,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Top-level TOML configuration / `--config` preseed for `clu init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterConfig {
    pub org_name: String,
    #[serde(default)]
    pub org_domain: String,
    pub admin_username: String,
    #[serde(default)]
    pub admin_email: Option<String>,
    #[serde(default)]
    pub node0: Node0Config,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub pki: PkiPolicy,
    #[serde(default)]
    pub maintenance: MaintenancePolicy,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub user_quotas: UserQuotaDefaults,
    #[serde(default = "default_true")]
    pub deploy_cert_manager: bool,
}

impl ClusterConfig {
    pub fn with_defaults(
        org_name: impl Into<String>,
        admin_username: impl Into<String>,
        node0_endpoint: impl Into<String>,
    ) -> Self {
        let org = org_name.into();
        let org_domain = format!("{org}.ucloud");
        Self {
            org_name: org,
            org_domain,
            admin_username: admin_username.into(),
            admin_email: None,
            node0: Node0Config {
                endpoint: node0_endpoint.into(),
                ..Node0Config::default()
            },
            network: NetworkConfig::default(),
            pki: PkiPolicy::default(),
            maintenance: MaintenancePolicy::default(),
            storage: StorageConfig::default(),
            user_quotas: UserQuotaDefaults::default(),
            deploy_cert_manager: true,
        }
    }

    pub fn from_toml(raw: &str) -> Result<Self, CoreError> {
        let parsed: toml::Value = toml::from_str(raw)
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        reject_unknown_toml_keys(&parsed)?;
        let mut cfg: Self = toml::from_str(raw)
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        if cfg.org_domain.trim().is_empty() {
            cfg.org_domain = format!("{}.ucloud", cfg.org_name);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_toml(&self) -> Result<String, CoreError> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|e| CoreError::Serialization(e.to_string()))
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        validate_dns_label(&self.org_name, "org_name")?;
        validate_domain_name(&self.org_domain, "org_domain")?;
        validate_dns_label(&self.admin_username, "admin_username")?;
        validate_dns_label(&self.node0.hostname, "node0.hostname")?;
        validate_endpoint(&self.node0.endpoint)?;
        validate_cidrs(&self.network)?;
        validate_pki_policy(&self.pki)?;
        validate_maintenance_policy(&self.maintenance)?;
        Ok(())
    }

    /// Returns the deterministic WireGuard IPv4 address for Cluster 0 Node 0.
    pub fn node0_wireguard_ip(&self) -> Result<std::net::Ipv4Addr, CoreError> {
        self.network.wireguard_cidr.hosts().next().ok_or_else(|| {
            CoreError::InvalidConfig(
                "wireguard_cidr has no usable host addresses".to_string(),
            )
        })
    }
}

/// Validates a WireGuard endpoint (`host:port`, `ipv4:port`, or `[ipv6]:port`)
/// rejecting whitespace, newlines, control characters, and port 0.
pub fn validate_wg_endpoint(value: &str) -> Result<(), CoreError> {
    if value.is_empty()
        || value.len() > 260
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CoreError::InvalidConfig(
            "wireguard endpoint must not be empty or contain whitespace/control \
             characters"
                .to_string(),
        ));
    }
    if let Ok(sock) = value.parse::<std::net::SocketAddr>() {
        if sock.port() == 0 {
            return Err(CoreError::InvalidConfig(
                "wireguard endpoint port must be non-zero".to_string(),
            ));
        }
        return Ok(());
    }
    let Some((host, port_str)) = value.rsplit_once(':') else {
        return Err(CoreError::InvalidConfig(format!(
            "wireguard endpoint `{value}` must be `<host>:<port>`"
        )));
    };
    let port: u16 = port_str.parse().map_err(|_| {
        CoreError::InvalidConfig(format!(
            "wireguard endpoint `{value}` has invalid port `{port_str}`"
        ))
    })?;
    if port == 0 {
        return Err(CoreError::InvalidConfig(
            "wireguard endpoint port must be non-zero".to_string(),
        ));
    }
    let valid_host = host.parse::<IpAddr>().is_ok()
        || validate_domain_name(host, "endpoint").is_ok()
        || validate_dns_label(host, "endpoint").is_ok();
    if !valid_host {
        return Err(CoreError::InvalidConfig(format!(
            "wireguard endpoint `{value}` has invalid host `{host}`"
        )));
    }
    Ok(())
}

pub fn validate_domain_name(
    value: &str,
    field: &str,
) -> Result<(), CoreError> {
    if value.is_empty() || value.len() > 253 {
        return Err(CoreError::InvalidConfig(format!(
            "{field} must be 1..=253 characters"
        )));
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return Err(CoreError::InvalidConfig(format!(
            "{field} `{value}` must contain at least two dot-separated labels"
        )));
    }
    for label in labels {
        validate_dns_label(label, field)?;
    }
    Ok(())
}

pub fn validate_dns_label(value: &str, field: &str) -> Result<(), CoreError> {
    if value.is_empty() || value.len() > 63 {
        return Err(CoreError::InvalidConfig(format!(
            "{field} must be 1..=63 DNS-safe characters"
        )));
    }
    let valid_chars = value
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid_chars || value.starts_with('-') || value.ends_with('-') {
        return Err(CoreError::InvalidConfig(format!(
            "{field} `{value}` must use lowercase [a-z0-9-] \
             and not start or end with `-`"
        )));
    }
    Ok(())
}

fn reject_unknown_toml_keys(val: &toml::Value) -> Result<(), CoreError> {
    const TOP_KEYS: &[&str] = &[
        "org_name",
        "org_domain",
        "admin_username",
        "admin_email",
        "node0",
        "network",
        "pki",
        "maintenance",
        "storage",
        "user_quotas",
        "deploy_cert_manager",
    ];
    const NODE0_KEYS: &[&str] = &[
        "hostname",
        "endpoint",
        "ssh_user",
        "ssh_pubkey",
        "keep_breakglass_ssh",
        "delivery",
        "host_os",
    ];
    const NETWORK_KEYS: &[&str] = &[
        "wireguard_cidr",
        "wireguard_port",
        "pod_cidr",
        "service_cidr",
        "api_port",
        "expose_external_api",
        "expose_public_ingress",
    ];
    const PKI_KEYS: &[&str] = &[
        "root_ca_ttl_days",
        "intermediate_ca_ttl_days",
        "user_cert_ttl_days",
        "node_cert_ttl_days",
        "service_cert_ttl_days",
        "shamir_threshold",
        "shamir_shares",
    ];
    const MAINTENANCE_KEYS: &[&str] = &[
        "unattended_upgrades",
        "auto_reboot",
        "window_utc",
        "max_concurrent_nodes",
    ];
    const STORAGE_KEYS: &[&str] = &[
        "phase1_local_path",
        "distributed_block_engine",
        "object_storage_engine",
        "auto_enable_distributed_min_nodes",
    ];
    const QUOTA_KEYS: &[&str] = &[
        "cpu_requests",
        "cpu_limits",
        "memory_requests",
        "memory_limits",
        "max_pods",
    ];

    let Some(table) = val.as_table() else {
        return Err(CoreError::InvalidConfig(
            "configuration must be a TOML table".to_string(),
        ));
    };
    check_table_keys(table, None, TOP_KEYS)?;
    for (section, allowed) in [
        ("node0", NODE0_KEYS),
        ("network", NETWORK_KEYS),
        ("pki", PKI_KEYS),
        ("maintenance", MAINTENANCE_KEYS),
        ("storage", STORAGE_KEYS),
        ("user_quotas", QUOTA_KEYS),
    ] {
        if let Some(sub) = table.get(section).and_then(toml::Value::as_table) {
            check_table_keys(sub, Some(section), allowed)?;
        }
    }
    Ok(())
}

fn check_table_keys(
    table: &toml::map::Map<String, toml::Value>,
    section: Option<&str>,
    allowed: &[&str],
) -> Result<(), CoreError> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            let full = match section {
                Some(sec) => format!("{sec}.{key}"),
                None => key.clone(),
            };
            return Err(CoreError::InvalidConfig(format!(
                "unknown configuration key `{full}`"
            )));
        }
    }
    Ok(())
}

fn validate_endpoint(endpoint: &str) -> Result<(), CoreError> {
    if endpoint.trim().is_empty() {
        // Endpoint may be left blank during offline `clu init` and resolved
        // later when bootstrapping Node 0 via `clu bootstrap --ssh ...`.
        return Ok(());
    }
    if endpoint.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let valid_host = endpoint.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if !valid_host {
        return Err(CoreError::InvalidConfig(format!(
            "node0.endpoint `{endpoint}` must be a valid IP or hostname"
        )));
    }
    Ok(())
}

fn validate_cidrs(net: &NetworkConfig) -> Result<(), CoreError> {
    if cidrs_overlap(net.wireguard_cidr, net.pod_cidr)
        || cidrs_overlap(net.wireguard_cidr, net.service_cidr)
        || cidrs_overlap(net.pod_cidr, net.service_cidr)
    {
        return Err(CoreError::InvalidConfig(
            "wireguard_cidr, pod_cidr, and service_cidr must not overlap"
                .to_string(),
        ));
    }
    if net.wireguard_cidr.prefix_len() > 28 {
        return Err(CoreError::InvalidConfig(
            "wireguard_cidr must be /28 or larger".to_string(),
        ));
    }
    if net.wireguard_port == 0 || net.api_port == 0 {
        return Err(CoreError::InvalidConfig(
            "network ports must be non-zero".to_string(),
        ));
    }
    Ok(())
}

/// Returns `true` when two IPv4 CIDRs share at least one address.
pub fn cidrs_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn validate_pki_policy(pki: &PkiPolicy) -> Result<(), CoreError> {
    if pki.user_cert_ttl_days == 0
        || pki.node_cert_ttl_days == 0
        || pki.service_cert_ttl_days == 0
        || pki.intermediate_ca_ttl_days == 0
        || pki.root_ca_ttl_days == 0
    {
        return Err(CoreError::InvalidConfig(
            "PKI TTL values must be >= 1 day".to_string(),
        ));
    }
    match (pki.shamir_threshold, pki.shamir_shares) {
        (None, None) => Ok(()),
        (Some(t), Some(n)) if t >= 2 && t <= n => Ok(()),
        _ => Err(CoreError::InvalidConfig(
            "Shamir split requires 2 <= threshold <= shares".to_string(),
        )),
    }
}

fn validate_maintenance_policy(
    policy: &MaintenancePolicy,
) -> Result<(), CoreError> {
    if policy.max_concurrent_nodes == 0 {
        return Err(CoreError::InvalidConfig(
            "maintenance.max_concurrent_nodes must be >= 1".to_string(),
        ));
    }
    let w = policy.window_utc.trim();
    if w.eq_ignore_ascii_case("always") || w == "00:00-24:00" {
        return Ok(());
    }
    let valid = w.split_once('-').is_some_and(|(s, e)| {
        parse_hhmm(s).is_some() && parse_hhmm(e).is_some()
    });
    if !valid {
        return Err(CoreError::InvalidConfig(format!(
            "maintenance.window_utc `{w}` must be `HH:MM-HH:MM` or `always`"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_toml() {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "10.0.0.10");
        let toml_str = cfg.to_toml().unwrap();
        let parsed = ClusterConfig::from_toml(&toml_str).unwrap();
        assert_eq!(cfg, parsed);
        assert_eq!(
            cfg.node0_wireguard_ip().unwrap(),
            std::net::Ipv4Addr::new(10, 90, 0, 1)
        );
    }

    #[test]
    fn rejects_overlapping_cidrs() {
        let mut cfg =
            ClusterConfig::with_defaults("acme", "alice", "10.0.0.10");
        cfg.network.pod_cidr = "10.90.1.0/24".parse().unwrap();
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("must not overlap"));
    }

    #[test]
    fn rejects_invalid_shamir_threshold() {
        let mut cfg =
            ClusterConfig::with_defaults("acme", "alice", "10.0.0.10");
        cfg.pki.shamir_threshold = Some(3);
        cfg.pki.shamir_shares = Some(2);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn maintenance_window_handles_normal_and_midnight_wrap() {
        use chrono::TimeZone;

        let policy = MaintenancePolicy {
            window_utc: "03:00-05:00".to_string(),
            ..MaintenancePolicy::default()
        };
        let t_in = Utc.with_ymd_and_hms(2026, 12, 18, 3, 30, 0).unwrap();
        let t_out = Utc.with_ymd_and_hms(2026, 12, 18, 5, 0, 0).unwrap();
        assert!(policy.is_in_window(t_in));
        assert!(!policy.is_in_window(t_out));

        let wrap = MaintenancePolicy {
            window_utc: "23:00-02:00".to_string(),
            ..MaintenancePolicy::default()
        };
        assert!(wrap.is_in_window(
            Utc.with_ymd_and_hms(2026, 12, 18, 23, 45, 0).unwrap()
        ));
        assert!(wrap.is_in_window(
            Utc.with_ymd_and_hms(2026, 12, 18, 1, 15, 0).unwrap()
        ));
        assert!(!wrap.is_in_window(
            Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0).unwrap()
        ));

        let always = MaintenancePolicy {
            window_utc: "00:00-24:00".to_string(),
            ..MaintenancePolicy::default()
        };
        assert!(always.is_in_window(t_out));

        let mut bad_win =
            ClusterConfig::with_defaults("acme", "alice", "10.0.0.10");
        bad_win.maintenance.window_utc = "3am-5am".to_string();
        assert!(bad_win.validate().is_err());

        let mut zero_conc =
            ClusterConfig::with_defaults("acme", "alice", "10.0.0.10");
        zero_conc.maintenance.max_concurrent_nodes = 0;
        assert!(zero_conc.validate().is_err());

        let mut bad_domain =
            ClusterConfig::with_defaults("acme", "alice", "10.0.0.10");
        bad_domain.org_domain = "acme.ucloud;rm -rf /".to_string();
        assert!(bad_domain.validate().is_err());

        assert!(validate_wg_endpoint("192.168.77.10:51820").is_ok());
        assert!(validate_wg_endpoint("node1.example.com:51820").is_ok());
        assert!(validate_wg_endpoint("[2001:db8::1]:51820").is_ok());
        assert!(
            validate_wg_endpoint("192.168.77.10:51820\nPreUp = id").is_err()
        );
        assert!(validate_wg_endpoint("192.168.77.10:0").is_err());
    }

    #[test]
    fn minimal_toml_fills_defaults_and_allows_empty_endpoint() {
        let cfg = ClusterConfig::from_toml(
            "org_name = \"home\"\nadmin_username = \"alice\"\n",
        )
        .unwrap();
        assert_eq!(cfg.org_domain, "home.ucloud");
        assert_eq!(cfg.node0.endpoint, "");
        assert!(cfg.deploy_cert_manager);
        assert!(cfg.validate().is_ok());

        // Misspelled keys must fail loudly instead of silently reverting to defaults.
        let typo = ClusterConfig::from_toml(
            "org_name = \"home\"\nadmin_username = \"alice\"\n\
             [network]\nexpose_exernal_api = false\n",
        )
        .unwrap_err();
        assert!(typo.to_string().contains("network.expose_exernal_api"));

        let bad_section = ClusterConfig::from_toml(
            "org_name = \"home\"\nadmin_username = \"alice\"\n\
             [netwrok]\napi_port = 8443\n",
        )
        .unwrap_err();
        assert!(bad_section.to_string().contains("netwrok"));
    }

    #[test]
    fn auto_allocator_carves_disjoint_supernet_avoiding_existing() {
        let first = NetworkConfig::allocate_non_overlapping(&[], 0).unwrap();
        assert_eq!(first.wireguard_cidr.to_string(), "10.64.0.0/20");
        assert_eq!(first.service_cidr.to_string(), "10.64.16.0/20");
        assert_eq!(first.pod_cidr.to_string(), "10.64.128.0/17");
        assert!(first.supernet_summary().starts_with("10.64.0.0/16"));

        let second =
            NetworkConfig::allocate_non_overlapping(&first.cidrs(), 0)
                .unwrap();
        assert_eq!(second.wireguard_cidr.to_string(), "10.65.0.0/20");
        for a in first.cidrs() {
            for b in second.cidrs() {
                assert!(!cidrs_overlap(a, b));
            }
        }
    }
}
