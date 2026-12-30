use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use tracing::{info, warn};
use ucloud_core::{
    validate_wg_endpoint, DiskDevice, MaintenancePolicy, NodeCapabilities,
    NodeId, NodeRole, WireGuardPeer,
};

/// Ephemeral path passed to `wg syncconf wg0 <path>`.
///
/// Must reside inside `/etc/wireguard/` so Ubuntu's enforcing AppArmor profile
/// `/etc/apparmor.d/wg` (`file rw @{etc_rw}/wireguard/{,**}`) permits `wg` to
/// open it.
const WG_SYNCCONF_PATH: &str = "/etc/wireguard/.wg0.syncconf";

/// Firewall parameters for rendering the host's deny-by-default nftables rules.
#[derive(Debug, Clone)]
pub struct FirewallSpec {
    pub wireguard_port: u16,
    pub api_port: u16,
    pub expose_api_port: Option<u16>,
    pub expose_public_ingress: bool,
    pub allow_breakglass_ssh: bool,
    pub controller_wg_ips: Vec<Ipv4Addr>,
    pub cluster_node_wg_ips: Vec<Ipv4Addr>,
}

/// Extracts `(controller_wg_ips, cluster_node_wg_ips)` from Global Manifest
/// WireGuard peers, excluding workstation devices (`is_workstation == true`).
pub fn firewall_peer_sets(
    peers: &[WireGuardPeer],
) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
    let mut controllers = BTreeSet::new();
    let mut nodes = BTreeSet::new();
    for p in peers {
        if !p.is_workstation {
            nodes.insert(p.wireguard_ip);
            if p.is_relay {
                controllers.insert(p.wireguard_ip);
            }
        }
    }
    (
        controllers.into_iter().collect(),
        nodes.into_iter().collect(),
    )
}

/// Pluggable host OS driver trait.
///
/// Ulti-cloud owns the entire underlying host OS. Adding new Linux
/// distributions means implementing this trait.
pub trait OsDriver: Send + Sync {
    fn configure_hostname(&self, hostname: &str) -> Result<()>;
    fn configure_unattended_upgrades(
        &self,
        policy: &MaintenancePolicy,
    ) -> Result<()>;
    fn apply_firewall(&self, spec: &FirewallSpec) -> Result<()>;
    fn configure_wireguard(
        &self,
        local_ip: Ipv4Addr,
        prefix_len: u8,
        listen_port: u16,
        private_key_b64: &str,
        peers: &[WireGuardPeer],
        peer_psks: &BTreeMap<NodeId, String>,
    ) -> Result<()>;
    fn install_systemd_unit(&self, name: &str, content: &str) -> Result<()>;
    fn collect_capabilities(&self) -> NodeCapabilities;
    fn is_k3s_active(&self, role: NodeRole) -> bool;
    fn read_boot_id(&self) -> Option<String>;
    fn detect_reboot_required(&self) -> (bool, Vec<String>);
    fn trigger_reboot(&self) -> Result<()>;
}

/// Opinionated OS driver for Ubuntu 24.04 LTS.
pub struct UbuntuLtsDriver;

impl OsDriver for UbuntuLtsDriver {
    fn configure_hostname(&self, hostname: &str) -> Result<()> {
        if run_cmd("hostnamectl", &["set-hostname", hostname]).is_err() {
            std::fs::write("/etc/hostname", format!("{hostname}\n"))?;
        }
        Ok(())
    }

    fn configure_unattended_upgrades(
        &self,
        policy: &MaintenancePolicy,
    ) -> Result<()> {
        let cfg = render_unattended_upgrades_cfg(policy);
        write_file_mode(
            Path::new("/etc/apt/apt.conf.d/50ucloud-unattended-upgrades"),
            &cfg,
            0o644,
        )?;
        let auto_cfg = if policy.unattended_upgrades {
            "APT::Periodic::Update-Package-Lists \"1\";\n\
             APT::Periodic::Unattended-Upgrade \"1\";\n"
        } else {
            "APT::Periodic::Update-Package-Lists \"0\";\n\
             APT::Periodic::Unattended-Upgrade \"0\";\n"
        };
        write_file_mode(
            Path::new("/etc/apt/apt.conf.d/20auto-upgrades"),
            auto_cfg,
            0o644,
        )?;
        Ok(())
    }

    fn apply_firewall(&self, spec: &FirewallSpec) -> Result<()> {
        let rules = render_nftables_rules(spec);
        std::fs::create_dir_all("/etc/nftables.d")?;
        write_file_mode(
            Path::new("/etc/nftables.d/ucloud.nft"),
            &rules,
            0o644,
        )?;
        run_cmd("nft", &["-f", "/etc/nftables.d/ucloud.nft"])?;
        // Disable stock nftables.service so Ubuntu's `/etc/nftables.conf`
        // (`flush ruleset`) never wipes `table inet ucloud` or k3s chains on
        // reboot, and install our own pre-network persistence unit.
        let _ = run_cmd("systemctl", &["disable", "nftables"]);
        self.install_systemd_unit(
            "ucloud-nftables.service",
            &render_nftables_service_unit(),
        )?;
        Ok(())
    }

    fn configure_wireguard(
        &self,
        local_ip: Ipv4Addr,
        prefix_len: u8,
        listen_port: u16,
        private_key_b64: &str,
        peers: &[WireGuardPeer],
        peer_psks: &BTreeMap<NodeId, String>,
    ) -> Result<()> {
        std::fs::create_dir_all("/etc/wireguard")?;
        let conf = render_wg_quick_conf(
            local_ip,
            prefix_len,
            listen_port,
            private_key_b64,
            peers,
            peer_psks,
        );
        write_file_mode(Path::new("/etc/wireguard/wg0.conf"), &conf, 0o600)?;
        write_file_mode(
            Path::new("/etc/sysctl.d/99-ucloud.conf"),
            &render_sysctl_conf(),
            0o644,
        )?;
        let _ = run_cmd("sysctl", &["-w", "net.ipv4.ip_forward=1"]);

        // Reconcile wg0 idempotently without dropping active tunnels when
        // possible.
        let link_up = Command::new("ip")
            .args(["link", "show", "wg0"])
            .status()
            .is_ok_and(|s| s.success());
        if link_up {
            let stripped = render_wg_syncconf(
                local_ip,
                listen_port,
                private_key_b64,
                peers,
                peer_psks,
            );
            let tmp = Path::new(WG_SYNCCONF_PATH);
            write_file_mode(tmp, &stripped, 0o600)?;
            let res = run_cmd("wg", &["syncconf", "wg0", WG_SYNCCONF_PATH]);
            let _ = std::fs::remove_file(tmp);
            res?;
        } else {
            run_cmd("systemctl", &["enable", "--now", "wg-quick@wg0"])?;
        }
        info!(ip = %local_ip, peers = peers.len(), "reconciled wg0 mesh");
        Ok(())
    }

    fn install_systemd_unit(&self, name: &str, content: &str) -> Result<()> {
        let path = format!("/etc/systemd/system/{name}");
        write_file_mode(Path::new(&path), content, 0o644)?;
        run_cmd("systemctl", &["daemon-reload"])?;
        run_cmd("systemctl", &["enable", "--now", name])?;
        Ok(())
    }

    fn collect_capabilities(&self) -> NodeCapabilities {
        let cpu_cores = std::thread::available_parallelism()
            .map_or(1, |n| u32::try_from(n.get()).unwrap_or(1));
        let memory_bytes = read_mem_total_bytes().unwrap_or(0);
        let os_pretty_name = read_os_pretty_name()
            .unwrap_or_else(|| "Linux (unknown)".to_string());
        let kernel_version =
            read_kernel_version().unwrap_or_else(|| "unknown".to_string());
        let k3s_version = read_k3s_version();
        let etcd_version = read_etcd_version();
        let ucloud_version = Some(read_ucloud_version());
        let arch = Some(deb_arch().to_string());
        let disks = discover_disks();

        NodeCapabilities {
            cpu_cores,
            memory_bytes,
            gpu_count: 0,
            os_pretty_name,
            kernel_version,
            k3s_version,
            disks,
            gpus: Vec::new(),
            arch,
            ucloud_version,
            etcd_version,
        }
    }

    fn is_k3s_active(&self, role: NodeRole) -> bool {
        let unit = match role {
            NodeRole::Controller => "k3s",
            NodeRole::Worker => "k3s-agent",
        };
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn read_boot_id(&self) -> Option<String> {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn detect_reboot_required(&self) -> (bool, Vec<String>) {
        let required = Path::new("/var/run/reboot-required").exists();
        if !required {
            return (false, Vec::new());
        }
        let pkgs = std::fs::read_to_string("/var/run/reboot-required.pkgs")
            .map(|raw| {
                raw.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        (true, pkgs)
    }

    fn trigger_reboot(&self) -> Result<()> {
        info!(
            "reboot lease granted by Cluster 0; initiating systemctl reboot"
        );
        run_cmd("systemctl", &["reboot", "--no-block"])?;
        Ok(())
    }
}

/// Renders the `unattended-upgrades` apt configuration.
///
/// Unilateral `Automatic-Reboot` is ALWAYS disabled so nodes never reboot
/// simultaneously and break Raft quorum. `unattended-upgrades` installs
/// security updates and writes `/var/run/reboot-required`, which `clud` and
/// `ucloud-ctl` coordinate serially with drain and quorum checks.
pub fn render_unattended_upgrades_cfg(_policy: &MaintenancePolicy) -> String {
    concat!(
        "// Managed by Ulti-cloud clud. Reboots are coordinated by ucloud-ctl\n",
        "// via /var/run/reboot-required so HA quorum is never broken.\n",
        "Unattended-Upgrade::Allowed-Origins {\n",
        "    \"${distro_id}:${distro_codename}-security\";\n",
        "};\n",
        "Unattended-Upgrade::Automatic-Reboot \"false\";\n",
        "Unattended-Upgrade::Remove-Unused-Dependencies \"true\";\n",
    )
    .to_string()
}

/// Renders the persistent systemd unit that loads `/etc/nftables.d/ucloud.nft`
/// before networking comes up on every boot.
pub fn render_nftables_service_unit() -> String {
    concat!(
        "[Unit]\n",
        "Description=Ulti-cloud deny-by-default nftables firewall\n",
        "DefaultDependencies=no\n",
        "Before=network-pre.target shutdown.target\n",
        "Wants=network-pre.target\n",
        "Conflicts=shutdown.target\n\n",
        "[Service]\n",
        "Type=oneshot\n",
        "RemainAfterExit=yes\n",
        "ExecStart=/usr/sbin/nft -f /etc/nftables.d/ucloud.nft\n",
        "ExecReload=/usr/sbin/nft -f /etc/nftables.d/ucloud.nft\n\n",
        "[Install]\n",
        "WantedBy=sysinit.target multi-user.target\n",
    )
    .to_string()
}

/// Renders persistent kernel sysctls required for WireGuard + k3s routing.
pub fn render_sysctl_conf() -> String {
    concat!(
        "# Managed by Ulti-cloud clud\n",
        "net.ipv4.ip_forward = 1\n",
    )
    .to_string()
}

/// Renders a systemd drop-in ensuring `k3s` / `k3s-agent` waits for `wg0` and
/// the Ulti-cloud firewall before starting after reboot.
pub fn render_k3s_wg_dropin() -> String {
    concat!(
        "[Unit]\n",
        "After=wg-quick@wg0.service ucloud-nftables.service\n",
        "Wants=wg-quick@wg0.service ucloud-nftables.service\n",
    )
    .to_string()
}

/// Installs the `wg-quick@wg0` ordering drop-in for `k3s` or `k3s-agent`.
pub fn install_k3s_wg_dropin(service_name: &str) -> Result<()> {
    let path = format!(
        "/etc/systemd/system/{service_name}.service.d/10-ucloud-wg.conf"
    );
    write_file_mode(Path::new(&path), &render_k3s_wg_dropin(), 0o644)?;
    let _ = run_cmd("systemctl", &["daemon-reload"]);
    Ok(())
}

fn format_ipv4_set(ips: &[Ipv4Addr]) -> Option<String> {
    let uniq: BTreeSet<Ipv4Addr> = ips.iter().copied().collect();
    if uniq.is_empty() {
        return None;
    }
    let joined = uniq
        .into_iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("{{ {joined} }}"))
}

fn format_port_set(ports: &[u16]) -> String {
    let uniq: BTreeSet<u16> = ports.iter().copied().collect();
    let joined = uniq
        .into_iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{ {joined} }}")
}

/// Renders a least-privilege, deny-by-default nftables ruleset:
/// - Public/LAN NICs accept only WireGuard (+ optional external API, public
///   ingress 80/443, and rate-limited break-glass SSH).
/// - On `wg0`, `ucloud-etcd` (2479/2480) and `k3s` etcd (2379/2380) are
///   restricted strictly to controller WireGuard IPs; kubelet (10250) and
///   Flannel VXLAN (8472/udp) are restricted strictly to cluster nodes.
/// - Workstation `wg0` peers can reach only `k3s` (6443), `ucloud-ctl`,
///   internal ingress (80/443), and ping.
/// - Pods (`cni0`, `flannel.1`) can reach host DNS (53), `k3s` (6443),
///   ACME (`api_port`), ingress (80/443), and authenticated kubelet (10250,
///   enforcing `--anonymous-auth=false` + webhook RBAC so `metrics-server` and
///   in-cluster monitoring can scrape metrics), while remaining blocked from
///   host SSH, etcd, and IPv4/IPv6 cloud IMDS.
pub fn render_nftables_rules(spec: &FirewallSpec) -> String {
    let wg_general_ports = format_port_set(&[80, 443, 6443, spec.api_port]);
    let pod_tcp_ports =
        format_port_set(&[53, 80, 443, 6443, 10250, spec.api_port]);

    let ctrl_rule = match format_ipv4_set(&spec.controller_wg_ips) {
        Some(set) => format!(
            "        iifname \"wg0\" ip saddr {set} tcp dport {{ 2379, 2380, 2479, 2480 }} accept\n"
        ),
        None => String::new(),
    };
    let node_rules = match format_ipv4_set(&spec.cluster_node_wg_ips) {
        Some(set) => format!(
            "        iifname \"wg0\" ip saddr {set} udp dport 8472 accept\n\
             \x20       iifname \"wg0\" ip saddr {set} tcp dport 10250 accept\n"
        ),
        None => String::new(),
    };
    let api_rule = match spec.expose_api_port {
        Some(port) => format!("        tcp dport {port} accept\n"),
        None => String::new(),
    };
    let ingress_rule = if spec.expose_public_ingress {
        "        tcp dport { 80, 443 } accept\n"
    } else {
        ""
    };
    let ssh_rule = if spec.allow_breakglass_ssh {
        "        tcp dport 22 ct state new limit rate 15/minute burst 15 packets accept\n"
    } else {
        ""
    };

    format!(
        "table inet ucloud\n\
         delete table inet ucloud\n\
         table inet ucloud {{\n\
             chain input {{\n\
                 type filter hook input priority 0; policy drop;\n\
                 iifname \"lo\" accept\n\
                 ct state established,related accept\n\
                 icmp type echo-request limit rate 5/second accept\n\
                 icmpv6 type {{ echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert }} accept\n\
                 udp dport {wg_port} accept\n\
                 iifname \"wg0\" icmp type echo-request accept\n\
                 iifname \"wg0\" tcp dport {wg_general_ports} accept\n\
         {ctrl_rule}\
         {node_rules}\
                 iifname {{ \"cni0\", \"flannel.1\" }} udp dport 53 accept\n\
                 iifname {{ \"cni0\", \"flannel.1\" }} tcp dport {pod_tcp_ports} accept\n\
                 iifname {{ \"cni0\", \"flannel.1\" }} drop\n\
         {api_rule}\
         {ingress_rule}\
         {ssh_rule}\
             }}\n\
             chain forward {{\n\
                 type filter hook forward priority 0; policy accept;\n\
                 iifname {{ \"cni0\", \"flannel.1\" }} ip daddr 169.254.169.254 drop\n\
                 iifname {{ \"cni0\", \"flannel.1\" }} ip6 daddr fd00:ec2::254 drop\n\
             }}\n\
             chain output {{\n\
                 type filter hook output priority 0; policy accept;\n\
             }}\n\
         }}\n",
        wg_port = spec.wireguard_port,
    )
}

pub fn render_wg_quick_conf(
    local_ip: Ipv4Addr,
    prefix_len: u8,
    listen_port: u16,
    private_key_b64: &str,
    peers: &[WireGuardPeer],
    peer_psks: &BTreeMap<NodeId, String>,
) -> String {
    let mut out = format!(
        "[Interface]\n\
         Address = {local_ip}/{prefix_len}\n\
         ListenPort = {listen_port}\n\
         PrivateKey = {private_key_b64}\n\n"
    );
    append_peers(&mut out, local_ip, peers, peer_psks);
    out
}

pub fn render_wg_syncconf(
    local_ip: Ipv4Addr,
    listen_port: u16,
    private_key_b64: &str,
    peers: &[WireGuardPeer],
    peer_psks: &BTreeMap<NodeId, String>,
) -> String {
    let mut out = format!(
        "[Interface]\n\
         ListenPort = {listen_port}\n\
         PrivateKey = {private_key_b64}\n\n"
    );
    append_peers(&mut out, local_ip, peers, peer_psks);
    out
}

fn append_peers(
    out: &mut String,
    local_ip: Ipv4Addr,
    peers: &[WireGuardPeer],
    peer_psks: &BTreeMap<NodeId, String>,
) {
    for peer in peers {
        if peer.wireguard_ip == local_ip || peer.public_key.is_empty() {
            continue;
        }
        if peer.public_key.chars().any(char::is_whitespace) {
            warn!(
                node_id = %peer.node_id,
                "skipping WireGuard peer with unsafe whitespace in public_key"
            );
            continue;
        }
        out.push_str("[Peer]\n");
        let _ = writeln!(out, "PublicKey = {}", peer.public_key);
        if let Some(psk) = peer_psks.get(&peer.node_id) {
            if !psk.chars().any(char::is_whitespace) {
                let _ = writeln!(out, "PresharedKey = {psk}");
            }
        }
        let _ = writeln!(out, "AllowedIPs = {}/32", peer.wireguard_ip);
        if let Some(ep) = &peer.endpoint {
            if validate_wg_endpoint(ep).is_ok() {
                let _ = writeln!(out, "Endpoint = {ep}");
            } else {
                warn!(
                    node_id = %peer.node_id,
                    "ignoring unsafe WireGuard peer endpoint"
                );
            }
        }
        out.push_str("PersistentKeepalive = 25\n\n");
    }
}

/// Atomically writes `content` to `path` with exact Unix `mode` from creation
/// (no world-readable race window, crash-safe via fsync + rename).
pub fn write_file_mode(path: &Path, content: &str, mode: u32) -> Result<()> {
    write_bytes_mode(path, content.as_bytes(), mode)
}

/// Atomically writes raw `bytes` to `path` with exact Unix `mode` from
/// creation (crash-safe via fsync + rename).
pub fn write_bytes_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ucloud");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path =
        parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .with_context(|| {
            format!("creating temp file {}", tmp_path.display())
        })?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("writing {}", path.display()));
    }
    drop(file);
    std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {:o} {}", mode, tmp_path.display()))?;
    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming into {}", path.display()))?;
    Ok(())
}

pub fn run_cmd(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("spawning `{bin} {}`", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`{bin} {}` failed: {stderr}", args.join(" "));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn read_mem_total_bytes() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

fn read_os_pretty_name() -> Option<String> {
    let content = std::fs::read_to_string("/etc/os-release").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            return Some(rest.trim_matches('"').to_string());
        }
    }
    None
}

fn read_kernel_version() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
}

fn read_k3s_version() -> Option<String> {
    let out = Command::new("k3s").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .map(|s| s.trim().to_string())
}

pub fn deb_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "amd64",
    }
}

fn read_ucloud_version() -> String {
    if let Ok(out) = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "ucloud-node"])
        .output()
    {
        if out.status.success() {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !v.is_empty() {
                return v;
            }
        }
    }
    env!("CARGO_PKG_VERSION").to_string()
}

fn read_etcd_version() -> Option<String> {
    let out = Command::new("/usr/local/bin/etcd")
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(rest) = line.strip_prefix("etcd Version:") {
            let v = rest.trim();
            if !v.is_empty() {
                return Some(if v.starts_with('v') {
                    v.to_string()
                } else {
                    format!("v{v}")
                });
            }
        }
    }
    None
}

fn discover_disks() -> Vec<DiskDevice> {
    let Ok(output) = Command::new("lsblk")
        .args(["-b", "-d", "-n", "-o", "NAME,SIZE,ROTA,MOUNTPOINT"])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        warn!("lsblk returned non-zero while discovering disks");
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?;
            if name.starts_with("loop") || name.starts_with("sr") {
                return None;
            }
            let size_bytes = parts.next()?.parse::<u64>().ok()?;
            let rotational = parts.next()? == "1";
            let mounted = parts.next().is_some();
            Some(DiskDevice {
                path: format!("/dev/{name}"),
                size_bytes,
                rotational,
                mounted,
                media_type: None,
                model: None,
                mountpoints: Vec::new(),
                os_disk: false,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ucloud_core::NodeId;

    use super::*;

    #[test]
    fn renders_deny_by_default_nftables_and_wg_conf() {
        let rules = render_nftables_rules(&FirewallSpec {
            wireguard_port: 51820,
            api_port: 8443,
            expose_api_port: Some(8443),
            expose_public_ingress: false,
            allow_breakglass_ssh: false,
            controller_wg_ips: vec![
                Ipv4Addr::new(10, 90, 0, 1),
                Ipv4Addr::new(10, 90, 0, 2),
            ],
            cluster_node_wg_ips: vec![
                Ipv4Addr::new(10, 90, 0, 1),
                Ipv4Addr::new(10, 90, 0, 2),
                Ipv4Addr::new(10, 90, 0, 3),
            ],
        });
        assert!(rules.contains("policy drop;"));
        assert!(rules.contains("169.254.169.254 drop"));
        assert!(rules.contains("fd00:ec2::254 drop"));
        assert!(rules.contains("udp dport 51820 accept"));
        assert!(rules.contains("tcp dport 8443 accept"));
        assert!(!rules.contains("tcp dport 22"));
        assert!(!rules.contains("iifname \"wg0\" accept"));
        assert!(!rules.contains("iifname \"cni0\" accept"));
        assert!(rules.contains(
            "iifname \"wg0\" ip saddr { 10.90.0.1, 10.90.0.2 } \
             tcp dport { 2379, 2380, 2479, 2480 } accept"
        ));
        assert!(rules.contains(
            "iifname \"wg0\" ip saddr { 10.90.0.1, 10.90.0.2, 10.90.0.3 } \
             tcp dport 10250 accept"
        ));
        assert!(rules.contains("iifname { \"cni0\", \"flannel.1\" } drop"));

        let peer_id = NodeId::new();
        let ws_id = NodeId::new();
        let (ctrls, nodes) = firewall_peer_sets(&[
            WireGuardPeer {
                node_id: NodeId::new(),
                hostname: "node1".to_string(),
                public_key: "K1".to_string(),
                preshared_key_id: None,
                wireguard_ip: Ipv4Addr::new(10, 90, 0, 1),
                endpoint: None,
                is_relay: true,
                is_workstation: false,
            },
            WireGuardPeer {
                node_id: peer_id.clone(),
                hostname: "worker-1".to_string(),
                public_key: "K2".to_string(),
                preshared_key_id: None,
                wireguard_ip: Ipv4Addr::new(10, 90, 0, 2),
                endpoint: None,
                is_relay: false,
                is_workstation: false,
            },
            WireGuardPeer {
                node_id: ws_id,
                hostname: "bob-laptop".to_string(),
                public_key: "K3".to_string(),
                preshared_key_id: None,
                wireguard_ip: Ipv4Addr::new(10, 90, 0, 5),
                endpoint: None,
                is_relay: false,
                is_workstation: true,
            },
        ]);
        assert_eq!(ctrls, vec![Ipv4Addr::new(10, 90, 0, 1)]);
        assert_eq!(
            nodes,
            vec![Ipv4Addr::new(10, 90, 0, 1), Ipv4Addr::new(10, 90, 0, 2)]
        );

        let mut psks = BTreeMap::new();
        psks.insert(peer_id.clone(), "PQPSK_TEST_BASE64".to_string());
        let wg = render_wg_quick_conf(
            Ipv4Addr::new(10, 90, 0, 1),
            16,
            51820,
            "PRIVKEY",
            &[WireGuardPeer {
                node_id: peer_id,
                hostname: "worker-1".to_string(),
                public_key: "PUBKEY".to_string(),
                preshared_key_id: None,
                wireguard_ip: Ipv4Addr::new(10, 90, 0, 2),
                endpoint: Some("192.168.77.11:51820".to_string()),
                is_relay: false,
                is_workstation: false,
            }],
            &psks,
        );
        assert!(wg.contains("Address = 10.90.0.1/16"));
        assert!(wg.contains("PresharedKey = PQPSK_TEST_BASE64"));
        assert!(wg.contains("AllowedIPs = 10.90.0.2/32"));
    }

    #[test]
    fn host_os_configs_persist_across_reboot_and_disable_unilateral_reboots() {
        let policy = MaintenancePolicy {
            auto_reboot: true,
            ..MaintenancePolicy::default()
        };
        let apt_cfg = render_unattended_upgrades_cfg(&policy);
        assert!(apt_cfg.contains("Automatic-Reboot \"false\""));
        assert!(!apt_cfg.contains("Automatic-Reboot \"true\""));

        let nft_unit = render_nftables_service_unit();
        assert!(nft_unit.contains("Before=network-pre.target"));
        assert!(nft_unit.contains("/etc/nftables.d/ucloud.nft"));

        let sysctl = render_sysctl_conf();
        assert!(sysctl.contains("net.ipv4.ip_forward = 1"));

        let dropin = render_k3s_wg_dropin();
        assert!(dropin.contains("After=wg-quick@wg0.service"));
        assert!(dropin.contains("Wants=wg-quick@wg0.service"));
    }

    #[test]
    fn wg_renderer_strips_newline_injected_peer_endpoint() {
        let peer_id = NodeId::new();
        let wg = render_wg_quick_conf(
            Ipv4Addr::new(10, 90, 0, 1),
            16,
            51820,
            "PRIVKEY",
            &[WireGuardPeer {
                node_id: peer_id,
                hostname: "evil-worker".to_string(),
                public_key: "PUBKEY".to_string(),
                preshared_key_id: None,
                wireguard_ip: Ipv4Addr::new(10, 90, 0, 9),
                endpoint: Some("192.168.77.11:51820\nPostUp = id".to_string()),
                is_relay: false,
                is_workstation: false,
            }],
            &BTreeMap::new(),
        );
        assert!(!wg.contains("PostUp"));
        assert!(!wg.contains("Endpoint ="));
    }

    #[test]
    fn wg_syncconf_path_is_allowed_by_ubuntu_apparmor_profile() {
        assert!(
            WG_SYNCCONF_PATH.starts_with("/etc/wireguard/"),
            "wg syncconf path `{WG_SYNCCONF_PATH}` is outside /etc/wireguard/ \
             and will be denied by Ubuntu /etc/apparmor.d/wg"
        );
    }

    #[test]
    fn pod_firewall_allows_authenticated_kubelet_metrics_scrape() {
        let rules = render_nftables_rules(&FirewallSpec {
            wireguard_port: 51820,
            api_port: 8443,
            expose_api_port: None,
            expose_public_ingress: false,
            allow_breakglass_ssh: false,
            controller_wg_ips: vec![Ipv4Addr::new(10, 90, 0, 1)],
            cluster_node_wg_ips: vec![Ipv4Addr::new(10, 90, 0, 1)],
        });
        let pod_tcp_line = rules
            .lines()
            .find(|l| {
                l.contains("iifname { \"cni0\", \"flannel.1\" } tcp dport")
            })
            .expect("missing pod TCP allowlist rule");
        assert!(
            pod_tcp_line.contains("10250"),
            "pods (e.g. kube-system/metrics-server) must be able to reach authenticated \
             kubelet on TCP 10250; got: {pod_tcp_line}"
        );
        // Host SSH and etcd ports must remain blocked from pods.
        for blocked in ["22", "2379", "2380", "2479", "2480"] {
            assert!(
                !pod_tcp_line.contains(blocked),
                "port {blocked} must remain blocked from pods: {pod_tcp_line}"
            );
        }
        // Workstations on wg0 must still NOT have general access to kubelet 10250.
        let wg_general_line = rules
            .lines()
            .find(|l| l.contains("iifname \"wg0\" tcp dport"))
            .expect("missing wg0 general TCP allowlist rule");
        assert!(
            !wg_general_line.contains("10250"),
            "workstations on wg0 must not have general access to kubelet 10250: {wg_general_line}"
        );
    }
}
