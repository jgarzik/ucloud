use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use tracing::{info, warn};
use ucloud_core::{
    compute_storage_reserve_bytes, validate_wg_endpoint, DiskDevice,
    DiskMediaType, GpuDevice, GpuVendor, MaintenancePolicy, NodeCapabilities,
    NodeId, NodeRole, RootFilesystemStats, WireGuardPeer,
};

use crate::sharing::{discover_contribution, Contribution};

/// Default data directory on the node root filesystem used by Longhorn V1.
pub const UCLOUD_STORAGE_DATA_PATH: &str = "/var/lib/ucloud/storage";

/// Ephemeral path passed to `wg syncconf wg0 <path>`.
///
/// Must reside inside `/etc/wireguard/` so Ubuntu's enforcing AppArmor profile
/// `/etc/apparmor.d/wg` (`file rw @{etc_rw}/wireguard/{,**}`) permits `wg` to
/// open it.
const WG_SYNCCONF_PATH: &str = "/etc/wireguard/.wg0.syncconf";

/// Saved firewall ruleset that `ucloud-nftables.service` loads at boot.
const NFT_RULES_PATH: &str = "/etc/nftables.d/ucloud.nft";

/// Bridge that the `k3s` CNI creates for local pods.
const CNI_BRIDGE: &str = "cni0";

/// `multipathd` drop-in that keeps it away from Longhorn volumes.
const MULTIPATH_DROPIN_PATH: &str =
    "/etc/multipath/conf.d/ucloud-longhorn.conf";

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
    fn reconcile_k3s_reservations(&self, role: NodeRole) -> Result<bool>;
    fn ensure_storage_host_prereqs(&self) -> Result<()>;
    fn collect_capabilities(&self) -> NodeCapabilities;
    /// Makes further filesystems ready to take volumes, and reports them. Only
    /// for nodes that were added with `--storage`.
    fn prepare_contribution(&self, disks: &[DiskDevice]) -> Contribution;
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
        install_nft_rules(
            Path::new(NFT_RULES_PATH),
            &render_nftables_rules(spec),
            load_nft_rules,
        )?;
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

    fn reconcile_k3s_reservations(&self, role: NodeRole) -> Result<bool> {
        const RESTART_MARKER: &str =
            "/etc/rancher/k3s/config.yaml.d/.ucloud-reservations-restart-pending";
        let marker = Path::new(RESTART_MARKER);
        let mut changed = crate::bootstrap::ensure_k3s_reservations_config()?;
        if role == NodeRole::Controller {
            changed |= crate::bootstrap::ensure_k3s_server_tls_config()?;
        }
        let restart_owed = changed || marker.exists();
        if restart_owed && self.is_k3s_active(role) {
            let _ = std::fs::write(marker, b"pending\n");
            let k3s_unit = match role {
                NodeRole::Controller => "k3s",
                NodeRole::Worker => "k3s-agent",
            };
            run_cmd("systemctl", &["restart", k3s_unit]).with_context(
                || {
                    format!(
                        "restarting {k3s_unit} after applying k3s reservations \
                         drop-in"
                    )
                },
            )?;
            let _ = std::fs::remove_file(marker);
            info!(
                unit = k3s_unit,
                "applied k3s reservations drop-in and restarted service"
            );
            return Ok(true);
        }
        if !restart_owed {
            let _ = std::fs::remove_file(marker);
        }
        Ok(changed)
    }

    fn ensure_storage_host_prereqs(&self) -> Result<()> {
        std::fs::create_dir_all(UCLOUD_STORAGE_DATA_PATH)
            .with_context(|| format!("creating {UCLOUD_STORAGE_DATA_PATH}"))?;
        let has_iscsid = Path::new("/sbin/iscsid").exists()
            || Path::new("/usr/sbin/iscsid").exists();
        let has_nfs = Path::new("/sbin/mount.nfs").exists()
            || Path::new("/usr/sbin/mount.nfs").exists();
        if !has_iscsid || !has_nfs {
            info!(
                has_iscsid,
                has_nfs,
                "installing Longhorn host prerequisites (open-iscsi, nfs-common)"
            );
            let _ = run_cmd_with_timeout(
                "apt-get",
                &["-o", "DPkg::Lock::Timeout=180", "update", "-qq"],
                std::time::Duration::from_secs(120),
            );
            run_cmd_with_env_timeout(
                "apt-get",
                &[
                    "-o",
                    "DPkg::Lock::Timeout=180",
                    "install",
                    "-y",
                    "-qq",
                    "open-iscsi",
                    "nfs-common",
                ],
                &[("DEBIAN_FRONTEND", "noninteractive")],
                std::time::Duration::from_secs(240),
            )
            .context("installing open-iscsi and nfs-common")?;
        }
        if !Path::new("/sys/module/iscsi_tcp").exists() {
            run_cmd("modprobe", &["iscsi_tcp"])
                .context("loading iscsi_tcp kernel module")?;
        }
        run_cmd("systemctl", &["enable", "--now", "iscsid"])
            .context("enabling and starting iscsid")?;
        exclude_longhorn_from_multipath()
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
        let storage_probe_path =
            nearest_existing_path(Path::new(UCLOUD_STORAGE_DATA_PATH));
        let root_media =
            resolve_storage_media_for_path(&disks, &storage_probe_path);
        let root_fs = discover_storage_fs(&storage_probe_path, root_media);
        let gpus = discover_gpus();
        let gpu_count = u32::try_from(gpus.len()).unwrap_or(u32::MAX);

        NodeCapabilities {
            cpu_cores,
            memory_bytes,
            gpu_count,
            os_pretty_name,
            kernel_version,
            k3s_version,
            disks,
            gpus,
            arch,
            ucloud_version,
            etcd_version,
            root_fs,
            data_filesystems: Vec::new(),
            unused_devices: Vec::new(),
        }
    }

    fn prepare_contribution(&self, disks: &[DiskDevice]) -> Contribution {
        last_known_contribution(disks)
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

/// Loads `rules` into the kernel, then saves them as the boot ruleset.
///
/// A ruleset the kernel rejects never replaces the saved one, because a node
/// that boots with a broken file has no firewall at all.
///
/// The rules reach `load` directly, not through a shared temporary file,
/// because `clud join` and the `clud` service may both do this at once.
fn install_nft_rules(
    saved: &Path,
    rules: &str,
    load: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    load(rules)?;
    write_file_mode(saved, rules, 0o644)
}

/// Loads `rules` into the kernel as one transaction.
fn load_nft_rules(rules: &str) -> Result<()> {
    let mut nft = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning `nft -f -`")?;
    // Dropping stdin after the write is what tells `nft` the input is complete.
    let written = nft
        .stdin
        .take()
        .context("opening stdin of `nft -f -`")?
        .write_all(rules.as_bytes());
    let out = nft.wait_with_output().context("waiting for `nft -f -`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`nft -f -` rejected the firewall rules: {stderr}");
    }
    written.context("writing rules to `nft -f -`")
}

/// Lists bridges under `sys_class_net` other than the pod bridge, sorted.
pub fn foreign_bridges(sys_class_net: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(sys_class_net) else {
        return Vec::new();
    };
    let mut bridges: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.path().join("bridge").is_dir())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name != CNI_BRIDGE)
        .collect();
    bridges.sort();
    bridges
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

/// Renders the `multipathd` blacklist for Longhorn volumes.
///
/// `multipathd` can claim a Longhorn volume's iSCSI disk and make its mount
/// fail as busy. Matching Longhorn's SCSI identity instead of the `^sd` names
/// Longhorn suggests leaves real SATA, SAS, and SAN disks under `multipathd`.
///
/// See <https://longhorn.io/kb/troubleshooting-volume-with-multipath/>.
pub fn render_multipath_blacklist() -> String {
    concat!(
        "# Managed by Ulti-cloud clud\n",
        "blacklist {\n",
        "    device {\n",
        "        vendor \"^IET\"\n",
        "        product \"^VIRTUAL-DISK\"\n",
        "    }\n",
        "}\n",
    )
    .to_string()
}

/// Installs the Longhorn blacklist and has a running `multipathd` load it.
///
/// Reloads even when the file is unchanged, so an earlier failed reload is
/// repaired on retry.
fn exclude_longhorn_from_multipath() -> Result<()> {
    write_file_mode(
        Path::new(MULTIPATH_DROPIN_PATH),
        &render_multipath_blacklist(),
        0o644,
    )?;
    let multipathd_active = Command::new("systemctl")
        .args(["is-active", "--quiet", "multipathd"])
        .status()
        .is_ok_and(|s| s.success());
    if multipathd_active {
        run_cmd("systemctl", &["reload", "multipathd"])
            .context("reloading multipathd with the Longhorn blacklist")?;
    }
    Ok(())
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

/// The ports of cluster nodes that pods may reach.
fn pod_tcp_ports(spec: &FirewallSpec) -> String {
    format_port_set(&[53, 80, 443, 6443, 10250, spec.api_port])
}

/// Renders a least-privilege, deny-by-default nftables ruleset:
/// - Public/LAN NICs accept only WireGuard (+ optional external API, public
///   ingress 80/443, and rate-limited break-glass SSH).
/// - On `wg0`, `ucloud-etcd` (2479/2480) and `k3s` etcd (2379/2380) are
///   restricted strictly to controller WireGuard IPs; kubelet (10250) and
///   Flannel VXLAN (8472/udp) are restricted strictly to cluster nodes.
/// - On the host itself, workstation `wg0` peers can reach only `k3s` (6443),
///   `ucloud-ctl`, internal ingress (80/443), and ping.
/// - Pods (`cni0`, `flannel.1`) can reach host DNS (53), `k3s` (6443),
///   ACME (`api_port`), ingress (80/443), and authenticated kubelet (10250,
///   enforcing `--anonymous-auth=false` + webhook RBAC so `metrics-server` and
///   in-cluster monitoring can scrape metrics), while remaining blocked from
///   host SSH, etcd, and IPv4/IPv6 cloud IMDS.
/// - Nothing arriving on a public/LAN NIC is forwarded, except public ingress
///   when enabled (see [`render_forwarding_chains`]).
pub fn render_nftables_rules(spec: &FirewallSpec) -> String {
    let wg_general_ports = format_port_set(&[80, 443, 6443, spec.api_port]);
    let pod_tcp_ports = pod_tcp_ports(spec);

    let ctrl_rule = match format_ipv4_set(&spec.controller_wg_ips) {
        Some(set) => format!(
            "        iifname \"wg0\" ip saddr {set} tcp dport {{ 2379, 2380, 2479, 2480 }} accept\n"
        ),
        None => String::new(),
    };
    let node_rules = match format_ipv4_set(&spec.cluster_node_wg_ips) {
        Some(set) => format!(
            "        iifname \"wg0\" ip saddr {set} udp dport 8472 accept\n\
             \x20       iifname \"wg0\" ip saddr {set} tcp dport 10250 accept\n\
             \x20       iifname \"wg0\" ip saddr {set} tcp dport {{ 9500-9502, 10000-32767 }} accept\n"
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
         {forwarding_chains}\
             chain output {{\n\
                 type filter hook output priority 0; policy accept;\n\
             }}\n\
         }}\n",
        wg_port = spec.wireguard_port,
        forwarding_chains = render_forwarding_chains(spec),
    )
}

/// Renders the chains that stop a node from forwarding outside traffic.
///
/// `k3s` rewrites `NodePort` and `LoadBalancer` traffic to pod addresses before
/// the input chain runs, so only the forward chain can keep those ports
/// private. Forwarding starts only from cluster interfaces.
///
/// Only the reply direction of an established connection is accepted as such.
/// Inbound packets must pass the current rules every time, so tightening the
/// policy also cuts connections that were opened under the old one.
///
/// Workstations may reach pods, but not the Longhorn ports that its network
/// policy opens to nodes: `k3s` rewrites a workstation's source address to a
/// node's, so that policy cannot tell them apart. Nodes reach pods through
/// `flannel.1`, never directly through `wg0`.
///
/// The prerouting chain runs before that rewrite. It drops outside packets not
/// addressed to this node, so a LAN neighbor cannot route to pod or service
/// IPs, even on a port that public ingress opens.
///
/// A pod's packet to another node leaves with the address of this node, which
/// the other one trusts with etcd, Longhorn and VXLAN. So pods are limited here
/// to the ports that they may reach on their own node. Pods reach each other
/// through `cni0` and `flannel.1`, where this does not apply.
fn render_forwarding_chains(spec: &FirewallSpec) -> String {
    let pods_to_nodes = match format_ipv4_set(&spec.cluster_node_wg_ips) {
        Some(nodes) => {
            let from_pods = format!(
                "        iifname {{ \"cni0\", \"flannel.1\" }} \
                 oifname \"wg0\" ip daddr {nodes}"
            );
            let ports = pod_tcp_ports(spec);
            format!(
                "{from_pods} tcp dport {ports} accept\n\
                 {from_pods} icmp type echo-request accept\n\
                 {from_pods} drop\n"
            )
        }
        None => String::new(),
    };
    let ingress_rule = if spec.expose_public_ingress {
        "        meta l4proto tcp ct status dnat ct original proto-dst { 80, 443 } accept\n"
    } else {
        ""
    };
    format!(
        "    chain prerouting {{\n\
         \x20       type filter hook prerouting priority raw; policy accept;\n\
         \x20       iifname != {{ \"lo\", \"wg0\", \"cni0\", \"flannel.1\" }} fib daddr type unicast drop\n\
         \x20   }}\n\
         \x20   chain forward {{\n\
         \x20       type filter hook forward priority 0; policy drop;\n\
         \x20       iifname {{ \"cni0\", \"flannel.1\" }} ip daddr 169.254.169.254 drop\n\
         \x20       iifname {{ \"cni0\", \"flannel.1\" }} ip6 daddr fd00:ec2::254 drop\n\
         \x20       iifname \"wg0\" tcp dport {{ 2049, 9501, 9502 }} drop\n\
         \x20       ct state related accept\n\
         \x20       ct state established ct direction reply accept\n\
         {pods_to_nodes}\
         \x20       iifname {{ \"wg0\", \"cni0\", \"flannel.1\" }} accept\n\
         {ingress_rule}\
         \x20   }}\n"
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

#[derive(Debug, Deserialize)]
struct LsblkOutput {
    #[serde(default)]
    blockdevices: Vec<LsblkEntry>,
}

#[derive(Debug, Deserialize)]
struct LsblkEntry {
    name: String,
    #[serde(default)]
    size: Option<serde_json::Value>,
    #[serde(default)]
    rota: Option<serde_json::Value>,
    #[serde(default)]
    ro: Option<serde_json::Value>,
    #[serde(default, rename = "type")]
    dev_type: Option<String>,
    #[serde(default)]
    tran: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    fstype: Option<String>,
    #[serde(default)]
    pttype: Option<String>,
    #[serde(default)]
    mountpoint: Option<String>,
    #[serde(default)]
    mountpoints: Option<Vec<Option<String>>>,
    #[serde(default)]
    children: Vec<LsblkEntry>,
}

/// What the disks contribute. If they cannot be listed right now, the last
/// answer is repeated, so that pools do not shrink for a moment.
fn last_known_contribution(disks: &[DiskDevice]) -> Contribution {
    static LAST: std::sync::Mutex<Option<Contribution>> =
        std::sync::Mutex::new(None);
    let mut last = LAST.lock().expect("no thread panics holding this lock");
    match discover_contribution(disks) {
        Ok(found) => *last = Some(found),
        Err(err) => {
            warn!(error = %format!("{err:#}"), "cannot analyze the disks");
        }
    }
    last.clone().unwrap_or_default()
}

/// Returns `path` if it exists, otherwise walks up ancestors until an existing
/// directory (ultimately `/`) is found.
pub fn nearest_existing_path(path: &Path) -> std::path::PathBuf {
    let mut cur = path;
    while !cur.exists() {
        let Some(parent) = cur.parent() else {
            return std::path::PathBuf::from("/");
        };
        cur = parent;
    }
    cur.to_path_buf()
}

/// Resolves the storage media type backing `storage_path` by choosing the disk
/// whose mountpoint is the longest path prefix of `storage_path` (so separate
/// `/var` or `/var/lib/ucloud` mounts classify by their own backing media
/// instead of `/`).
pub fn resolve_storage_media_for_path(
    disks: &[DiskDevice],
    storage_path: &Path,
) -> Option<DiskMediaType> {
    let target = storage_path.to_str().unwrap_or("/");
    let mut best: Option<(usize, DiskMediaType)> = None;
    for disk in disks {
        for mp in &disk.mountpoints {
            let matches = mp == "/"
                || target == mp
                || target
                    .strip_prefix(mp.as_str())
                    .is_some_and(|rest| rest.starts_with('/'));
            if matches && best.is_none_or(|(len, _)| mp.len() > len) {
                best = Some((mp.len(), disk.effective_media_type()));
            }
        }
    }
    best.map(|(_, m)| m).or_else(|| {
        disks
            .iter()
            .find(|d| d.os_disk)
            .or_else(|| disks.first())
            .map(DiskDevice::effective_media_type)
    })
}

/// Probes filesystem statistics on `probe_path` (Longhorn's storage path or its
/// nearest existing ancestor) via `stat -f -c '%S %b %f %a' <path>`.
pub fn discover_storage_fs(
    probe_path: &Path,
    media_type: Option<DiskMediaType>,
) -> Option<RootFilesystemStats> {
    let path_str = probe_path.to_str().unwrap_or("/");
    let raw = run_cmd_with_timeout(
        "stat",
        &["-f", "-c", "%S %b %f %a", path_str],
        std::time::Duration::from_secs(5),
    )?;
    let mut stats = parse_stat_fs_output(&raw, media_type)?;
    stats.mountpoint = path_str.to_string();
    Some(stats)
}

/// Parses `stat -f -c '%S %b %f %a' /` output into [`RootFilesystemStats`].
///
/// Note: GNU `stat` prints a negative signed integer for `%a` (`f_bavail`)
/// when an ext4 filesystem fills past the 5% root-reserved threshold; clamp
/// negative block counts to `0` so full disks report `0` available bytes
/// rather than failing to parse.
pub fn parse_stat_fs_output(
    raw: &str,
    media_type: Option<DiskMediaType>,
) -> Option<RootFilesystemStats> {
    let mut parts = raw.split_whitespace();
    let block_size: u64 = parts.next()?.parse().ok()?;
    let total_blocks: u64 = parts.next()?.parse().ok()?;
    let free_blocks_signed: i64 = parts.next()?.parse().ok()?;
    let avail_blocks_signed: i64 = parts.next()?.parse().ok()?;
    if block_size == 0 || total_blocks == 0 {
        return None;
    }
    let free_blocks = u64::try_from(free_blocks_signed.max(0)).unwrap_or(0);
    let avail_blocks = u64::try_from(avail_blocks_signed.max(0)).unwrap_or(0);
    let total_bytes = block_size.saturating_mul(total_blocks);
    let used_bytes =
        block_size.saturating_mul(total_blocks.saturating_sub(free_blocks));
    let available_bytes = block_size.saturating_mul(avail_blocks);
    let reserved_bytes = compute_storage_reserve_bytes(total_bytes);
    Some(RootFilesystemStats {
        mountpoint: "/".to_string(),
        total_bytes,
        used_bytes,
        available_bytes,
        reserved_bytes,
        media_type,
    })
}

fn json_val_to_u64(v: Option<&serde_json::Value>) -> Option<u64> {
    match v? {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn json_val_to_bool(v: Option<&serde_json::Value>) -> bool {
    match v {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) != 0,
        Some(serde_json::Value::String(s)) => {
            matches!(s.trim(), "1" | "true" | "TRUE")
        }
        _ => false,
    }
}

fn collect_mountpoints_recursive(
    entry: &LsblkEntry,
    out: &mut BTreeSet<String>,
) {
    if let Some(mp) = &entry.mountpoint {
        let trimmed = mp.trim();
        if !trimmed.is_empty() {
            out.insert(trimmed.to_string());
        }
    }
    if let Some(mps) = &entry.mountpoints {
        for mp in mps.iter().flatten() {
            let trimmed = mp.trim();
            if !trimmed.is_empty() {
                out.insert(trimmed.to_string());
            }
        }
    }
    for child in &entry.children {
        collect_mountpoints_recursive(child, out);
    }
}

fn is_os_mountpoint(mp: &str) -> bool {
    matches!(
        mp,
        "/" | "/boot"
            | "/boot/efi"
            | "/usr"
            | "/var"
            | "/var/lib/ucloud"
            | "/var/lib/rancher"
            | "[SWAP]"
    )
}

fn has_signatures_or_children(entry: &LsblkEntry) -> bool {
    if !entry.children.is_empty() {
        return true;
    }
    if entry
        .fstype
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    if entry
        .pttype
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    false
}

fn sysfs_block_has_holders(name: &str) -> bool {
    let holders = Path::new("/sys/block").join(name).join("holders");
    std::fs::read_dir(holders).is_ok_and(|mut it| it.next().is_some())
}

#[cfg(test)]
fn parse_lsblk_json(raw: &str) -> Result<Vec<DiskDevice>> {
    parse_lsblk_json_with_holders(raw, false)
}

fn parse_lsblk_json_with_holders(
    raw: &str,
    check_sysfs_holders: bool,
) -> Result<Vec<DiskDevice>> {
    let parsed: LsblkOutput =
        serde_json::from_str(raw).context("parsing lsblk JSON output")?;
    let mut disks = Vec::new();
    for entry in &parsed.blockdevices {
        if entry.dev_type.as_deref() != Some("disk") {
            continue;
        }
        // Skip read-only block devices (e.g. VirtIO cloud-init `cidata` /
        // OpenStack `config-2` seed ISOs exposed as `type="disk", ro=true`).
        if json_val_to_bool(entry.ro.as_ref()) {
            continue;
        }
        if entry.name.starts_with("loop")
            || entry.name.starts_with("sr")
            || entry.name.starts_with("zram")
            || entry.name.starts_with("ram")
            || entry.name.starts_with("fd")
        {
            continue;
        }
        let Some(size_bytes) = json_val_to_u64(entry.size.as_ref()) else {
            continue;
        };
        if size_bytes == 0 {
            continue;
        }
        let rotational = json_val_to_bool(entry.rota.as_ref());
        let tran = entry
            .tran
            .as_deref()
            .map(str::trim)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let model = entry
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        // Skip virtual iSCSI block devices (e.g. attached Longhorn volumes
        // appearing as `tran="iscsi"` or `IET VIRTUAL-DISK`) so cluster
        // volumes are never counted as physical hardware disks or unclaimed
        // raw drives.
        if tran == "iscsi"
            || model.as_deref().is_some_and(|m| {
                m.to_ascii_lowercase().contains("virtual-disk")
            })
        {
            continue;
        }
        let media_type = if tran == "nvme" || entry.name.starts_with("nvme") {
            DiskMediaType::Nvme
        } else if rotational {
            DiskMediaType::Hdd
        } else {
            DiskMediaType::Ssd
        };
        let mut mp_set = BTreeSet::new();
        collect_mountpoints_recursive(entry, &mut mp_set);
        let mountpoints: Vec<String> = mp_set.into_iter().collect();
        let mounted = !mountpoints.is_empty();
        let os_disk = mountpoints.iter().any(|m| is_os_mountpoint(m));
        let has_data = mounted
            || has_signatures_or_children(entry)
            || (check_sysfs_holders && sysfs_block_has_holders(&entry.name));
        disks.push(DiskDevice {
            path: format!("/dev/{}", entry.name),
            size_bytes,
            rotational,
            mounted,
            media_type: Some(media_type),
            model,
            mountpoints,
            os_disk,
            has_data,
        });
    }
    disks.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(disks)
}

fn discover_disks() -> Vec<DiskDevice> {
    static LAST_GOOD_DISKS: std::sync::OnceLock<
        std::sync::Mutex<Vec<DiskDevice>>,
    > = std::sync::OnceLock::new();
    let cols_modern =
        "NAME,SIZE,ROTA,RO,TYPE,TRAN,MODEL,FSTYPE,PTTYPE,MOUNTPOINTS";
    let cols_legacy =
        "NAME,SIZE,ROTA,RO,TYPE,TRAN,MODEL,FSTYPE,PTTYPE,MOUNTPOINT";
    let timeout = std::time::Duration::from_secs(5);
    let output = run_cmd_with_timeout(
        "lsblk",
        &["-J", "-b", "-o", cols_modern],
        timeout,
    )
    .or_else(|| {
        run_cmd_with_timeout(
            "lsblk",
            &["-J", "-b", "-o", cols_legacy],
            timeout,
        )
    });
    let cache =
        LAST_GOOD_DISKS.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let Some(stdout) = output else {
        warn!(
            "lsblk -J failed or timed out while discovering disks; preserving \
             last known disk list"
        );
        return cache.lock().map(|g| g.clone()).unwrap_or_default();
    };
    match parse_lsblk_json_with_holders(&stdout, true) {
        Ok(disks) => {
            if !disks.is_empty() {
                if let Ok(mut g) = cache.lock() {
                    (*g).clone_from(&disks);
                }
            }
            disks
        }
        Err(err) => {
            warn!(error = %err, "failed to parse lsblk JSON");
            cache.lock().map(|g| g.clone()).unwrap_or_default()
        }
    }
}

/// Discovers discrete and integrated compute GPUs from Linux PCI sysfs,
/// excluding BMC and virtual display adapters (ASPEED, Matrox, QXL, Bochs,
/// VMware, VirtualBox, Hyper-V, VirtIO).
pub fn discover_gpus_from_sysfs(
    pci_root: &Path,
    dev_root: &Path,
    probe_host_tools: bool,
) -> Vec<GpuDevice> {
    let Ok(entries) = std::fs::read_dir(pci_root) else {
        return Vec::new();
    };
    let nvidia_meta = if probe_host_tools {
        query_nvidia_smi_metadata()
    } else {
        BTreeMap::new()
    };
    let mut dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    dirs.sort();

    let mut gpus = Vec::new();
    for dev_dir in dirs {
        let Some(pci_address) = dev_dir
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
        else {
            continue;
        };
        let Some(class_hex) = read_trimmed_lower(&dev_dir.join("class"))
        else {
            continue;
        };
        let Some(vendor_id) = read_trimmed_lower(&dev_dir.join("vendor"))
        else {
            continue;
        };
        if is_bmc_or_virtual_gpu_vendor(&vendor_id) {
            continue;
        }
        let is_display_class = class_hex.starts_with("0x0300")
            || class_hex.starts_with("0x0302")
            || class_hex.starts_with("0x0380");
        // AMD Instinct MI300-series accelerators report PCI class 0x1200
        // (processing accelerator); accept 0x1200 for known GPU vendors (#14).
        let is_known_gpu_vendor =
            matches!(vendor_id.as_str(), "0x1002" | "0x10de" | "0x8086");
        let is_gpu_accel =
            class_hex.starts_with("0x1200") && is_known_gpu_vendor;
        if !is_display_class && !is_gpu_accel {
            continue;
        }
        let device_id = read_trimmed_lower(&dev_dir.join("device"))
            .unwrap_or_else(|| "0x0000".to_string());
        let vendor = match vendor_id.as_str() {
            "0x1002" => GpuVendor::Amd,
            "0x10de" => GpuVendor::Nvidia,
            "0x8086" => GpuVendor::Intel,
            _ => GpuVendor::Other,
        };
        let driver =
            std::fs::read_link(dev_dir.join("driver"))
                .ok()
                .and_then(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(ToString::to_string)
                });

        let nv = nvidia_meta.get(&pci_address.to_ascii_lowercase());
        let vram_bytes = read_u64_file(&dev_dir.join("mem_info_vram_total"))
            .or_else(|| nv.and_then(|m| m.1));
        let model = nv
            .map(|m| m.0.clone())
            .or_else(|| {
                if probe_host_tools {
                    query_lspci_model(&pci_address)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| {
                format!("{vendor} PCI {vendor_id}:{device_id}")
            });
        let compute_ready = match vendor {
            GpuVendor::Amd => {
                dev_root.join("kfd").exists()
                    && driver.as_deref() == Some("amdgpu")
            }
            GpuVendor::Nvidia => {
                dev_root.join("nvidiactl").exists()
                    || driver.as_deref() == Some("nvidia")
            }
            GpuVendor::Intel => {
                dev_root.join("dri").exists()
                    && matches!(driver.as_deref(), Some("i915" | "xe"))
            }
            GpuVendor::Other => driver.is_some(),
        };

        gpus.push(GpuDevice {
            vendor,
            model,
            pci_address,
            vendor_id,
            device_id,
            vram_bytes,
            driver,
            compute_ready,
        });
    }
    gpus
}

fn discover_gpus() -> Vec<GpuDevice> {
    const GPU_CACHE_TTL: std::time::Duration =
        std::time::Duration::from_secs(300);
    static GPU_CACHE: std::sync::OnceLock<
        std::sync::Mutex<(std::time::Instant, Vec<GpuDevice>)>,
    > = std::sync::OnceLock::new();

    if let Some(cache) = GPU_CACHE.get() {
        if let Ok(guard) = cache.lock() {
            if guard.0.elapsed() < GPU_CACHE_TTL {
                return guard.1.clone();
            }
        }
    }
    let fresh = discover_gpus_from_sysfs(
        Path::new("/sys/bus/pci/devices"),
        Path::new("/dev"),
        true,
    );
    let now = std::time::Instant::now();
    if let Some(cache) = GPU_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            *guard = (now, fresh.clone());
        }
    } else {
        let _ = GPU_CACHE.set(std::sync::Mutex::new((now, fresh.clone())));
    }
    fresh
}

/// Runs a command with custom environment variables and a hard wall-clock
/// timeout, killing and reaping the child process if it stalls.
fn run_cmd_with_env_timeout(
    bin: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    timeout: std::time::Duration,
) -> Result<String> {
    use std::io::Read as _;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child =
        cmd.spawn().with_context(|| format!("spawning `{bin}`"))?;
    let mut stdout_pipe =
        child.stdout.take().context("capturing child stdout pipe")?;
    let mut stderr_pipe =
        child.stderr.take().context("capturing child stderr pipe")?;
    let out_reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout_pipe.read_to_string(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stderr_pipe.read_to_string(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = out_reader.join().unwrap_or_default();
                let stderr = err_reader.join().unwrap_or_default();
                if status.success() {
                    return Ok(stdout);
                }
                bail!("`{bin}` exited with {}: {}", status, stderr.trim());
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Detach reader threads on timeout so grandchildren still
                    // holding stdout/stderr pipes (e.g. a hung dpkg script)
                    // cannot stall `clud` forever.
                    drop(out_reader);
                    drop(err_reader);
                    bail!("`{bin}` timed out after {}s", timeout.as_secs());
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(out_reader);
                drop(err_reader);
                return Err(err.into());
            }
        }
    }
}

/// Runs a host probe command with a hard wall-clock timeout, killing and
/// reaping the child process if it stalls (e.g. a hung `nvidia-smi` when a
/// GPU falls off the PCIe bus) so `clud` heartbeats never wedge (#6).
pub fn run_cmd_with_timeout(
    bin: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Option<String> {
    use std::io::Read as _;

    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout_pipe = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout_pipe.read_to_string(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let text = reader.join().unwrap_or_default();
                return status.success().then_some(text);
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    warn!(
                        bin,
                        timeout_ms = timeout.as_millis(),
                        "host probe timed out; killing child process"
                    );
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(reader);
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(reader);
                return None;
            }
        }
    }
}

fn is_bmc_or_virtual_gpu_vendor(vendor_id: &str) -> bool {
    matches!(
        vendor_id,
        "0x1a03" // ASPEED BMC
            | "0x102b" // Matrox BMC
            | "0x1013" // Cirrus Logic
            | "0x1234" // QEMU / Bochs VGA
            | "0x1b36" // Red Hat QXL
            | "0x15ad" // VMware SVGA
            | "0x80ee" // VirtualBox
            | "0x1414" // Microsoft Hyper-V
            | "0x1af4" // VirtIO GPU
    )
}

fn read_trimmed_lower(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn read_u64_file(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

fn query_lspci_model(pci_address: &str) -> Option<String> {
    let line = run_cmd_with_timeout(
        "lspci",
        &["-s", pci_address, "-mm"],
        std::time::Duration::from_secs(3),
    )?;
    // Format: 01:00.0 "VGA compatible controller" "AMD/ATI" "Navi 31 [Radeon RX 7900 XTX]" ...
    let quoted: Vec<&str> = line.split('"').skip(1).step_by(2).collect();
    quoted
        .get(2)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn query_nvidia_smi_metadata() -> BTreeMap<String, (String, Option<u64>)> {
    let mut map = BTreeMap::new();
    let Some(stdout) = run_cmd_with_timeout(
        "nvidia-smi",
        &[
            "--query-gpu=pci.bus_id,name,memory.total",
            "--format=csv,noheader,nounits",
        ],
        std::time::Duration::from_secs(3),
    ) else {
        return map;
    };
    for line in stdout.lines() {
        let mut parts = line.split(',').map(str::trim);
        let Some(raw_bus) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let vram_mib = parts.next().and_then(|s| s.parse::<u64>().ok());
        // nvidia-smi prints 8-hex-digit domain (`00000000:01:00.0`), while
        // Linux sysfs uses 4 hex digits (`0000:01:00.0`).
        let norm_bus = raw_bus
            .to_ascii_lowercase()
            .strip_prefix("0000")
            .filter(|rest| rest.starts_with("0000:"))
            .map_or_else(|| raw_bus.to_ascii_lowercase(), ToString::to_string);
        map.insert(
            norm_bus,
            (name.to_string(), vram_mib.map(|m| m * 1024 * 1024)),
        );
    }
    map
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

    fn forwarding_chains(expose_public_ingress: bool) -> String {
        render_forwarding_chains(&FirewallSpec {
            wireguard_port: 51820,
            api_port: 8443,
            expose_api_port: None,
            expose_public_ingress,
            allow_breakglass_ssh: false,
            controller_wg_ips: vec![Ipv4Addr::new(10, 90, 0, 1)],
            cluster_node_wg_ips: vec![
                Ipv4Addr::new(10, 90, 0, 1),
                Ipv4Addr::new(10, 90, 0, 2),
            ],
        })
    }

    /// Other nodes trust the address that such packets leave with.
    #[test]
    fn pods_reach_only_their_own_ports_on_other_nodes() {
        let chains = forwarding_chains(false);
        let to_nodes = "iifname { \"cni0\", \"flannel.1\" } oifname \"wg0\" \
                        ip daddr { 10.90.0.1, 10.90.0.2 }";
        let position = |rule: &str| {
            chains
                .find(rule)
                .unwrap_or_else(|| panic!("{rule}:\n{chains}"))
        };
        let replies = position("ct direction reply accept");
        let allowed = position(&format!(
            "{to_nodes} tcp dport {{ 53, 80, 443, 6443, 8443, 10250 }} accept"
        ));
        let dropped = position(&format!("{to_nodes} drop"));
        let everything_else = position("\"flannel.1\" } accept");
        assert!(replies < allowed, "workstations need answers:\n{chains}");
        assert!(allowed < dropped, "{chains}");
        assert!(dropped < everything_else, "{chains}");
    }

    #[test]
    fn forwarding_from_outside_is_denied_unless_ingress_is_public() {
        let private = forwarding_chains(false);
        assert!(private.contains("hook forward priority 0; policy drop;"));
        assert!(private.contains("fib daddr type unicast drop"));
        assert!(
            !private.contains("proto-dst"),
            "private ingress must not forward 80/443:\n{private}"
        );

        let public = forwarding_chains(true);
        assert!(public.contains("hook forward priority 0; policy drop;"));
        assert!(public.contains("fib daddr type unicast drop"));
        assert!(
            public.contains(
                "ct status dnat ct original proto-dst { 80, 443 } accept"
            ),
            "public ingress must forward 80/443:\n{public}"
        );
    }

    #[test]
    fn open_connections_must_pass_the_current_forwarding_rules() {
        let chains = forwarding_chains(true);
        assert!(
            chains.contains("ct state established ct direction reply accept"),
            "{chains}"
        );
        assert!(!chains.contains("established,related accept"), "{chains}");
    }

    #[test]
    fn rejected_firewall_rules_never_replace_the_saved_ones() {
        let dir = std::env::temp_dir()
            .join(format!("clud-nft-save-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let saved = dir.join("ucloud.nft");
        install_nft_rules(&saved, "good", |_| Ok(())).unwrap();
        let rejected =
            install_nft_rules(&saved, "bad", |_| bail!("syntax error"));

        assert!(rejected.is_err());
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), "good");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_firewall_installs_do_not_break_each_other() {
        // While a node joins, `clud join` and the new `clud` service both
        // install the firewall.
        let dir = std::env::temp_dir()
            .join(format!("clud-nft-race-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let saved = dir.join("ucloud.nft");

        let outer = install_nft_rules(&saved, "join", |_| {
            install_nft_rules(&saved, "service", |_| Ok(()))
        });

        assert!(outer.is_ok(), "{outer:?}");
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), "join");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_bridges_lists_only_unmanaged_bridges() {
        let net = std::env::temp_dir()
            .join(format!("clud-bridge-test-{}", std::process::id()));
        for dir in ["cni0/bridge", "docker0/bridge", "br-lab/bridge", "eth0"] {
            std::fs::create_dir_all(net.join(dir)).unwrap();
        }
        assert_eq!(foreign_bridges(&net), ["br-lab", "docker0"]);
        let absent = foreign_bridges(&net.join("absent"));
        assert_eq!(absent, Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&net);
    }

    #[test]
    fn imds_drop_precedes_pod_forwarding_accept() {
        let chains = forwarding_chains(false);
        let imds = chains.find("169.254.169.254 drop");
        let accept = chains.find("\"flannel.1\" } accept");
        assert!(imds.is_some() && accept.is_some(), "{chains}");
        assert!(imds < accept, "pods must not reach cloud IMDS:\n{chains}");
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
    fn multipath_blacklist_matches_only_longhorn_devices() {
        let conf = render_multipath_blacklist();
        assert!(conf.contains("vendor \"^IET\""));
        assert!(conf.contains("product \"^VIRTUAL-DISK\""));
        assert!(
            !conf.contains("devnode"),
            "a devnode rule would also hide real SCSI disks:\n{conf}"
        );

        // `multipathd` only reads `*.conf` files from this directory.
        let dropin = Path::new(MULTIPATH_DROPIN_PATH);
        assert_eq!(dropin.parent(), Some(Path::new("/etc/multipath/conf.d")));
        assert_eq!(dropin.extension(), Some("conf".as_ref()));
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

    #[test]
    fn parse_lsblk_json_detects_mounted_os_raid_and_unclaimed_disks() {
        let sample = r#"{
            "blockdevices": [
                {
                    "name": "loop0",
                    "size": 104857600,
                    "rota": false,
                    "type": "loop",
                    "mountpoints": ["/snap/core22/1"]
                },
                {
                    "name": "vdb",
                    "size": 376832,
                    "rota": false,
                    "ro": true,
                    "type": "disk",
                    "mountpoints": [null]
                },
                {
                    "name": "nvme0n1",
                    "size": 1920383410176,
                    "rota": false,
                    "type": "disk",
                    "tran": "nvme",
                    "model": "SAMSUNG MZQL21T9HCJR",
                    "mountpoints": [null],
                    "children": [
                        {
                            "name": "nvme0n1p1",
                            "size": 536870912,
                            "type": "part",
                            "mountpoints": ["/boot/efi"]
                        },
                        {
                            "name": "nvme0n1p2",
                            "size": 1919846000000,
                            "type": "part",
                            "mountpoints": [null],
                            "children": [
                                {
                                    "name": "md2",
                                    "size": 1919712000000,
                                    "type": "raid1",
                                    "mountpoints": ["/"]
                                }
                            ]
                        }
                    ]
                },
                {
                    "name": "nvme1n1",
                    "size": 1920383410176,
                    "rota": false,
                    "type": "disk",
                    "tran": "nvme",
                    "model": "SAMSUNG MZQL21T9HCJR",
                    "mountpoints": [null]
                },
                {
                    "name": "sda",
                    "size": 8001563222016,
                    "rota": true,
                    "type": "disk",
                    "tran": "sata",
                    "model": "ST8000NM000A",
                    "mountpoints": [null]
                }
            ]
        }"#;

        let disks = parse_lsblk_json(sample).unwrap();
        assert_eq!(disks.len(), 3);

        let os_nvme = &disks[0];
        assert_eq!(os_nvme.path, "/dev/nvme0n1");
        assert_eq!(os_nvme.media_type, Some(DiskMediaType::Nvme));
        assert_eq!(os_nvme.model.as_deref(), Some("SAMSUNG MZQL21T9HCJR"));
        assert!(
            os_nvme.mounted,
            "child md2/efi mounts must mark parent mounted"
        );
        assert!(os_nvme.os_disk);
        assert!(!os_nvme.is_unclaimed());
        assert_eq!(os_nvme.mountpoints, vec!["/", "/boot/efi"]);

        let free_nvme = &disks[1];
        assert_eq!(free_nvme.path, "/dev/nvme1n1");
        assert!(!free_nvme.mounted);
        assert!(!free_nvme.os_disk);
        assert!(!free_nvme.has_data);
        assert!(free_nvme.is_unclaimed());

        let free_hdd = &disks[2];
        assert_eq!(free_hdd.path, "/dev/sda");
        assert_eq!(free_hdd.media_type, Some(DiskMediaType::Hdd));
        assert!(free_hdd.rotational);
        assert!(free_hdd.is_unclaimed());
    }

    #[test]
    fn parse_lsblk_json_marks_zfs_and_unmounted_partitioned_disks_in_use() {
        let sample = r#"{
            "blockdevices": [
                {
                    "name": "sdb",
                    "size": 4000787030016,
                    "rota": true,
                    "type": "disk",
                    "tran": "sata",
                    "fstype": "zfs_member",
                    "mountpoints": [null]
                },
                {
                    "name": "sdc",
                    "size": 2000398934016,
                    "rota": false,
                    "type": "disk",
                    "tran": "sata",
                    "pttype": "gpt",
                    "mountpoints": [null],
                    "children": [
                        {"name": "sdc1", "size": 2000000000000, "type": "part", "fstype": "ext4", "mountpoints": [null]}
                    ]
                }
            ]
        }"#;
        let disks = parse_lsblk_json(sample).unwrap();
        assert_eq!(disks.len(), 2);
        assert!(disks[0].has_data && !disks[0].is_unclaimed());
        assert!(disks[1].has_data && !disks[1].is_unclaimed());
    }

    #[test]
    fn discover_gpus_from_sysfs_filters_bmc_and_detects_amd_and_nvidia() {
        let tmp = std::env::temp_dir()
            .join(format!("ucloud-gpu-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let pci = tmp.join("pci");
        let dev = tmp.join("dev");
        let drivers = tmp.join("drivers");
        std::fs::create_dir_all(pci.join("0000:01:00.0")).unwrap();
        std::fs::create_dir_all(pci.join("0000:02:00.0")).unwrap();
        std::fs::create_dir_all(pci.join("0000:03:00.0")).unwrap();
        std::fs::create_dir_all(pci.join("0000:04:00.0")).unwrap();
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::create_dir_all(drivers.join("amdgpu")).unwrap();
        std::fs::create_dir_all(drivers.join("nvidia")).unwrap();

        // 01:00.0 = ASPEED BMC VGA (must be ignored)
        std::fs::write(pci.join("0000:01:00.0/class"), "0x030000\n").unwrap();
        std::fs::write(pci.join("0000:01:00.0/vendor"), "0x1a03\n").unwrap();
        std::fs::write(pci.join("0000:01:00.0/device"), "0x2000\n").unwrap();

        // 02:00.0 = AMD GPU with 24GiB VRAM and /dev/kfd compute node
        std::fs::write(pci.join("0000:02:00.0/class"), "0x030000\n").unwrap();
        std::fs::write(pci.join("0000:02:00.0/vendor"), "0x1002\n").unwrap();
        std::fs::write(pci.join("0000:02:00.0/device"), "0x744c\n").unwrap();
        std::fs::write(
            pci.join("0000:02:00.0/mem_info_vram_total"),
            "25769803776\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            drivers.join("amdgpu"),
            pci.join("0000:02:00.0/driver"),
        )
        .unwrap();
        std::fs::write(dev.join("kfd"), "").unwrap();

        // 03:00.0 = Headless NVIDIA 3D controller (class 0x030200)
        std::fs::write(pci.join("0000:03:00.0/class"), "0x030200\n").unwrap();
        std::fs::write(pci.join("0000:03:00.0/vendor"), "0x10de\n").unwrap();
        std::fs::write(pci.join("0000:03:00.0/device"), "0x2330\n").unwrap();
        std::os::unix::fs::symlink(
            drivers.join("nvidia"),
            pci.join("0000:03:00.0/driver"),
        )
        .unwrap();

        // 04:00.0 = AMD Instinct MI300X (PCI class 0x120000 processing accelerator)
        std::fs::write(pci.join("0000:04:00.0/class"), "0x120000\n").unwrap();
        std::fs::write(pci.join("0000:04:00.0/vendor"), "0x1002\n").unwrap();
        std::fs::write(pci.join("0000:04:00.0/device"), "0x74a1\n").unwrap();
        std::os::unix::fs::symlink(
            drivers.join("amdgpu"),
            pci.join("0000:04:00.0/driver"),
        )
        .unwrap();

        let gpus = discover_gpus_from_sysfs(&pci, &dev, false);
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(gpus.len(), 3);
        assert_eq!(gpus[0].vendor, GpuVendor::Amd);
        assert_eq!(gpus[0].pci_address, "0000:02:00.0");
        assert_eq!(gpus[0].vram_bytes, Some(25_769_803_776));
        assert_eq!(gpus[0].driver.as_deref(), Some("amdgpu"));
        assert!(gpus[0].compute_ready);

        assert_eq!(gpus[1].vendor, GpuVendor::Nvidia);
        assert_eq!(gpus[1].pci_address, "0000:03:00.0");
        assert_eq!(gpus[1].driver.as_deref(), Some("nvidia"));
        assert!(gpus[1].compute_ready);

        assert_eq!(gpus[2].vendor, GpuVendor::Amd);
        assert_eq!(gpus[2].pci_address, "0000:04:00.0");
        assert!(gpus[2].compute_ready);
    }

    #[test]
    fn parse_stat_fs_output_computes_honest_usage_and_clamped_reserve() {
        let fs = parse_stat_fs_output(
            "4096 122000000 118000000 112000000\n",
            Some(DiskMediaType::Nvme),
        )
        .unwrap();
        assert_eq!(fs.mountpoint, "/");
        assert_eq!(fs.total_bytes, 4096 * 122_000_000);
        assert_eq!(fs.used_bytes, 4096 * 4_000_000);
        assert_eq!(fs.available_bytes, 4096 * 112_000_000);
        assert_eq!(fs.media_type, Some(DiskMediaType::Nvme));
        assert_eq!(
            fs.reserved_bytes,
            compute_storage_reserve_bytes(fs.total_bytes)
        );
        assert!(fs.pool_available_bytes() < fs.available_bytes);
        assert!(parse_stat_fs_output("", None).is_none());
        assert!(parse_stat_fs_output("0 100 50 50", None).is_none());

        // Full ext4 (>95%) emits negative `f_bavail`; must clamp to 0 instead
        // of returning None and falling back to 100% free.
        let full = parse_stat_fs_output(
            "4096 1000000 10000 -5000\n",
            Some(DiskMediaType::Hdd),
        )
        .unwrap();
        assert_eq!(full.available_bytes, 0);
        assert_eq!(full.pool_available_bytes(), 0);
        assert_eq!(full.used_bytes, 4096 * 990_000);
    }

    #[test]
    fn lsblk_skips_longhorn_iscsi_virtual_disks_and_resolves_separate_var_media(
    ) {
        let sample = r#"{
            "blockdevices": [
                {"name": "nvme0n1", "size": 50000000000, "rota": false, "ro": false, "type": "disk", "tran": "nvme", "model": "WD NVMe", "mountpoints": ["/"]},
                {"name": "sda", "size": 4000000000000, "rota": true, "ro": false, "type": "disk", "tran": "sata", "model": "HGST HDD", "mountpoints": ["/var/lib/ucloud"]},
                {"name": "sdb", "size": 107374182400, "rota": false, "ro": false, "type": "disk", "tran": "iscsi", "model": "VIRTUAL-DISK", "mountpoints": [null]},
                {"name": "sdc", "size": 107374182400, "rota": false, "ro": false, "type": "disk", "tran": "scsi", "model": "IET VIRTUAL-DISK", "mountpoints": [null]}
            ]
        }"#;
        let disks = parse_lsblk_json_with_holders(sample, false).unwrap();
        assert_eq!(
            disks.len(),
            2,
            "must filter iSCSI and VIRTUAL-DISK volumes"
        );
        assert_eq!(
            resolve_storage_media_for_path(
                &disks,
                Path::new("/var/lib/ucloud/storage")
            ),
            Some(DiskMediaType::Hdd)
        );
        assert_eq!(
            resolve_storage_media_for_path(&disks, Path::new("/")),
            Some(DiskMediaType::Nvme)
        );
    }

    #[test]
    fn nftables_rules_scope_longhorn_ports_strictly_to_cluster_nodes_on_wg0() {
        let rules = render_nftables_rules(&FirewallSpec {
            wireguard_port: 51820,
            api_port: 8443,
            expose_api_port: None,
            expose_public_ingress: false,
            allow_breakglass_ssh: false,
            controller_wg_ips: vec![Ipv4Addr::new(10, 81, 0, 1)],
            cluster_node_wg_ips: vec![
                Ipv4Addr::new(10, 81, 0, 1),
                Ipv4Addr::new(10, 81, 0, 2),
            ],
        });
        assert!(rules.contains(
            "iifname \"wg0\" ip saddr { 10.81.0.1, 10.81.0.2 } tcp dport { 9500-9502, 10000-32767 } accept"
        ));
    }
}
