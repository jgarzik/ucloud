use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tracing::{info, warn};
use ucloud_api::build_pinned_client;
use ucloud_bundle::BootstrapBundle;
use ucloud_core::NodeRole;
use ucloud_manifest::GlobalManifest;
use ucloud_pki::K3sCaBundle;

use crate::daemon::NodeStateFile;
use crate::os::{
    firewall_peer_sets, install_k3s_wg_dropin, run_cmd, write_file_mode,
    FirewallSpec, OsDriver, UbuntuLtsDriver,
};

const ETCD_VERSION: &str = "v3.5.37";
const ETCD_SHA256_AMD64: &str =
    "0efac60d0d5546b1745a52856fd7d3317b1485a2b5f4abbed0f45a2d39cd8974";
const ETCD_SHA256_ARM64: &str =
    "36cb9db788a32623dcdd2695d2f69eed46ea308907e00d37fe057710bf841aa0";
const K3S_VERSION: &str = "v1.37.4+k3s1";
const K3S_VERSION_URL: &str = "v1.37.4%2Bk3s1";
const K3S_SHA256_AMD64: &str =
    "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107";
const K3S_SHA256_ARM64: &str =
    "01b36617b995c4f796072a711c52eb82631cb7340e0de07884b80ff6125118f0";
const CERT_MANAGER_VERSION: &str = "v1.22.0";

/// Parameters for configuring `ucloud-etcd` (single-node or HA Raft member).
pub struct EtcdUnitParams<'a> {
    pub hostname: &'a str,
    pub wg_ip: Ipv4Addr,
    pub initial_cluster: &'a str,
    pub initial_cluster_state: &'a str,
    pub ca_pem: &'a str,
    pub server_cert_pem: &'a str,
    pub server_key_pem: &'a str,
    pub peer_cert_pem: &'a str,
    pub peer_key_pem: &'a str,
}

/// Executes one-shot Cluster 0 Node 0 bootstrap from a `BootstrapBundle`.
pub async fn run_bootstrap(bundle_path: &Path) -> Result<()> {
    let raw = std::fs::read_to_string(bundle_path)
        .with_context(|| format!("reading {}", bundle_path.display()))?;
    let bundle: BootstrapBundle = serde_json::from_str(&raw)?;
    bundle
        .manifest
        .verify()
        .context("Global Manifest verification failed before bootstrap")?;

    let driver = UbuntuLtsDriver;
    info!(
        org = %bundle.config.org_name,
        node = %bundle.config.node0.hostname,
        wg_ip = %bundle.node0_wg_ip,
        "starting Cluster 0 Node 0 bootstrap"
    );

    configure_node0_host(&driver, &bundle)?;

    let initial_cluster = format!(
        "{}=https://{}:2480",
        bundle.config.node0.hostname, bundle.node0_wg_ip
    );
    setup_ucloud_etcd_unit(
        &driver,
        &EtcdUnitParams {
            hostname: &bundle.config.node0.hostname,
            wg_ip: bundle.node0_wg_ip,
            initial_cluster: &initial_cluster,
            initial_cluster_state: "new",
            ca_pem: &bundle.manifest.ca_bundle_pem(),
            server_cert_pem: &bundle.etcd_server_cert.chain_pem,
            server_key_pem: bundle
                .etcd_server_cert
                .key_pem
                .as_deref()
                .context("missing etcd server key")?,
            peer_cert_pem: &bundle.etcd_peer_cert.chain_pem,
            peer_key_pem: bundle
                .etcd_peer_cert
                .key_pem
                .as_deref()
                .context("missing etcd peer key")?,
        },
    )?;

    setup_ucloud_ctl(&driver, &bundle)?;
    wait_for_ctl_health(
        &bundle.manifest,
        bundle.node0_wg_ip,
        bundle.config.network.api_port,
    )
    .await?;

    let k3s_parent_chain = format!(
        "{}{}",
        bundle.infra_ca.cert_pem,
        bundle.manifest.authoritative.root_ca_cert_pem
    );
    write_k3s_custom_cas(&bundle.k3s_cas, &k3s_parent_chain)?;
    install_k3s_primary(
        &driver,
        bundle.node0_wg_ip,
        &bundle.config.org_domain,
        bundle.config.network.pod_cidr,
        bundle.config.network.service_cidr,
        &bundle.k3s_token,
        &bundle.k3s_agent_token,
    )?;

    if bundle.config.deploy_cert_manager {
        if let Err(err) = deploy_cert_manager_with_org_ca(
            &bundle.manifest,
            bundle.node0_wg_ip,
            bundle.config.network.api_port,
            &bundle.acme_eab_kid,
            &bundle.acme_eab_hmac_key_b64url,
        ) {
            warn!(error = %err, "cert-manager deployment deferred");
        }
    }

    persist_node_state(&bundle)?;
    install_clud_service(&driver)?;

    let _ = std::fs::remove_file(bundle_path);
    info!("Cluster 0 Node 0 bootstrap complete");
    Ok(())
}

fn configure_node0_host(
    driver: &dyn OsDriver,
    bundle: &BootstrapBundle,
) -> Result<()> {
    driver.configure_hostname(&bundle.config.node0.hostname)?;
    driver.configure_unattended_upgrades(&bundle.config.maintenance)?;

    ensure_system_user("ucloud")?;
    ensure_system_user("ucloud-etcd")?;
    std::fs::create_dir_all("/var/lib/ucloud")?;
    run_cmd("chmod", &["0755", "/var/lib/ucloud"])?;

    let prefix = bundle.config.network.wireguard_cidr.prefix_len();
    let empty_psks = BTreeMap::new();
    driver.configure_wireguard(
        bundle.node0_wg_ip,
        prefix,
        bundle.config.network.wireguard_port,
        &bundle.node0_wg_private_key,
        &bundle.manifest.bootstrap_cache.wireguard_peers,
        &empty_psks,
    )?;

    let (controller_wg_ips, cluster_node_wg_ips) =
        firewall_peer_sets(&bundle.manifest.bootstrap_cache.wireguard_peers);
    driver.apply_firewall(&FirewallSpec {
        wireguard_port: bundle.config.network.wireguard_port,
        api_port: bundle.config.network.api_port,
        expose_api_port: bundle
            .config
            .network
            .expose_external_api
            .then_some(bundle.config.network.api_port),
        expose_public_ingress: bundle.config.network.expose_public_ingress,
        allow_breakglass_ssh: bundle.config.node0.keep_breakglass_ssh,
        controller_wg_ips,
        cluster_node_wg_ips,
    })
}

pub fn ensure_system_user(name: &str) -> Result<()> {
    let exists = std::process::Command::new("id")
        .arg(name)
        .status()
        .is_ok_and(|s| s.success());
    if !exists {
        run_cmd(
            "useradd",
            &[
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                name,
            ],
        )?;
    }
    Ok(())
}

pub fn setup_ucloud_etcd_unit(
    driver: &dyn OsDriver,
    p: &EtcdUnitParams<'_>,
) -> Result<()> {
    ensure_etcd_binary()?;
    let etcd_dir = Path::new("/var/lib/ucloud/etcd");
    let data_dir = etcd_dir.join("data");
    let cert_dir = etcd_dir.join("tls");
    std::fs::create_dir_all(&data_dir)?;
    std::fs::create_dir_all(&cert_dir)?;

    write_file_mode(&cert_dir.join("ca.crt"), p.ca_pem, 0o644)?;
    write_file_mode(&cert_dir.join("server.crt"), p.server_cert_pem, 0o644)?;
    write_file_mode(&cert_dir.join("server.key"), p.server_key_pem, 0o600)?;
    write_file_mode(&cert_dir.join("peer.crt"), p.peer_cert_pem, 0o644)?;
    write_file_mode(&cert_dir.join("peer.key"), p.peer_key_pem, 0o600)?;
    run_cmd(
        "chown",
        &["-R", "ucloud-etcd:ucloud-etcd", "/var/lib/ucloud/etcd"],
    )?;
    run_cmd(
        "chmod",
        &["0700", "/var/lib/ucloud/etcd", "/var/lib/ucloud/etcd/data"],
    )?;

    let wg_ip = p.wg_ip;
    let unit = format!(
        "[Unit]\n\
         Description=Ulti-cloud dedicated Cluster 0 etcd\n\
         After=network-online.target wg-quick@wg0.service ucloud-nftables.service\n\
         Wants=network-online.target wg-quick@wg0.service ucloud-nftables.service\n\n\
         [Service]\n\
         User=ucloud-etcd\n\
         Group=ucloud-etcd\n\
         Type=notify\n\
         ExecStart=/usr/local/bin/etcd \\\n\
           --name={hostname} \\\n\
           --data-dir=/var/lib/ucloud/etcd/data \\\n\
           --listen-client-urls=https://127.0.0.1:2479,https://{wg_ip}:2479 \\\n\
           --advertise-client-urls=https://{wg_ip}:2479 \\\n\
           --listen-peer-urls=https://{wg_ip}:2480 \\\n\
           --initial-advertise-peer-urls=https://{wg_ip}:2480 \\\n\
           --initial-cluster={cluster} \\\n\
           --initial-cluster-state={state} \\\n\
           --client-cert-auth=true \\\n\
           --tls-min-version=TLS1.3 \\\n\
           --trusted-ca-file=/var/lib/ucloud/etcd/tls/ca.crt \\\n\
           --cert-file=/var/lib/ucloud/etcd/tls/server.crt \\\n\
           --key-file=/var/lib/ucloud/etcd/tls/server.key \\\n\
           --peer-client-cert-auth=true \\\n\
           --peer-cert-allowed-cn=ucloud-etcd-peer \\\n\
           --peer-trusted-ca-file=/var/lib/ucloud/etcd/tls/ca.crt \\\n\
           --peer-cert-file=/var/lib/ucloud/etcd/tls/peer.crt \\\n\
           --peer-key-file=/var/lib/ucloud/etcd/tls/peer.key\n\
         Restart=always\n\
         RestartSec=3\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ReadWritePaths=/var/lib/ucloud/etcd\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        hostname = p.hostname,
        cluster = p.initial_cluster,
        state = p.initial_cluster_state,
    );
    driver.install_systemd_unit("ucloud-etcd.service", &unit)?;
    Ok(())
}

/// Ensures an existing `ucloud-etcd.service` systemd unit enforces
/// `--tls-min-version=TLS1.3`. Returns `Ok(true)` when the unit file was
/// updated so callers can run `systemctl daemon-reload` before restarting.
pub fn ensure_etcd_unit_tls13(unit_path: &Path) -> Result<bool> {
    if !unit_path.is_file() {
        return Ok(false);
    }
    let current = std::fs::read_to_string(unit_path)
        .with_context(|| format!("reading {}", unit_path.display()))?;
    if current.contains("--tls-min-version=TLS1.3") {
        return Ok(false);
    }
    let needle = "--client-cert-auth=true \\\n";
    let Some(updated) = current.contains(needle).then(|| {
        current.replacen(
            needle,
            "--client-cert-auth=true \\\n  --tls-min-version=TLS1.3 \\\n",
            1,
        )
    }) else {
        return Ok(false);
    };
    write_file_mode(unit_path, &updated, 0o644)?;
    Ok(true)
}

/// Downloads upstream `etcd` and verifies its pinned SHA-256 digest.
pub fn ensure_etcd_binary() -> Result<()> {
    if Path::new("/usr/local/bin/etcd").exists() {
        return Ok(());
    }
    let (arch, expected_sha) = match std::env::consts::ARCH {
        "aarch64" => ("arm64", ETCD_SHA256_ARM64),
        _ => ("amd64", ETCD_SHA256_AMD64),
    };
    let url = format!(
        "https://github.com/etcd-io/etcd/releases/download/\
         {ETCD_VERSION}/etcd-{ETCD_VERSION}-linux-{arch}.tar.gz"
    );
    info!(url = %url, "downloading and verifying SHA-256 of upstream etcd");
    run_cmd(
        "bash",
        &[
            "-euo",
            "pipefail",
            "-c",
            &format!(
                "tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT; \
                 curl -fsSL '{url}' -o \"$tmp/etcd.tgz\"; \
                 echo '{expected_sha}  '$tmp'/etcd.tgz' | sha256sum -c -; \
                 tar -xzf \"$tmp/etcd.tgz\" -C \"$tmp\"; \
                 install -m 0755 \"$tmp\"/etcd-*/etcd /usr/local/bin/etcd; \
                 install -m 0755 \"$tmp\"/etcd-*/etcdctl /usr/local/bin/etcdctl"
            ),
        ],
    )?;
    Ok(())
}

fn setup_ucloud_ctl(
    driver: &dyn OsDriver,
    bundle: &BootstrapBundle,
) -> Result<()> {
    let ctl_dir = Path::new("/var/lib/ucloud/ctl");
    std::fs::create_dir_all(ctl_dir)?;

    let keys_json = serde_json::json!({
        "identity_ca": bundle.identity_ca,
        "infra_ca": bundle.infra_ca,
        "controller_cert": bundle.controller_cert,
        "root_ca_cert_pem": bundle.manifest.authoritative.root_ca_cert_pem,
    });
    write_file_mode(
        &ctl_dir.join("controller-keys.json"),
        &serde_json::to_string_pretty(&keys_json)?,
        0o600,
    )?;
    write_file_mode(
        &ctl_dir.join("seed-bundle.json"),
        &serde_json::to_string_pretty(bundle)?,
        0o600,
    )?;
    write_file_mode(
        &ctl_dir.join("ca.crt"),
        &bundle.manifest.ca_bundle_pem(),
        0o644,
    )?;
    write_file_mode(
        &ctl_dir.join("etcd-client.crt"),
        &bundle.etcd_client_cert.chain_pem,
        0o644,
    )?;
    write_file_mode(
        &ctl_dir.join("etcd-client.key"),
        bundle
            .etcd_client_cert
            .key_pem
            .as_deref()
            .context("missing etcd client key")?,
        0o600,
    )?;
    install_ucloud_ctl_unit(
        driver,
        bundle.node0_wg_ip,
        bundle.config.network.api_port,
        bundle.config.network.expose_external_api,
    )
}

pub fn install_ucloud_ctl_unit(
    driver: &dyn OsDriver,
    wg_ip: Ipv4Addr,
    api_port: u16,
    expose_external_api: bool,
) -> Result<()> {
    run_cmd("chown", &["-R", "ucloud:ucloud", "/var/lib/ucloud/ctl"])?;
    run_cmd("chmod", &["0700", "/var/lib/ucloud/ctl"])?;

    let bind_addr = if expose_external_api {
        format!("0.0.0.0:{api_port}")
    } else {
        format!("{wg_ip}:{api_port}")
    };
    let unit = format!(
        "[Unit]\n\
         Description=Ulti-cloud Cluster 0 Controller and CA\n\
         After=ucloud-etcd.service wg-quick@wg0.service\n\
         Requires=ucloud-etcd.service\n\n\
         [Service]\n\
         User=ucloud\n\
         Group=ucloud\n\
         Environment=HOME=/var/lib/ucloud/ctl\n\
         ExecStart=/usr/local/bin/ucloud-ctl serve \\\n\
           --state-dir /var/lib/ucloud/ctl \\\n\
           --listen {bind_addr} \\\n\
           --etcd-endpoint https://127.0.0.1:2479\n\
         Restart=always\n\
         RestartSec=3\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ReadWritePaths=/var/lib/ucloud/ctl\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    driver.install_systemd_unit("ucloud-ctl.service", &unit)?;
    Ok(())
}

pub async fn wait_for_ctl_health(
    manifest: &GlobalManifest,
    wg_ip: Ipv4Addr,
    api_port: u16,
) -> Result<()> {
    let client = build_pinned_client(&manifest.ca_bundle_pem())?;
    let url = format!("https://{wg_ip}:{api_port}/v1/health");
    let mut last_err = String::new();
    for _ in 0..40 {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                info!("ucloud-ctl is healthy over CA-pinned TLS");
                return Ok(());
            }
            Ok(resp) => {
                last_err = format!("HTTP {}", resp.status());
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let logs = run_cmd(
        "journalctl",
        &[
            "-u",
            "ucloud-etcd",
            "-u",
            "ucloud-ctl",
            "--no-pager",
            "-n",
            "40",
        ],
    )
    .unwrap_or_default();
    bail!(
        "timed out waiting for ucloud-ctl health at {url} ({last_err})\n{logs}"
    );
}

/// Downloads the pinned `k3s` release binary, verifies its SHA-256 digest,
/// installs `/usr/local/bin/k3s`, and links `kubectl`/`crictl`/`ctr`.
pub fn ensure_k3s_binary() -> Result<()> {
    if !Path::new("/usr/local/bin/k3s").exists() {
        let (bin_name, expected_sha) = match std::env::consts::ARCH {
            "aarch64" => ("k3s-arm64", K3S_SHA256_ARM64),
            _ => ("k3s", K3S_SHA256_AMD64),
        };
        let url = format!(
            "https://github.com/k3s-io/k3s/releases/download/\
             {K3S_VERSION_URL}/{bin_name}"
        );
        info!(
            version = K3S_VERSION,
            url = %url,
            "downloading and verifying SHA-256 of pinned k3s binary"
        );
        run_cmd(
            "bash",
            &[
                "-euo",
                "pipefail",
                "-c",
                &format!(
                    "tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT; \
                     curl -fsSL '{url}' -o \"$tmp/k3s\"; \
                     echo '{expected_sha}  '$tmp'/k3s' | sha256sum -c -; \
                     install -m 0755 \"$tmp/k3s\" /usr/local/bin/k3s"
                ),
            ],
        )?;
    }
    for link in ["kubectl", "crictl", "ctr"] {
        let target = format!("/usr/local/bin/{link}");
        if !Path::new(&target).exists() {
            let _ = std::os::unix::fs::symlink("/usr/local/bin/k3s", &target);
        }
    }
    Ok(())
}

/// Path for the k3s config drop-in enforcing node survival reservations,
/// eviction thresholds, and kubelet TLS 1.3 minimum on both controllers and
/// workers.
pub const K3S_RESERVATIONS_DROPIN_PATH: &str =
    "/etc/rancher/k3s/config.yaml.d/10-ucloud-reservations.yaml";

/// Path for the controller-only k3s config drop-in enforcing TLS 1.3 minimum
/// on kube-apiserver and embedded k3s etcd (never written on k3s-agent workers).
pub const K3S_SERVER_TLS_DROPIN_PATH: &str =
    "/etc/rancher/k3s/config.yaml.d/20-ucloud-server-tls.yaml";

/// Renders the k3s `config.yaml.d` drop-in reserving host/control-plane CPU,
/// RAM, and disk headroom, preserving `imagefs` + `nodefs` eviction gates, and
/// requiring kubelet TLS 1.3.
#[must_use]
pub fn render_k3s_reservations_config() -> &'static str {
    concat!(
        "# Managed by Ulti-cloud clud. Protects host/control-plane daemons under full load.\n",
        "kubelet-arg:\n",
        "  - \"kube-reserved=cpu=200m,memory=256Mi,ephemeral-storage=1Gi\"\n",
        "  - \"system-reserved=cpu=200m,memory=256Mi,ephemeral-storage=1Gi\"\n",
        "  - \"eviction-hard=memory.available<150Mi,nodefs.available<5%,imagefs.available<5%,nodefs.inodesFree<5%\"\n",
        "  - \"tls-min-version=VersionTLS13\"\n",
    )
}

/// Renders the controller-only k3s `config.yaml.d` drop-in enforcing TLS 1.3
/// minimum on kube-apiserver and embedded k3s etcd.
#[must_use]
pub fn render_k3s_server_tls_config() -> &'static str {
    concat!(
        "# Managed by Ulti-cloud clud. Enforces TLS 1.3 on k3s server components.\n",
        "kube-apiserver-arg:\n",
        "  - \"tls-min-version=VersionTLS13\"\n",
        "etcd-arg:\n",
        "  - \"tls-min-version=TLS1.3\"\n",
    )
}

/// Ensures `/etc/rancher/k3s/config.yaml.d/10-ucloud-reservations.yaml` is
/// present and up to date. Returns `Ok(true)` when the file was created or
/// modified so callers know whether to restart k3s.
pub fn ensure_k3s_reservations_config() -> Result<bool> {
    ensure_k3s_reservations_config_at(Path::new(K3S_RESERVATIONS_DROPIN_PATH))
}

/// Ensures `/etc/rancher/k3s/config.yaml.d/20-ucloud-server-tls.yaml` is
/// present and up to date on controllers. Returns `Ok(true)` when created or
/// modified.
pub fn ensure_k3s_server_tls_config() -> Result<bool> {
    ensure_k3s_server_tls_config_at(Path::new(K3S_SERVER_TLS_DROPIN_PATH))
}

/// Ensures the k3s reservations drop-in at `path` matches
/// [`render_k3s_reservations_config`]. Returns `Ok(true)` when created or
/// updated, and `Ok(false)` when already up to date.
pub fn ensure_k3s_reservations_config_at(path: &Path) -> Result<bool> {
    let desired = render_k3s_reservations_config();
    if std::fs::read_to_string(path).ok().as_deref() == Some(desired) {
        return Ok(false);
    }
    write_file_mode(path, desired, 0o644)?;
    Ok(true)
}

/// Ensures the controller-only k3s server TLS drop-in at `path` matches
/// [`render_k3s_server_tls_config`].
pub fn ensure_k3s_server_tls_config_at(path: &Path) -> Result<bool> {
    let desired = render_k3s_server_tls_config();
    if std::fs::read_to_string(path).ok().as_deref() == Some(desired) {
        return Ok(false);
    }
    write_file_mode(path, desired, 0o644)?;
    Ok(true)
}

/// Renders the `k3s.service` systemd unit for a primary (`--cluster-init`) or
/// secondary HA (`--server <url>`) controller. Tokens are read strictly from
/// `0600` `/etc/rancher/k3s/k3s.env`, never placed on command-line argv.
pub fn render_k3s_server_unit(
    wg_ip: Ipv4Addr,
    org_domain: &str,
    pod_cidr: ipnet::Ipv4Net,
    svc_cidr: ipnet::Ipv4Net,
    join_server_url: Option<&str>,
) -> String {
    let cluster_flag = match join_server_url {
        Some(url) => format!("--server {url}"),
        None => "--cluster-init".to_string(),
    };
    format!(
        "[Unit]\n\
         Description=Lightweight Kubernetes (Ulti-cloud Cluster 0)\n\
         After=network-online.target wg-quick@wg0.service ucloud-nftables.service\n\
         Wants=network-online.target wg-quick@wg0.service ucloud-nftables.service\n\n\
         [Service]\n\
         Type=notify\n\
         EnvironmentFile=-/etc/rancher/k3s/k3s.env\n\
         KillMode=process\n\
         Delegate=yes\n\
         LimitNOFILE=1048576\n\
         LimitNPROC=infinity\n\
         LimitCORE=infinity\n\
         TasksMax=infinity\n\
         TimeoutStartSec=0\n\
         Restart=always\n\
         RestartSec=5s\n\
         ExecStartPre=-/sbin/modprobe br_netfilter\n\
         ExecStartPre=-/sbin/modprobe overlay\n\
         ExecStart=/usr/local/bin/k3s server \\\n\
           {cluster_flag} \\\n\
           --node-ip={wg_ip} \\\n\
           --advertise-address={wg_ip} \\\n\
           --flannel-iface=wg0 \\\n\
           --cluster-cidr={pod_cidr} \\\n\
           --service-cidr={svc_cidr} \\\n\
           --tls-san={wg_ip} \\\n\
           --tls-san=c0.{org_domain} \\\n\
           --write-kubeconfig-mode=0640 \\\n\
           --write-kubeconfig-group=ucloud\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

/// Renders the `k3s-agent.service` systemd unit for a worker node. Server URL
/// and least-privilege agent token are read from `0600`
/// `/etc/rancher/k3s/k3s-agent.env`.
pub fn render_k3s_agent_unit(wg_ip: Ipv4Addr) -> String {
    format!(
        "[Unit]\n\
         Description=Lightweight Kubernetes Agent (Ulti-cloud worker)\n\
         After=network-online.target wg-quick@wg0.service ucloud-nftables.service\n\
         Wants=network-online.target wg-quick@wg0.service ucloud-nftables.service\n\n\
         [Service]\n\
         Type=exec\n\
         EnvironmentFile=-/etc/rancher/k3s/k3s-agent.env\n\
         KillMode=process\n\
         Delegate=yes\n\
         LimitNOFILE=1048576\n\
         LimitNPROC=infinity\n\
         LimitCORE=infinity\n\
         TasksMax=infinity\n\
         TimeoutStartSec=0\n\
         Restart=always\n\
         RestartSec=5s\n\
         ExecStartPre=-/sbin/modprobe br_netfilter\n\
         ExecStartPre=-/sbin/modprobe overlay\n\
         ExecStart=/usr/local/bin/k3s agent \\\n\
           --node-ip={wg_ip} \\\n\
           --flannel-iface=wg0\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

fn write_k3s_server_env(token: &str, agent_token: &str) -> Result<()> {
    let env = if agent_token.is_empty() {
        format!("K3S_TOKEN={token}\n")
    } else {
        format!("K3S_TOKEN={token}\nK3S_AGENT_TOKEN={agent_token}\n")
    };
    write_file_mode(Path::new("/etc/rancher/k3s/k3s.env"), &env, 0o600)
}

pub fn install_k3s_primary(
    driver: &dyn OsDriver,
    wg_ip: Ipv4Addr,
    org_domain: &str,
    pod_cidr: ipnet::Ipv4Net,
    svc_cidr: ipnet::Ipv4Net,
    token: &str,
    agent_token: &str,
) -> Result<()> {
    install_k3s_server_inner(
        driver,
        wg_ip,
        org_domain,
        pod_cidr,
        svc_cidr,
        None,
        token,
        agent_token,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn install_k3s_ha_server(
    driver: &dyn OsDriver,
    wg_ip: Ipv4Addr,
    org_domain: &str,
    pod_cidr: ipnet::Ipv4Net,
    svc_cidr: ipnet::Ipv4Net,
    server_url: &str,
    token: &str,
    agent_token: &str,
) -> Result<()> {
    install_k3s_server_inner(
        driver,
        wg_ip,
        org_domain,
        pod_cidr,
        svc_cidr,
        Some(server_url),
        token,
        agent_token,
    )
}

#[allow(clippy::too_many_arguments)]
fn install_k3s_server_inner(
    driver: &dyn OsDriver,
    wg_ip: Ipv4Addr,
    org_domain: &str,
    pod_cidr: ipnet::Ipv4Net,
    svc_cidr: ipnet::Ipv4Net,
    join_server_url: Option<&str>,
    token: &str,
    agent_token: &str,
) -> Result<()> {
    ensure_k3s_binary()?;
    std::fs::create_dir_all("/etc/rancher/k3s")?;
    ensure_k3s_reservations_config()?;
    ensure_k3s_server_tls_config()?;
    write_k3s_server_env(token, agent_token)?;
    let unit = render_k3s_server_unit(
        wg_ip,
        org_domain,
        pod_cidr,
        svc_cidr,
        join_server_url,
    );
    if let Err(err) = driver.install_systemd_unit("k3s.service", &unit) {
        let logs =
            run_cmd("journalctl", &["-u", "k3s", "--no-pager", "-n", "40"])
                .unwrap_or_default();
        bail!("{err}\n{logs}");
    }
    let _ = run_cmd("chmod", &["0755", "/etc/rancher", "/etc/rancher/k3s"]);
    for _ in 0..30 {
        if Path::new("/etc/rancher/k3s/k3s.yaml").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = run_cmd("chgrp", &["ucloud", "/etc/rancher/k3s/k3s.yaml"]);
    install_k3s_wg_dropin("k3s")?;
    Ok(())
}

pub fn install_k3s_agent(
    driver: &dyn OsDriver,
    wg_ip: Ipv4Addr,
    server_url: &str,
    agent_token: &str,
) -> Result<()> {
    ensure_k3s_binary()?;
    std::fs::create_dir_all("/etc/rancher/k3s")?;
    ensure_k3s_reservations_config()?;
    let env = format!("K3S_URL={server_url}\nK3S_TOKEN={agent_token}\n");
    write_file_mode(Path::new("/etc/rancher/k3s/k3s-agent.env"), &env, 0o600)?;
    let unit = render_k3s_agent_unit(wg_ip);
    if let Err(err) = driver.install_systemd_unit("k3s-agent.service", &unit) {
        let logs = run_cmd(
            "journalctl",
            &["-u", "k3s-agent", "--no-pager", "-n", "40"],
        )
        .unwrap_or_default();
        bail!("{err}\n{logs}");
    }
    install_k3s_wg_dropin("k3s-agent")?;
    Ok(())
}

pub fn write_k3s_custom_cas(cas: &K3sCaBundle, org_chain: &str) -> Result<()> {
    let tls_dir = Path::new("/var/lib/rancher/k3s/server/tls");
    let etcd_dir = tls_dir.join("etcd");
    std::fs::create_dir_all(&etcd_dir)?;

    let write_pair =
        |base: &Path, name: &str, cert: &str, key: &str| -> Result<()> {
            let chain = format!("{cert}{org_chain}");
            write_file_mode(&base.join(format!("{name}.crt")), &chain, 0o644)?;
            write_file_mode(&base.join(format!("{name}.key")), key, 0o600)?;
            Ok(())
        };

    write_pair(
        tls_dir,
        "server-ca",
        &cas.server_ca.cert_pem,
        &cas.server_ca.key_pem,
    )?;
    write_pair(
        tls_dir,
        "client-ca",
        &cas.client_ca.cert_pem,
        &cas.client_ca.key_pem,
    )?;
    write_pair(
        tls_dir,
        "request-header-ca",
        &cas.request_header_ca.cert_pem,
        &cas.request_header_ca.key_pem,
    )?;
    write_pair(
        &etcd_dir,
        "server-ca",
        &cas.etcd_server_ca.cert_pem,
        &cas.etcd_server_ca.key_pem,
    )?;
    write_pair(
        &etcd_dir,
        "peer-ca",
        &cas.etcd_peer_ca.cert_pem,
        &cas.etcd_peer_ca.key_pem,
    )?;
    write_file_mode(
        &tls_dir.join("service.key"),
        &cas.service_account_key_pem,
        0o600,
    )?;
    Ok(())
}

/// Deploys `cert-manager`, injects our Org Root CA into `cert-manager`'s
/// trust store (`SSL_CERT_FILE`), creates the HA `Service/EndpointSlice`
/// (`ucloud-ctl-acme`) and EAB secret strictly inside the `cert-manager`
/// namespace, and configures the `ucloud-ca` ClusterIssuer.
pub fn deploy_cert_manager_with_org_ca(
    manifest: &GlobalManifest,
    node0_wg_ip: Ipv4Addr,
    api_port: u16,
    acme_eab_kid: &str,
    acme_eab_hmac_key_b64url: &str,
) -> Result<()> {
    info!(
        version = CERT_MANAGER_VERSION,
        "deploying cert-manager with Org Root CA trust and EAB ACME"
    );
    let manifest_url = format!(
        "https://github.com/cert-manager/cert-manager/releases/download/\
         {CERT_MANAGER_VERSION}/cert-manager.yaml"
    );
    run_cmd("k3s", &["kubectl", "apply", "-f", &manifest_url])?;
    patch_cert_manager_org_ca(manifest)?;
    apply_acme_ha_service(&[node0_wg_ip], api_port)?;
    if !acme_eab_hmac_key_b64url.is_empty() {
        apply_acme_eab_secret(acme_eab_hmac_key_b64url)?;
    }
    apply_ucloud_cluster_issuer(api_port, acme_eab_kid)
}

fn apply_acme_ha_service(
    controller_ips: &[Ipv4Addr],
    api_port: u16,
) -> Result<()> {
    let yaml = render_acme_service_yaml(controller_ips, api_port);
    let path = Path::new("/etc/ucloud/cert-manager-acme-svc.yaml");
    write_file_mode(path, &yaml, 0o644)?;
    run_cmd(
        "k3s",
        &[
            "kubectl",
            "apply",
            "-f",
            "/etc/ucloud/cert-manager-acme-svc.yaml",
        ],
    )?;
    Ok(())
}

fn apply_acme_eab_secret(hmac_key_b64url: &str) -> Result<()> {
    let key_file = Path::new("/run/ucloud-acme-eab.key");
    write_file_mode(key_file, hmac_key_b64url, 0o600)?;
    let res = run_cmd(
        "bash",
        &[
            "-euo",
            "pipefail",
            "-c",
            "k3s kubectl -n cert-manager create secret generic ucloud-acme-eab \
             --from-file=hmac-key=/run/ucloud-acme-eab.key \
             --dry-run=client -o yaml | k3s kubectl apply -f -",
        ],
    );
    let _ = std::fs::remove_file(key_file);
    res?;
    Ok(())
}

/// Renders the HA-backed Kubernetes `Service` + `EndpointSlice` pointing to
/// all active Cluster 0 controllers over `wg0`.
pub fn render_acme_service_yaml(
    controller_ips: &[Ipv4Addr],
    api_port: u16,
) -> String {
    use std::fmt::Write as _;
    let mut endpoints = String::new();
    for ip in controller_ips {
        let _ = write!(
            endpoints,
            "  - addresses:\n\
             \x20     - \"{ip}\"\n\
             \x20   conditions:\n\
             \x20     ready: true\n"
        );
    }
    format!(
        "apiVersion: v1\n\
         kind: Service\n\
         metadata:\n\
         \x20 name: ucloud-ctl-acme\n\
         \x20 namespace: cert-manager\n\
         spec:\n\
         \x20 ports:\n\
         \x20   - name: https\n\
         \x20     port: {api_port}\n\
         \x20     targetPort: {api_port}\n\
         \x20     protocol: TCP\n\
         ---\n\
         apiVersion: discovery.k8s.io/v1\n\
         kind: EndpointSlice\n\
         metadata:\n\
         \x20 name: ucloud-ctl-acme\n\
         \x20 namespace: cert-manager\n\
         \x20 labels:\n\
         \x20   kubernetes.io/service-name: ucloud-ctl-acme\n\
         addressType: IPv4\n\
         ports:\n\
         \x20 - name: https\n\
         \x20   port: {api_port}\n\
         \x20   protocol: TCP\n\
         endpoints:\n\
         {endpoints}"
    )
}

fn patch_cert_manager_org_ca(manifest: &GlobalManifest) -> Result<()> {
    // Combine system CAs (if present) with our Org Root CA bundle so
    // cert-manager trusts both internal `ucloud-ca` and public ACME issuers.
    let mut combined =
        std::fs::read_to_string("/etc/ssl/certs/ca-certificates.crt")
            .unwrap_or_default();
    if !combined.is_empty() && !combined.ends_with('\n') {
        combined.push('\n');
    }
    combined.push_str(&manifest.ca_bundle_pem());

    let ca_file = Path::new("/etc/ucloud/org-ca-bundle.crt");
    write_file_mode(ca_file, &combined, 0o644)?;
    run_cmd(
        "bash",
        &[
            "-euo",
            "pipefail",
            "-c",
            "k3s kubectl -n cert-manager create configmap ucloud-root-ca \
             --from-file=root-ca.crt=/etc/ucloud/org-ca-bundle.crt \
             --dry-run=client -o yaml | k3s kubectl apply -f -",
        ],
    )?;

    let patch = serde_json::json!({
        "spec": {
            "template": {
                "spec": {
                    "volumes": [{
                        "name": "ucloud-root-ca",
                        "configMap": { "name": "ucloud-root-ca" }
                    }],
                    "containers": [{
                        "name": "cert-manager-controller",
                        "env": [{
                            "name": "SSL_CERT_FILE",
                            "value": "/etc/ssl/ucloud/root-ca.crt"
                        }],
                        "volumeMounts": [{
                            "name": "ucloud-root-ca",
                            "mountPath": "/etc/ssl/ucloud",
                            "readOnly": true
                        }]
                    }]
                }
            }
        }
    });
    run_cmd(
        "k3s",
        &[
            "kubectl",
            "-n",
            "cert-manager",
            "patch",
            "deployment",
            "cert-manager",
            "--type=strategic",
            "-p",
            &patch.to_string(),
        ],
    )?;

    for deploy in [
        "deployment/cert-manager",
        "deployment/cert-manager-cainjector",
        "deployment/cert-manager-webhook",
    ] {
        run_cmd(
            "k3s",
            &[
                "kubectl",
                "-n",
                "cert-manager",
                "rollout",
                "status",
                deploy,
                "--timeout=180s",
            ],
        )?;
    }
    Ok(())
}

pub fn render_ucloud_cluster_issuer_yaml(
    api_port: u16,
    acme_eab_kid: &str,
) -> String {
    let acme_url = format!(
        "https://ucloud-ctl-acme.cert-manager.svc.cluster.local:{api_port}/acme/directory"
    );
    let eab_block = if acme_eab_kid.is_empty() {
        String::new()
    } else {
        format!(
            "    externalAccountBinding:\n\
             \x20     keyID: {acme_eab_kid}\n\
             \x20     keySecretRef:\n\
             \x20       name: ucloud-acme-eab\n\
             \x20       key: hmac-key\n\
             \x20     keyAlgorithm: HS256\n"
        )
    };
    format!(
        "apiVersion: cert-manager.io/v1\n\
         kind: ClusterIssuer\n\
         metadata:\n\
         \x20 name: ucloud-ca\n\
         spec:\n\
         \x20 acme:\n\
         \x20   server: {acme_url}\n\
         {eab_block}\
         \x20   privateKeySecretRef:\n\
         \x20     name: ucloud-acme-account-key\n\
         \x20   solvers:\n\
         \x20     - http01:\n\
         \x20         ingress:\n\
         \x20           ingressClassName: traefik\n"
    )
}

fn apply_ucloud_cluster_issuer(
    api_port: u16,
    acme_eab_kid: &str,
) -> Result<()> {
    let issuer_yaml =
        render_ucloud_cluster_issuer_yaml(api_port, acme_eab_kid);
    let issuer_path = Path::new("/etc/ucloud/cert-manager-issuer.yaml");
    write_file_mode(issuer_path, &issuer_yaml, 0o644)?;

    // Retry briefly while cert-manager-cainjector populates the webhook CA
    // bundle in ValidatingWebhookConfiguration.
    let mut last_err = String::new();
    for _ in 0..30 {
        match run_cmd(
            "k3s",
            &[
                "kubectl",
                "apply",
                "-f",
                "/etc/ucloud/cert-manager-issuer.yaml",
            ],
        ) {
            Ok(_) => return Ok(()),
            Err(err) => {
                last_err = err.to_string();
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
    bail!("timed out applying ClusterIssuer ucloud-ca: {last_err}")
}

fn persist_node_state(bundle: &BootstrapBundle) -> Result<()> {
    let node_dir = Path::new("/var/lib/ucloud/node");
    std::fs::create_dir_all(node_dir)?;
    write_file_mode(
        &node_dir.join("manifest.json"),
        &bundle.manifest.to_pretty_json()?,
        0o644,
    )?;
    write_file_mode(
        &node_dir.join("node.crt"),
        &bundle.node0_cert.chain_pem,
        0o644,
    )?;
    write_file_mode(
        &node_dir.join("node.key"),
        bundle
            .node0_cert
            .key_pem
            .as_deref()
            .context("missing node0 key")?,
        0o600,
    )?;

    let state = NodeStateFile {
        node_id: bundle.node0_id.clone(),
        hostname: bundle.config.node0.hostname.clone(),
        role: NodeRole::Controller,
        wireguard_ip: bundle.node0_wg_ip,
        wireguard_prefix_len: bundle
            .config
            .network
            .wireguard_cidr
            .prefix_len(),
        wireguard_port: bundle.config.network.wireguard_port,
        wireguard_private_key: bundle.node0_wg_private_key.clone(),
        peer_psks: BTreeMap::new(),
        applied_maintenance_policy: Some(bundle.config.maintenance.clone()),
        api_port: bundle.config.network.api_port,
        expose_api_port: bundle
            .config
            .network
            .expose_external_api
            .then_some(bundle.config.network.api_port),
        expose_public_ingress: bundle.config.network.expose_public_ingress,
        allow_breakglass_ssh: bundle.config.node0.keep_breakglass_ssh,
        applied_allow_breakglass_ssh: Some(
            bundle.config.node0.keep_breakglass_ssh,
        ),
    };
    write_file_mode(
        &node_dir.join("state.json"),
        &serde_json::to_string_pretty(&state)?,
        0o600,
    )?;
    Ok(())
}

pub fn install_clud_service(driver: &dyn OsDriver) -> Result<()> {
    let unit = "[Unit]\n\
                Description=Ulti-cloud Host OS and Node Agent\n\
                After=network-online.target wg-quick@wg0.service ucloud-nftables.service\n\
                Wants=network-online.target wg-quick@wg0.service\n\n\
                [Service]\n\
                ExecStart=/usr/local/bin/clud run --state-dir /var/lib/ucloud/node\n\
                Restart=always\n\
                RestartSec=5\n\n\
                [Install]\n\
                WantedBy=multi-user.target\n";
    driver.install_systemd_unit("clud.service", unit)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_indented_cluster_issuer_yaml() {
        let yaml = render_ucloud_cluster_issuer_yaml(8443, "ucloud-eab-test");
        assert!(yaml.contains("metadata:\n  name: ucloud-ca\n"));
        assert!(yaml.contains(
            "spec:\n  acme:\n    server: \
             https://ucloud-ctl-acme.cert-manager.svc.cluster.local:8443/acme/directory\n"
        ));
        assert!(yaml.contains("    externalAccountBinding:\n"));
        assert!(yaml.contains("      keyID: ucloud-eab-test\n"));
        assert!(yaml.contains("            ingressClassName: traefik\n"));

        let svc = render_acme_service_yaml(
            &[Ipv4Addr::new(10, 90, 0, 1), Ipv4Addr::new(10, 90, 0, 2)],
            8443,
        );
        assert!(svc.contains("kind: EndpointSlice\n"));
        assert!(svc.contains("kubernetes.io/service-name: ucloud-ctl-acme\n"));
        assert!(svc.contains("      - \"10.90.0.1\"\n"));
        assert!(svc.contains("      - \"10.90.0.2\"\n"));
        assert!(!svc.contains("kind: Endpoints\n"));
    }

    #[test]
    fn renders_secret_free_k3s_systemd_units() {
        let pod_cidr: ipnet::Ipv4Net = "10.91.0.0/16".parse().unwrap();
        let svc_cidr: ipnet::Ipv4Net = "10.92.0.0/16".parse().unwrap();
        let srv = render_k3s_server_unit(
            Ipv4Addr::new(10, 90, 0, 1),
            "acme.ucloud",
            pod_cidr,
            svc_cidr,
            None,
        );
        assert!(srv.contains("EnvironmentFile=-/etc/rancher/k3s/k3s.env"));
        assert!(srv.contains("--cluster-init"));
        assert!(srv.contains("wg-quick@wg0.service"));
        assert!(!srv.contains("K3S_TOKEN"));

        let res_cfg = render_k3s_reservations_config();
        assert!(res_cfg.contains("kube-reserved="));
        assert!(res_cfg.contains("system-reserved="));
        assert!(res_cfg.contains("memory.available<150Mi"));
        assert!(res_cfg.contains("nodefs.available<5%"));
        assert!(res_cfg.contains("imagefs.available<5%"));
        assert!(res_cfg.contains("nodefs.inodesFree<5%"));
        assert!(res_cfg.contains("tls-min-version=VersionTLS13"));

        let srv_tls = render_k3s_server_tls_config();
        assert!(srv_tls.contains("kube-apiserver-arg:"));
        assert!(srv_tls.contains("tls-min-version=VersionTLS13"));
        assert!(srv_tls.contains("etcd-arg:"));
        assert!(srv_tls.contains("tls-min-version=TLS1.3"));

        let agent = render_k3s_agent_unit(Ipv4Addr::new(10, 90, 0, 2));
        assert!(
            agent.contains("EnvironmentFile=-/etc/rancher/k3s/k3s-agent.env")
        );
        assert!(agent.contains("--node-ip=10.90.0.2"));
        assert!(!agent.contains("K3S_TOKEN"));
    }

    #[test]
    fn ensure_k3s_reservations_config_at_creates_is_idempotent_and_repairs_drift(
    ) {
        let tmp = std::env::temp_dir()
            .join(format!("clud-k3s-res-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let dropin = tmp.join("config.yaml.d/10-ucloud-reservations.yaml");

        // First call creates the missing drop-in (upgraded v0.1.0 node).
        assert!(ensure_k3s_reservations_config_at(&dropin).unwrap());
        assert_eq!(
            std::fs::read_to_string(&dropin).unwrap(),
            render_k3s_reservations_config()
        );

        // Second call is a no-op so k3s is not restarted on steady restarts.
        assert!(!ensure_k3s_reservations_config_at(&dropin).unwrap());

        // Drifted content is detected and repaired.
        std::fs::write(&dropin, "kubelet-arg: []\n").unwrap();
        assert!(ensure_k3s_reservations_config_at(&dropin).unwrap());
        assert_eq!(
            std::fs::read_to_string(&dropin).unwrap(),
            render_k3s_reservations_config()
        );

        let srv_tls = tmp.join("config.yaml.d/20-ucloud-server-tls.yaml");
        assert!(ensure_k3s_server_tls_config_at(&srv_tls).unwrap());
        assert!(!ensure_k3s_server_tls_config_at(&srv_tls).unwrap());
        assert_eq!(
            std::fs::read_to_string(&srv_tls).unwrap(),
            render_k3s_server_tls_config()
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ensure_etcd_unit_tls13_patches_legacy_unit_idempotently() {
        let tmp = std::env::temp_dir()
            .join(format!("clud-etcd-tls13-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let unit = tmp.join("ucloud-etcd.service");
        std::fs::write(
            &unit,
            "[Service]\nExecStart=/usr/local/bin/etcd \\\n  --client-cert-auth=true \\\n  --trusted-ca-file=/var/lib/ucloud/etcd/tls/ca.crt\n",
        )
        .unwrap();

        assert!(ensure_etcd_unit_tls13(&unit).unwrap());
        let patched = std::fs::read_to_string(&unit).unwrap();
        assert!(patched.contains("--tls-min-version=TLS1.3"));
        assert!(!ensure_etcd_unit_tls13(&unit).unwrap());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
