use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tracing::{info, warn};
use ucloud_api::build_pinned_client;
use ucloud_bundle::BootstrapBundle;
use ucloud_core::NodeRole;
use ucloud_pki::K3sCaBundle;

use crate::daemon::NodeStateFile;
use crate::os::{
    run_cmd, write_file_mode, FirewallSpec, OsDriver, UbuntuLtsDriver,
};

const ETCD_VERSION: &str = "v3.5.17";
const CERT_MANAGER_VERSION: &str = "v1.17.1";

/// Executes full zero-to-one Cluster 0 Node 0 bootstrap on Ubuntu 24.04 LTS.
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

    driver.configure_hostname(&bundle.config.node0.hostname)?;
    driver.configure_unattended_upgrades(&bundle.config.maintenance)?;

    ensure_system_user("ucloud")?;
    ensure_system_user("ucloud-etcd")?;
    std::fs::create_dir_all("/var/lib/ucloud")?;
    run_cmd("chmod", &["0755", "/var/lib/ucloud"])?;

    let prefix = bundle.config.network.wireguard_cidr.prefix_len();
    driver.configure_wireguard(
        bundle.node0_wg_ip,
        prefix,
        bundle.config.network.wireguard_port,
        &bundle.node0_wg_private_key,
        &bundle.manifest.bootstrap_cache.wireguard_peers,
    )?;

    driver.apply_firewall(&FirewallSpec {
        wireguard_port: bundle.config.network.wireguard_port,
        expose_api_port: bundle
            .config
            .network
            .expose_external_api
            .then_some(bundle.config.network.api_port),
        allow_breakglass_ssh: bundle.config.node0.keep_breakglass_ssh,
    })?;

    setup_ucloud_etcd(&driver, &bundle)?;
    setup_ucloud_ctl(&driver, &bundle)?;
    wait_for_ctl_health(&bundle).await?;
    setup_k3s_server(&bundle)?;

    if bundle.config.deploy_cert_manager {
        if let Err(err) = deploy_cert_manager(&bundle) {
            warn!(error = %err, "cert-manager deployment deferred");
        }
    }

    persist_node_state(&bundle)?;
    install_clud_service(&driver)?;

    // Shred bootstrap bundle now that secrets are installed in locked-down dirs.
    let _ = std::fs::remove_file(bundle_path);
    info!("Cluster 0 Node 0 bootstrap complete");
    Ok(())
}

fn ensure_system_user(name: &str) -> Result<()> {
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

fn setup_ucloud_etcd(
    driver: &dyn OsDriver,
    bundle: &BootstrapBundle,
) -> Result<()> {
    ensure_etcd_binary()?;
    let etcd_dir = Path::new("/var/lib/ucloud/etcd");
    let data_dir = etcd_dir.join("data");
    let cert_dir = etcd_dir.join("tls");
    std::fs::create_dir_all(&data_dir)?;
    std::fs::create_dir_all(&cert_dir)?;

    let ca_bundle = bundle.manifest.ca_bundle_pem();
    write_file_mode(&cert_dir.join("ca.crt"), &ca_bundle, 0o644)?;
    write_file_mode(
        &cert_dir.join("server.crt"),
        &bundle.etcd_server_cert.chain_pem,
        0o644,
    )?;
    write_file_mode(
        &cert_dir.join("server.key"),
        bundle
            .etcd_server_cert
            .key_pem
            .as_deref()
            .context("missing etcd server key")?,
        0o600,
    )?;
    write_file_mode(
        &cert_dir.join("peer.crt"),
        &bundle.etcd_peer_cert.chain_pem,
        0o644,
    )?;
    write_file_mode(
        &cert_dir.join("peer.key"),
        bundle
            .etcd_peer_cert
            .key_pem
            .as_deref()
            .context("missing etcd peer key")?,
        0o600,
    )?;
    run_cmd(
        "chown",
        &["-R", "ucloud-etcd:ucloud-etcd", "/var/lib/ucloud/etcd"],
    )?;
    run_cmd(
        "chmod",
        &["0700", "/var/lib/ucloud/etcd", "/var/lib/ucloud/etcd/data"],
    )?;

    let wg_ip = bundle.node0_wg_ip;
    let unit = format!(
        "[Unit]\n\
         Description=Ulti-cloud dedicated Cluster 0 etcd\n\
         After=network-online.target wg-quick@wg0.service\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         User=ucloud-etcd\n\
         Group=ucloud-etcd\n\
         Type=notify\n\
         ExecStart=/usr/local/bin/etcd \\\n\
           --name={hostname} \\\n\
           --data-dir=/var/lib/ucloud/etcd/data \\\n\
           --listen-client-urls=https://127.0.0.1:2399,https://{wg_ip}:2399 \\\n\
           --advertise-client-urls=https://{wg_ip}:2399 \\\n\
           --listen-peer-urls=https://{wg_ip}:2400 \\\n\
           --initial-advertise-peer-urls=https://{wg_ip}:2400 \\\n\
           --initial-cluster={hostname}=https://{wg_ip}:2400 \\\n\
           --initial-cluster-state=new \\\n\
           --client-cert-auth=true \\\n\
           --trusted-ca-file=/var/lib/ucloud/etcd/tls/ca.crt \\\n\
           --cert-file=/var/lib/ucloud/etcd/tls/server.crt \\\n\
           --key-file=/var/lib/ucloud/etcd/tls/server.key \\\n\
           --peer-client-cert-auth=true \\\n\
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
        hostname = bundle.config.node0.hostname,
    );
    driver.install_systemd_unit("ucloud-etcd.service", &unit)?;
    Ok(())
}

fn ensure_etcd_binary() -> Result<()> {
    if Path::new("/usr/local/bin/etcd").exists() {
        return Ok(());
    }
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "amd64",
    };
    let url = format!(
        "https://github.com/etcd-io/etcd/releases/download/\
         {ETCD_VERSION}/etcd-{ETCD_VERSION}-linux-{arch}.tar.gz"
    );
    info!(url = %url, "downloading upstream etcd binary");
    run_cmd(
        "bash",
        &[
            "-euo",
            "pipefail",
            "-c",
            &format!(
                "tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT; \
                 curl -fsSL '{url}' -o \"$tmp/etcd.tgz\"; \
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
    run_cmd("chown", &["-R", "ucloud:ucloud", "/var/lib/ucloud/ctl"])?;
    run_cmd("chmod", &["0700", "/var/lib/ucloud/ctl"])?;

    let api_port = bundle.config.network.api_port;
    let bind_addr = if bundle.config.network.expose_external_api {
        format!("0.0.0.0:{api_port}")
    } else {
        format!("{}:{api_port}", bundle.node0_wg_ip)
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
           --etcd-endpoint https://127.0.0.1:2399\n\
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

async fn wait_for_ctl_health(bundle: &BootstrapBundle) -> Result<()> {
    let client = build_pinned_client(&bundle.manifest.ca_bundle_pem())?;
    let url = format!(
        "https://127.0.0.1:{}/v1/health",
        bundle.config.network.api_port
    );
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
    bail!("timed out waiting for ucloud-ctl health at {url} ({last_err})\n{logs}");
}

fn setup_k3s_server(bundle: &BootstrapBundle) -> Result<()> {
    let k3s_parent_chain = format!(
        "{}{}",
        bundle.infra_ca.cert_pem,
        bundle.manifest.authoritative.root_ca_cert_pem
    );
    write_k3s_custom_cas(&bundle.k3s_cas, &k3s_parent_chain)?;
    let wg_ip = bundle.node0_wg_ip;
    let pod_cidr = bundle.config.network.pod_cidr;
    let svc_cidr = bundle.config.network.service_cidr;
    let token = &bundle.k3s_token;

    if !Path::new("/usr/local/bin/k3s").exists() {
        info!("installing k3s server with chained custom org CAs");
        let cmd = format!(
            "curl -sfL https://get.k3s.io | \
             INSTALL_K3S_EXEC='server --cluster-init \
             --node-ip={wg_ip} --advertise-address={wg_ip} \
             --flannel-iface=wg0 \
             --cluster-cidr={pod_cidr} --service-cidr={svc_cidr} \
             --tls-san={wg_ip} --tls-san=c0.{domain} \
             --write-kubeconfig-mode=0640' \
             K3S_TOKEN='{token}' sh -s -",
            domain = bundle.config.org_domain,
        );
        if let Err(err) = run_cmd("bash", &["-euo", "pipefail", "-c", &cmd]) {
            let logs = run_cmd(
                "journalctl",
                &["-u", "k3s", "--no-pager", "-n", "40"],
            )
            .unwrap_or_default();
            bail!("{err}\n{logs}");
        }
    }
    // Allow unprivileged `ucloud-ctl` to reconcile user namespaces.
    let _ = run_cmd("chmod", &["0755", "/etc/rancher", "/etc/rancher/k3s"]);
    let _ = run_cmd("chgrp", &["ucloud", "/etc/rancher/k3s/k3s.yaml"]);
    Ok(())
}

fn write_k3s_custom_cas(cas: &K3sCaBundle, org_chain: &str) -> Result<()> {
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

fn deploy_cert_manager(bundle: &BootstrapBundle) -> Result<()> {
    info!(
        version = CERT_MANAGER_VERSION,
        "deploying cert-manager on k3s"
    );
    let manifest_url = format!(
        "https://github.com/cert-manager/cert-manager/releases/download/\
         {CERT_MANAGER_VERSION}/cert-manager.yaml"
    );
    run_cmd("k3s", &["kubectl", "apply", "-f", &manifest_url])?;
    let _ = run_cmd(
        "k3s",
        &[
            "kubectl",
            "-n",
            "cert-manager",
            "rollout",
            "status",
            "deployment/cert-manager-webhook",
            "--timeout=180s",
        ],
    );

    let acme_url = format!(
        "https://{}:{}/acme/directory",
        bundle.node0_wg_ip, bundle.config.network.api_port
    );
    let issuer_yaml = format!(
        "apiVersion: cert-manager.io/v1\n\
         kind: ClusterIssuer\n\
         metadata:\n\
           name: ucloud-ca\n\
         spec:\n\
           acme:\n\
             server: {acme_url}\n\
             privateKeySecretRef:\n\
               name: ucloud-acme-account-key\n\
             solvers:\n\
               - http01:\n\
                   ingress:\n\
                     class: traefik\n"
    );
    let issuer_path = Path::new("/etc/ucloud/cert-manager-issuer.yaml");
    write_file_mode(issuer_path, &issuer_yaml, 0o644)?;
    run_cmd(
        "k3s",
        &[
            "kubectl",
            "apply",
            "-f",
            "/etc/ucloud/cert-manager-issuer.yaml",
        ],
    )?;
    Ok(())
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
                After=network-online.target wg-quick@wg0.service\n\
                Wants=network-online.target\n\n\
                [Service]\n\
                ExecStart=/usr/local/bin/clud run --state-dir /var/lib/ucloud/node\n\
                Restart=always\n\
                RestartSec=5\n\n\
                [Install]\n\
                WantedBy=multi-user.target\n";
    driver.install_systemd_unit("clud.service", unit)?;
    Ok(())
}
