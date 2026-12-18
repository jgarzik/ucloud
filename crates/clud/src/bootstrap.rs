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

const ETCD_VERSION: &str = "v3.5.17";
const ETCD_SHA256_AMD64: &str =
    "eff6ac621d41711085d0f38fab17d8fa3705f6326c3ff11301a1f5a71fc94edd";
const ETCD_SHA256_ARM64: &str =
    "7d717a62520bf39fa1115dfbb1df79479ff74b5eda0914f4132bfa60a48b9549";
const CERT_MANAGER_VERSION: &str = "v1.17.1";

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
        "{}=https://{}:2400",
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
        bundle.node0_wg_ip,
        &bundle.config.org_domain,
        bundle.config.network.pod_cidr,
        bundle.config.network.service_cidr,
        &bundle.k3s_token,
    )?;

    if bundle.config.deploy_cert_manager {
        if let Err(err) = deploy_cert_manager_with_org_ca(
            &bundle.manifest,
            bundle.node0_wg_ip,
            bundle.config.network.api_port,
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
           --listen-client-urls=https://127.0.0.1:2399,https://{wg_ip}:2399 \\\n\
           --advertise-client-urls=https://{wg_ip}:2399 \\\n\
           --listen-peer-urls=https://{wg_ip}:2400 \\\n\
           --initial-advertise-peer-urls=https://{wg_ip}:2400 \\\n\
           --initial-cluster={cluster} \\\n\
           --initial-cluster-state={state} \\\n\
           --client-cert-auth=true \\\n\
           --client-cert-allowed-cn=ucloud-etcd-client \\\n\
           --trusted-ca-file=/var/lib/ucloud/etcd/tls/ca.crt \\\n\
           --cert-file=/var/lib/ucloud/etcd/tls/server.crt \\\n\
           --key-file=/var/lib/ucloud/etcd/tls/server.key \\\n\
           --peer-client-cert-auth=true \\\n\
           --peer-client-cert-allowed-cn=ucloud-etcd-peer \\\n\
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

pub fn install_k3s_primary(
    wg_ip: Ipv4Addr,
    org_domain: &str,
    pod_cidr: ipnet::Ipv4Net,
    svc_cidr: ipnet::Ipv4Net,
    token: &str,
) -> Result<()> {
    if !Path::new("/usr/local/bin/k3s").exists() {
        info!("installing k3s server with chained custom org CAs");
        let cmd = format!(
            "curl -sfL https://get.k3s.io | \
             INSTALL_K3S_EXEC='server --cluster-init \
             --node-ip={wg_ip} --advertise-address={wg_ip} \
             --flannel-iface=wg0 \
             --cluster-cidr={pod_cidr} --service-cidr={svc_cidr} \
             --tls-san={wg_ip} --tls-san=c0.{org_domain} \
             --write-kubeconfig-mode=0640' \
             K3S_TOKEN='{token}' sh -s -"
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
    let _ = run_cmd("chmod", &["0755", "/etc/rancher", "/etc/rancher/k3s"]);
    let _ = run_cmd("chgrp", &["ucloud", "/etc/rancher/k3s/k3s.yaml"]);
    install_k3s_wg_dropin("k3s")?;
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
/// trust store (`SSL_CERT_FILE`), and configures the `ucloud-ca` ClusterIssuer.
pub fn deploy_cert_manager_with_org_ca(
    manifest: &GlobalManifest,
    node0_wg_ip: Ipv4Addr,
    api_port: u16,
) -> Result<()> {
    info!(
        version = CERT_MANAGER_VERSION,
        "deploying cert-manager with Org Root CA trust"
    );
    let manifest_url = format!(
        "https://github.com/cert-manager/cert-manager/releases/download/\
         {CERT_MANAGER_VERSION}/cert-manager.yaml"
    );
    run_cmd("k3s", &["kubectl", "apply", "-f", &manifest_url])?;
    patch_cert_manager_org_ca(manifest)?;
    apply_ucloud_cluster_issuer(node0_wg_ip, api_port)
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
    node0_wg_ip: Ipv4Addr,
    api_port: u16,
) -> String {
    let acme_url = format!("https://{node0_wg_ip}:{api_port}/acme/directory");
    format!(
        concat!(
            "apiVersion: cert-manager.io/v1\n",
            "kind: ClusterIssuer\n",
            "metadata:\n",
            "  name: ucloud-ca\n",
            "spec:\n",
            "  acme:\n",
            "    server: {acme_url}\n",
            "    privateKeySecretRef:\n",
            "      name: ucloud-acme-account-key\n",
            "    solvers:\n",
            "      - http01:\n",
            "          ingress:\n",
            "            ingressClassName: traefik\n",
        ),
        acme_url = acme_url,
    )
}

fn apply_ucloud_cluster_issuer(
    node0_wg_ip: Ipv4Addr,
    api_port: u16,
) -> Result<()> {
    let issuer_yaml = render_ucloud_cluster_issuer_yaml(node0_wg_ip, api_port);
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
        let yaml = render_ucloud_cluster_issuer_yaml(
            Ipv4Addr::new(10, 90, 0, 1),
            8443,
        );
        assert!(yaml.contains("metadata:\n  name: ucloud-ca\n"));
        assert!(yaml.contains(
            "spec:\n  acme:\n    server: https://10.90.0.1:8443/acme/directory\n"
        ));
        assert!(yaml.contains("            ingressClassName: traefik\n"));
    }
}
