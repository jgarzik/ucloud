use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tracing::{info, warn};
use ucloud_api::{build_pinned_client, NodeJoinRequest, NodeJoinResponse};
use ucloud_bundle::NodeJoinBundle;
use ucloud_core::{MaintenancePolicy, NodeId, NodeRole};
use ucloud_pki::{generate_p384_csr, PqPskKeypair, WireGuardKeypair};

use crate::bootstrap::install_clud_service;
use crate::daemon::NodeStateFile;
use crate::os::{
    firewall_peer_sets, install_k3s_wg_dropin, run_cmd, write_file_mode,
    FirewallSpec, OsDriver, UbuntuLtsDriver,
};

/// Joins a worker node to Cluster 0 using a signed single-use `NodeJoinBundle`.
pub async fn run_join(bundle_path: &Path) -> Result<()> {
    let raw = std::fs::read_to_string(bundle_path)
        .with_context(|| format!("reading {}", bundle_path.display()))?;
    let bundle: NodeJoinBundle = serde_json::from_str(&raw)?;
    bundle
        .manifest
        .verify()
        .context("Global Manifest verification failed before join")?;

    let driver = UbuntuLtsDriver;
    info!(
        hostname = %bundle.hostname,
        wg_ip = %bundle.assigned_wg_ip,
        role = ?bundle.role,
        "joining node to Ulti-cloud"
    );

    driver.configure_hostname(&bundle.hostname)?;
    driver.configure_unattended_upgrades(&MaintenancePolicy::default())?;

    let wg_kp = WireGuardKeypair::generate();
    let pq_kp = PqPskKeypair::generate();
    let (csr_pem, node_key_pem) =
        generate_p384_csr(&bundle.hostname, &[], &[])?;

    let mut peer_psks: BTreeMap<NodeId, String> = BTreeMap::new();
    driver.configure_wireguard(
        bundle.assigned_wg_ip,
        bundle.wireguard_prefix_len,
        bundle.wireguard_port,
        &wg_kp.private_key_b64,
        &bundle.manifest.bootstrap_cache.wireguard_peers,
        &peer_psks,
    )?;

    let (controller_wg_ips, cluster_node_wg_ips) =
        firewall_peer_sets(&bundle.manifest.bootstrap_cache.wireguard_peers);
    driver.apply_firewall(&FirewallSpec {
        wireguard_port: bundle.wireguard_port,
        api_port: 8443,
        expose_api_port: None,
        expose_public_ingress: false,
        allow_breakglass_ssh: bundle.keep_breakglass_ssh,
        controller_wg_ips,
        cluster_node_wg_ips,
    })?;

    let capabilities = driver.collect_capabilities();
    let join_req = NodeJoinRequest {
        join_token: bundle.join_token.clone(),
        csr_pem,
        wireguard_pubkey: wg_kp.public_key_b64.clone(),
        endpoint: None,
        pq_encapsulation_key_b64: Some(pq_kp.encapsulation_key_b64()),
        capabilities,
    };

    let joined = submit_join(&bundle, &join_req).await?;
    bundle.manifest.verify_update(&joined.manifest)?;

    if let Some(ct) = &joined.pq_psk_ciphertext_b64 {
        let psk = pq_kp.decapsulate_wg_psk(ct)?;
        for peer in &joined.wireguard_peers {
            if peer.is_relay {
                peer_psks.insert(peer.node_id.clone(), psk.to_string());
            }
        }
        info!("configured FIPS 203 ML-KEM-1024 WireGuard PSK with Cluster 0");
    }

    driver.configure_wireguard(
        bundle.assigned_wg_ip,
        bundle.wireguard_prefix_len,
        bundle.wireguard_port,
        &wg_kp.private_key_b64,
        &joined.wireguard_peers,
        &peer_psks,
    )?;
    let (joined_ctrls, joined_nodes) =
        firewall_peer_sets(&joined.wireguard_peers);
    driver.apply_firewall(&FirewallSpec {
        wireguard_port: bundle.wireguard_port,
        api_port: 8443,
        expose_api_port: None,
        expose_public_ingress: false,
        allow_breakglass_ssh: bundle.keep_breakglass_ssh,
        controller_wg_ips: joined_ctrls,
        cluster_node_wg_ips: joined_nodes,
    })?;

    persist_joined_node(
        &bundle,
        &joined,
        &node_key_pem,
        &wg_kp.private_key_b64,
        peer_psks,
    )?;

    wait_for_wg_k3s(&joined.k3s_server_url).await;
    install_k3s_worker(
        bundle.role,
        bundle.assigned_wg_ip,
        &joined.k3s_server_url,
        &joined.k3s_token,
    )?;
    install_clud_service(&driver)?;

    let _ = std::fs::remove_file(bundle_path);
    info!("node join complete");
    Ok(())
}

fn persist_joined_node(
    bundle: &NodeJoinBundle,
    joined: &NodeJoinResponse,
    node_key_pem: &str,
    wg_private_key: &str,
    peer_psks: BTreeMap<NodeId, String>,
) -> Result<()> {
    let node_dir = Path::new("/var/lib/ucloud/node");
    std::fs::create_dir_all(node_dir)?;
    write_file_mode(
        &node_dir.join("manifest.json"),
        &joined.manifest.to_pretty_json()?,
        0o644,
    )?;
    write_file_mode(
        &node_dir.join("node.crt"),
        &joined.node_cert.chain_pem,
        0o644,
    )?;
    write_file_mode(&node_dir.join("node.key"), node_key_pem, 0o600)?;

    let state = NodeStateFile {
        node_id: bundle.node_id.clone(),
        hostname: bundle.hostname.clone(),
        role: bundle.role,
        wireguard_ip: bundle.assigned_wg_ip,
        wireguard_prefix_len: bundle.wireguard_prefix_len,
        wireguard_port: bundle.wireguard_port,
        wireguard_private_key: wg_private_key.to_string(),
        peer_psks,
        applied_maintenance_policy: None,
        api_port: 8443,
        expose_api_port: None,
        expose_public_ingress: false,
        allow_breakglass_ssh: bundle.keep_breakglass_ssh,
    };
    write_file_mode(
        &node_dir.join("state.json"),
        &serde_json::to_string_pretty(&state)?,
        0o600,
    )
}

/// Submits the join request to Cluster 0, preferring external bootstrap
/// endpoints first (before `wg0` peer handshake completes) with retry/backoff.
async fn submit_join(
    bundle: &NodeJoinBundle,
    req: &NodeJoinRequest,
) -> Result<NodeJoinResponse> {
    let client = build_pinned_client(&bundle.manifest.ca_bundle_pem())?;
    let mut endpoints =
        bundle.manifest.bootstrap_cache.cluster0_endpoints.clone();
    // Try external/LAN endpoints before WireGuard IPs to avoid waiting on an
    // unpeered wg0 tunnel during initial enrollment.
    endpoints.reverse();

    let mut last_err = String::new();
    for attempt in 1..=6 {
        for ep in &endpoints {
            let url = format!("{}/v1/nodes/join", ep.trim_end_matches('/'));
            match client.post(&url).json(req).send().await {
                Ok(resp) if resp.status().is_success() => {
                    return Ok(resp.json::<NodeJoinResponse>().await?);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    last_err = format!("{url} returned {status}: {body}");
                    warn!(attempt, error = %last_err, "join attempt rejected");
                }
                Err(err) => {
                    last_err = format!("{url}: {err}");
                    warn!(attempt, error = %last_err, "join endpoint unreachable");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    bail!("failed to join any Cluster 0 endpoint: {last_err}");
}

async fn wait_for_wg_k3s(server_url: &str) {
    let addr = server_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    for _ in 0..30 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    warn!(addr, "k3s server over wg0 not yet reachable; continuing");
}

fn install_k3s_worker(
    role: NodeRole,
    wg_ip: std::net::Ipv4Addr,
    server_url: &str,
    k3s_token: &str,
) -> Result<()> {
    if Path::new("/usr/local/bin/k3s").exists() {
        return Ok(());
    }
    let subcmd = match role {
        NodeRole::Controller => "server",
        NodeRole::Worker => "agent",
    };
    let cmd = format!(
        "curl -sfL https://get.k3s.io | \
         K3S_URL='{server_url}' K3S_TOKEN='{k3s_token}' \
         INSTALL_K3S_EXEC='{subcmd} --node-ip={wg_ip} --flannel-iface=wg0' \
         sh -s -"
    );
    run_cmd("bash", &["-euo", "pipefail", "-c", &cmd])?;
    let unit_name = match role {
        NodeRole::Controller => "k3s",
        NodeRole::Worker => "k3s-agent",
    };
    install_k3s_wg_dropin(unit_name)?;
    Ok(())
}
