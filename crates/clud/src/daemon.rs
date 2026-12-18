use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use ucloud_api::{
    build_mtls_client, NodeHeartbeatRequest, NodeHeartbeatResponse,
};
use ucloud_core::{MaintenancePolicy, NodeId, NodeRole};
use ucloud_manifest::GlobalManifest;

use crate::os::{
    firewall_peer_sets, write_file_mode, FirewallSpec, OsDriver,
    UbuntuLtsDriver,
};

const fn default_api_port() -> u16 {
    8443
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStateFile {
    pub node_id: NodeId,
    pub hostname: String,
    pub role: NodeRole,
    pub wireguard_ip: Ipv4Addr,
    pub wireguard_prefix_len: u8,
    pub wireguard_port: u16,
    pub wireguard_private_key: String,
    #[serde(default)]
    pub peer_psks: BTreeMap<NodeId, String>,
    #[serde(default)]
    pub applied_maintenance_policy: Option<MaintenancePolicy>,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    #[serde(default)]
    pub expose_api_port: Option<u16>,
    #[serde(default)]
    pub expose_public_ingress: bool,
    #[serde(default)]
    pub allow_breakglass_ssh: bool,
}

/// Runs the continuous node reconciliation and heartbeat loop.
pub async fn run_daemon(state_dir: &Path, interval_secs: u64) -> Result<()> {
    let driver = UbuntuLtsDriver;
    let state_path = state_dir.join("state.json");
    let state_raw =
        std::fs::read_to_string(&state_path).context("reading state.json")?;
    let mut state: NodeStateFile = serde_json::from_str(&state_raw)?;

    info!(
        node_id = %state.node_id,
        hostname = %state.hostname,
        "clud node daemon active"
    );

    loop {
        if let Err(err) =
            heartbeat_once(&driver, state_dir, &state_path, &mut state).await
        {
            warn!(error = %err, "heartbeat reconciliation failed; will retry");
        }
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }
}

async fn heartbeat_once(
    driver: &dyn OsDriver,
    state_dir: &Path,
    state_path: &Path,
    state: &mut NodeStateFile,
) -> Result<()> {
    let manifest_path = state_dir.join("manifest.json");
    let current_manifest =
        GlobalManifest::from_json(&std::fs::read_to_string(&manifest_path)?)?;
    let cert_pem = std::fs::read_to_string(state_dir.join("node.crt"))?;
    let key_pem = std::fs::read_to_string(state_dir.join("node.key"))?;

    let client = build_mtls_client(
        &current_manifest.ca_bundle_pem(),
        &cert_pem,
        &key_pem,
    )?;

    let capabilities = driver.collect_capabilities();
    let k3s_ready =
        capabilities.k3s_version.is_some() && driver.is_k3s_active(state.role);
    let boot_id = driver.read_boot_id();
    let (reboot_required, reboot_required_pkgs) =
        driver.detect_reboot_required();
    let req = NodeHeartbeatRequest {
        capabilities,
        k3s_ready,
        boot_id,
        reboot_required,
        reboot_required_pkgs,
    };

    for ep in &current_manifest.bootstrap_cache.cluster0_endpoints {
        let url = format!(
            "{}/v1/nodes/{}/heartbeat",
            ep.trim_end_matches('/'),
            state.node_id
        );
        let Ok(resp) = client.post(&url).json(&req).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let body: NodeHeartbeatResponse = resp.json().await?;
        current_manifest.verify_update(&body.manifest)?;
        apply_heartbeat_response(
            driver,
            &manifest_path,
            state_path,
            &current_manifest,
            state,
            body,
        )?;
        return Ok(());
    }
    Ok(())
}

fn apply_heartbeat_response(
    driver: &dyn OsDriver,
    manifest_path: &Path,
    state_path: &Path,
    current_manifest: &GlobalManifest,
    state: &mut NodeStateFile,
    body: NodeHeartbeatResponse,
) -> Result<()> {
    let psks_changed =
        body.peer_psks != state.peer_psks && !body.peer_psks.is_empty();
    let manifest_advanced = body.manifest.bootstrap_cache.revision
        > current_manifest.bootstrap_cache.revision
        || body.manifest.authoritative.revision
            > current_manifest.authoritative.revision;

    let mut state_dirty = false;
    if psks_changed {
        for (peer_id, psk) in body.peer_psks {
            state.peer_psks.insert(peer_id, psk);
        }
        state_dirty = true;
    }

    if let Some(policy) = body.maintenance_policy {
        if state.applied_maintenance_policy.as_ref() != Some(&policy) {
            driver.configure_unattended_upgrades(&policy)?;
            state.applied_maintenance_policy = Some(policy);
            state_dirty = true;
        }
    }

    if state_dirty {
        write_file_mode(
            state_path,
            &serde_json::to_string_pretty(state)?,
            0o600,
        )?;
    }

    if manifest_advanced || psks_changed {
        write_file_mode(
            manifest_path,
            &body.manifest.to_pretty_json()?,
            0o644,
        )?;
        driver.configure_wireguard(
            state.wireguard_ip,
            state.wireguard_prefix_len,
            state.wireguard_port,
            &state.wireguard_private_key,
            &body.wireguard_peers,
            &state.peer_psks,
        )?;
        if manifest_advanced {
            let (controller_wg_ips, cluster_node_wg_ips) =
                firewall_peer_sets(&body.wireguard_peers);
            driver.apply_firewall(&FirewallSpec {
                wireguard_port: state.wireguard_port,
                api_port: state.api_port,
                expose_api_port: state.expose_api_port,
                expose_public_ingress: state.expose_public_ingress,
                allow_breakglass_ssh: state.allow_breakglass_ssh,
                controller_wg_ips,
                cluster_node_wg_ips,
            })?;
        }
    }

    if body.reboot_lease_granted {
        info!(
            lock_id = ?body.reboot_lock_id,
            "received coordinated reboot lease from Cluster 0"
        );
        driver.trigger_reboot()?;
    }
    Ok(())
}
