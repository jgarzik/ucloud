use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use ucloud_api::{
    build_mtls_client, CertRenewRequest, NodeHeartbeatRequest,
    NodeHeartbeatResponse,
};
use ucloud_core::{MaintenancePolicy, NodeId, NodeRole};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::{cert_needs_renewal, generate_p384_csr, IssuedCertBundle};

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

    let mut needs_startup_reconcile = true;
    loop {
        match heartbeat_once(
            &driver,
            state_dir,
            &state_path,
            &mut state,
            needs_startup_reconcile,
        )
        .await
        {
            Ok(reconciled) => {
                if reconciled {
                    needs_startup_reconcile = false;
                }
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "heartbeat reconciliation failed; will retry"
                );
            }
        }
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }
}

async fn heartbeat_once(
    driver: &dyn OsDriver,
    state_dir: &Path,
    state_path: &Path,
    state: &mut NodeStateFile,
    force_reconcile: bool,
) -> Result<bool> {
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
            force_reconcile,
        )?;
        if cert_needs_renewal(&cert_pem, Utc::now()) {
            if let Err(err) =
                renew_node_cert(&client, ep, state_dir, state).await
            {
                warn!(error = %err, "automatic node certificate renewal failed");
            }
        }
        return Ok(true);
    }
    Ok(false)
}

async fn renew_node_cert(
    client: &reqwest::Client,
    endpoint: &str,
    state_dir: &Path,
    state: &NodeStateFile,
) -> Result<()> {
    let (csr_pem, new_key_pem) = generate_p384_csr(&state.hostname, &[], &[])?;
    let url = format!(
        "{}/v1/nodes/{}/renew",
        endpoint.trim_end_matches('/'),
        state.node_id
    );
    let resp = client
        .post(&url)
        .json(&CertRenewRequest { csr_pem })
        .send()
        .await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("{url} returned {status}: {body}");
    }
    let renewed: IssuedCertBundle = resp.json().await?;
    write_file_mode(&state_dir.join("node.crt"), &renewed.chain_pem, 0o644)?;
    write_file_mode(&state_dir.join("node.key"), &new_key_pem, 0o600)?;
    info!(
        node_id = %state.node_id,
        serial = %renewed.serial_hex,
        expires = %renewed.expires_at,
        "automatically rotated node mTLS certificate"
    );
    Ok(())
}

fn apply_heartbeat_response(
    driver: &dyn OsDriver,
    manifest_path: &Path,
    state_path: &Path,
    current_manifest: &GlobalManifest,
    state: &mut NodeStateFile,
    body: NodeHeartbeatResponse,
    force_reconcile: bool,
) -> Result<()> {
    // Authoritative replacement (not insert-only merge) so revoked peer PSKs
    // are pruned immediately and never cause endless wg0 rewrites.
    let psks_changed = body.peer_psks != state.peer_psks;
    let manifest_advanced = body.manifest.bootstrap_cache.revision
        > current_manifest.bootstrap_cache.revision
        || body.manifest.authoritative.revision
            > current_manifest.authoritative.revision;

    // Apply all OS mutations BEFORE committing updated state.json and
    // manifest.json so any transient failure (for example wg syncconf or
    // nftables error) is automatically retried on the next heartbeat.
    let policy_changed = body
        .maintenance_policy
        .as_ref()
        .is_some_and(|p| state.applied_maintenance_policy.as_ref() != Some(p));
    if policy_changed {
        if let Some(policy) = &body.maintenance_policy {
            driver.configure_unattended_upgrades(policy)?;
        }
    }

    if force_reconcile || manifest_advanced || psks_changed {
        driver.configure_wireguard(
            state.wireguard_ip,
            state.wireguard_prefix_len,
            state.wireguard_port,
            &state.wireguard_private_key,
            &body.wireguard_peers,
            &body.peer_psks,
        )?;
        if force_reconcile || manifest_advanced {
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

    // Commit state.json and manifest.json only AFTER OS reconciliation succeeds.
    if manifest_advanced {
        write_file_mode(
            manifest_path,
            &body.manifest.to_pretty_json()?,
            0o644,
        )?;
    }
    let mut state_dirty = false;
    if psks_changed {
        state.peer_psks = body.peer_psks;
        state_dirty = true;
    }
    if policy_changed {
        state.applied_maintenance_policy = body.maintenance_policy;
        state_dirty = true;
    }
    if state_dirty {
        write_file_mode(
            state_path,
            &serde_json::to_string_pretty(state)?,
            0o600,
        )?;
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ucloud_bundle::init_organization;
    use ucloud_core::{ClusterConfig, NodeCapabilities, WireGuardPeer};

    use super::*;

    struct CountingDriver {
        wg_calls: AtomicUsize,
        fail_wg_calls: AtomicUsize,
    }

    impl OsDriver for CountingDriver {
        fn configure_hostname(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn configure_unattended_upgrades(
            &self,
            _: &MaintenancePolicy,
        ) -> Result<()> {
            Ok(())
        }
        fn apply_firewall(&self, _: &FirewallSpec) -> Result<()> {
            Ok(())
        }
        fn configure_wireguard(
            &self,
            _: Ipv4Addr,
            _: u8,
            _: u16,
            _: &str,
            _: &[WireGuardPeer],
            _: &BTreeMap<NodeId, String>,
        ) -> Result<()> {
            self.wg_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_wg_calls.load(Ordering::SeqCst) > 0 {
                self.fail_wg_calls.fetch_sub(1, Ordering::SeqCst);
                anyhow::bail!("simulated wg syncconf failure");
            }
            Ok(())
        }
        fn install_systemd_unit(&self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
        fn collect_capabilities(&self) -> NodeCapabilities {
            NodeCapabilities::default()
        }
        fn is_k3s_active(&self, _: NodeRole) -> bool {
            true
        }
        fn read_boot_id(&self) -> Option<String> {
            None
        }
        fn detect_reboot_required(&self) -> (bool, Vec<String>) {
            (false, Vec::new())
        }
        fn trigger_reboot(&self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn deleted_peer_psk_prunes_cleanly_without_endless_wg_rewrites() {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let tmp = std::env::temp_dir()
            .join(format!("clud-psk-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let manifest_path = tmp.join("manifest.json");
        let state_path = tmp.join("state.json");

        let peer_id = NodeId::new();
        let mut initial_psks = BTreeMap::new();
        initial_psks.insert(peer_id, "OLD_PSK".to_string());
        let mut state = NodeStateFile {
            node_id: init.bootstrap_bundle.node0_id.clone(),
            hostname: "node1".into(),
            role: NodeRole::Controller,
            wireguard_ip: Ipv4Addr::new(10, 90, 0, 1),
            wireguard_prefix_len: 16,
            wireguard_port: 51820,
            wireguard_private_key: "PRIV".into(),
            peer_psks: initial_psks,
            applied_maintenance_policy: Some(cfg.maintenance),
            api_port: 8443,
            expose_api_port: None,
            expose_public_ingress: false,
            allow_breakglass_ssh: false,
        };
        let driver = CountingDriver {
            wg_calls: AtomicUsize::new(0),
            fail_wg_calls: AtomicUsize::new(0),
        };
        let empty_hb = || NodeHeartbeatResponse {
            manifest: init.manifest.clone(),
            wireguard_peers: Vec::new(),
            peer_psks: BTreeMap::new(),
            reboot_lease_granted: false,
            reboot_lock_id: None,
            maintenance_policy: None,
        };

        // 1st heartbeat with deleted PSK prunes state.peer_psks and reconciles
        // wg0 exactly once.
        apply_heartbeat_response(
            &driver,
            &manifest_path,
            &state_path,
            &init.manifest,
            &mut state,
            empty_hb(),
            false,
        )
        .unwrap();
        assert!(state.peer_psks.is_empty());
        assert_eq!(driver.wg_calls.load(Ordering::SeqCst), 1);

        // 2nd identical heartbeat must NOT rewrite wg0 again!
        apply_heartbeat_response(
            &driver,
            &manifest_path,
            &state_path,
            &init.manifest,
            &mut state,
            empty_hb(),
            false,
        )
        .unwrap();
        assert_eq!(driver.wg_calls.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn failed_wg_reconcile_does_not_commit_state_so_next_heartbeat_retries() {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let tmp = std::env::temp_dir()
            .join(format!("clud-retry-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let manifest_path = tmp.join("manifest.json");
        let state_path = tmp.join("state.json");
        std::fs::write(
            &manifest_path,
            init.manifest.to_pretty_json().unwrap(),
        )
        .unwrap();

        let peer_id = NodeId::new();
        let mut next_psks = BTreeMap::new();
        next_psks.insert(peer_id, "NEW_PSK".to_string());

        let mut state = NodeStateFile {
            node_id: init.bootstrap_bundle.node0_id.clone(),
            hostname: "node1".into(),
            role: NodeRole::Controller,
            wireguard_ip: Ipv4Addr::new(10, 90, 0, 1),
            wireguard_prefix_len: 16,
            wireguard_port: 51820,
            wireguard_private_key: "PRIV".into(),
            peer_psks: BTreeMap::new(),
            applied_maintenance_policy: Some(cfg.maintenance),
            api_port: 8443,
            expose_api_port: None,
            expose_public_ingress: false,
            allow_breakglass_ssh: false,
        };
        let driver = CountingDriver {
            wg_calls: AtomicUsize::new(0),
            fail_wg_calls: AtomicUsize::new(1),
        };
        let hb = || NodeHeartbeatResponse {
            manifest: init.manifest.clone(),
            wireguard_peers: Vec::new(),
            peer_psks: next_psks.clone(),
            reboot_lease_granted: false,
            reboot_lock_id: None,
            maintenance_policy: None,
        };

        // 1st attempt fails inside configure_wireguard.
        let res1 = apply_heartbeat_response(
            &driver,
            &manifest_path,
            &state_path,
            &init.manifest,
            &mut state,
            hb(),
            false,
        );
        assert!(res1.is_err());
        assert_eq!(driver.wg_calls.load(Ordering::SeqCst), 1);

        // 2nd attempt MUST still see the pending PSK delta and retry wg0!
        apply_heartbeat_response(
            &driver,
            &manifest_path,
            &state_path,
            &init.manifest,
            &mut state,
            hb(),
            false,
        )
        .unwrap();
        assert_eq!(driver.wg_calls.load(Ordering::SeqCst), 2);
        assert_eq!(state.peer_psks, next_psks);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
