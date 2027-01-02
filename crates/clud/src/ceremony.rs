use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use ucloud_bundle::{
    BootstrapBundle, ControllerApplyPayload, ControllerCsrReport,
};
use ucloud_core::{NodeRole, OrgId, PrincipalId, PrincipalKind, Role};
use ucloud_pki::{
    generate_k3s_cas_from_infra, generate_sub_ca_csr, issue_infra_cert,
    sign_user_csr, CaMaterial, InfraCertRequest, PqPskKeypair,
    UserCertRequest, WireGuardKeypair,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::bootstrap::{
    deploy_cert_manager_with_org_ca, ensure_system_user, install_clud_service,
    install_k3s_ha_server, install_k3s_primary, install_ucloud_ctl_unit,
    setup_ucloud_etcd_unit, wait_for_ctl_health, write_k3s_custom_cas,
    EtcdUnitParams,
};
use crate::claim::{claim_unused_disks, occasion_for};
use crate::daemon::NodeStateFile;
use crate::os::{
    firewall_peer_sets, run_cmd, write_bytes_mode, write_file_mode,
    FirewallSpec, OsDriver, UbuntuLtsDriver,
};

const NODE_STATE_DIR: &str = "/var/lib/ucloud/node";
const PENDING_KEYS_PATH: &str = "/var/lib/ucloud/ctl/pending-keys.json";

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PendingControllerKeys {
    #[zeroize(skip)]
    org_id: OrgId,
    hostname: String,
    identity_ca_key_pem: String,
    infra_ca_key_pem: String,
    wireguard_private_key: String,
    wireguard_public_key: String,
}

/// Stage 2a: generates online CA and WireGuard private keys locally on the
/// controller server and writes ONLY public CSRs + pubkeys to `output_path`.
pub fn run_keygen_controller(
    org_id: &OrgId,
    hostname: &str,
    output_path: &Path,
) -> Result<()> {
    ensure_system_user("ucloud")?;
    ensure_system_user("ucloud-etcd")?;
    std::fs::create_dir_all("/var/lib/ucloud/ctl")?;
    run_cmd("chmod", &["0755", "/var/lib/ucloud"])?;

    let (identity_csr, identity_key) =
        generate_sub_ca_csr(&format!("{hostname} User Identity CA"), org_id)?;
    let (infra_csr, infra_key) =
        generate_sub_ca_csr(&format!("{hostname} Infrastructure CA"), org_id)?;
    let wg_kp = WireGuardKeypair::generate();
    let pq_kp = PqPskKeypair::generate();

    let pending = PendingControllerKeys {
        org_id: org_id.clone(),
        hostname: hostname.to_string(),
        identity_ca_key_pem: identity_key,
        infra_ca_key_pem: infra_key,
        wireguard_private_key: wg_kp.private_key_b64.clone(),
        wireguard_public_key: wg_kp.public_key_b64.clone(),
    };
    write_file_mode(
        Path::new(PENDING_KEYS_PATH),
        &serde_json::to_string_pretty(&pending)?,
        0o600,
    )?;

    let report = ControllerCsrReport {
        version: 1,
        org_id: org_id.clone(),
        hostname: hostname.to_string(),
        identity_ca_csr_pem: identity_csr,
        infra_ca_csr_pem: infra_csr,
        wireguard_pubkey: wg_kp.public_key_b64.clone(),
        pq_encapsulation_key_b64: pq_kp.encapsulation_key_b64(),
    };
    write_file_mode(
        output_path,
        &serde_json::to_string_pretty(&report)?,
        0o644,
    )?;
    info!(
        hostname,
        "generated controller CA and WireGuard keys locally (CSR-only export)"
    );
    Ok(())
}

/// Stage 2b: combines locally generated private keys with admin-signed public
/// CA certs + Global Manifest and starts the full Cluster 0 stack (either
/// primary `node1` or HA Raft secondary controller `node2`/`node3`).
pub async fn run_apply_controller(payload_path: &Path) -> Result<()> {
    let payload: ControllerApplyPayload = serde_json::from_str(
        &std::fs::read_to_string(payload_path)
            .with_context(|| format!("reading {}", payload_path.display()))?,
    )?;
    payload
        .manifest
        .verify()
        .context("Global Manifest verification failed in apply-controller")?;

    let pending: PendingControllerKeys = serde_json::from_str(
        &std::fs::read_to_string(PENDING_KEYS_PATH)
            .context("reading local pending-keys.json")?,
    )?;

    let identity_ca = CaMaterial {
        cert_pem: payload.identity_ca_cert_pem.clone(),
        key_pem: pending.identity_ca_key_pem.clone(),
    };
    let infra_ca = CaMaterial {
        cert_pem: payload.infra_ca_cert_pem.clone(),
        key_pem: pending.infra_ca_key_pem.clone(),
    };

    let driver = UbuntuLtsDriver;
    driver.configure_hostname(&payload.hostname)?;
    driver.configure_unattended_upgrades(&payload.config.maintenance)?;

    let peer_psks = payload
        .ha_join
        .as_ref()
        .map_or_else(BTreeMap::new, |h| h.peer_psks.clone());

    driver.configure_wireguard(
        payload.wireguard_ip,
        payload.wireguard_prefix_len,
        payload.config.network.wireguard_port,
        &pending.wireguard_private_key,
        &payload.manifest.bootstrap_cache.wireguard_peers,
        &peer_psks,
    )?;

    let (controller_wg_ips, cluster_node_wg_ips) =
        firewall_peer_sets(&payload.manifest.bootstrap_cache.wireguard_peers);
    driver.apply_firewall(&FirewallSpec {
        wireguard_port: payload.config.network.wireguard_port,
        api_port: payload.config.network.api_port,
        expose_api_port: payload
            .config
            .network
            .expose_external_api
            .then_some(payload.config.network.api_port),
        expose_public_ingress: payload.config.network.expose_public_ingress,
        allow_breakglass_ssh: payload.config.node0.keep_breakglass_ssh,
        controller_wg_ips,
        cluster_node_wg_ips,
    })?;
    if payload.claim_storage {
        claim_unused_disks(occasion_for(Path::new(NODE_STATE_DIR)));
    }

    if let Some(ha) = &payload.ha_join {
        wait_for_ha_raft_peer(&ha.etcd_initial_cluster, payload.wireguard_ip)
            .await;
    }

    let admin_principal_id =
        payload.admin_principal_id.clone().unwrap_or_default();
    let certs = issue_local_controller_certs(&payload, &infra_ca)?;
    start_controller_etcd_and_ctl(
        &driver,
        &payload,
        &identity_ca,
        &infra_ca,
        &certs,
        &pending,
        &admin_principal_id,
    )
    .await?;
    start_controller_k3s(&driver, &payload, &infra_ca)?;

    if let Some(admin_csr_pem) = &payload.admin_csr_pem {
        sign_and_write_founding_admin_cert(
            &identity_ca,
            &payload,
            &admin_principal_id,
            admin_csr_pem,
            payload_path,
        )?;
    }

    persist_controller_node_state(&payload, &certs.node, &pending, peer_psks)?;
    install_clud_service(&driver)?;

    let _ = std::fs::remove_file(PENDING_KEYS_PATH);
    let _ = std::fs::remove_file(payload_path);
    info!(hostname = %payload.hostname, "controller Stage 2 complete");
    Ok(())
}

fn sign_and_write_founding_admin_cert(
    identity_ca: &CaMaterial,
    payload: &ControllerApplyPayload,
    admin_principal_id: &PrincipalId,
    admin_csr_pem: &str,
    payload_path: &Path,
) -> Result<()> {
    let admin_cert = sign_user_csr(
        identity_ca,
        &payload.manifest.authoritative.root_ca_cert_pem,
        admin_csr_pem,
        &UserCertRequest {
            org_id: &payload.manifest.authoritative.org_id,
            principal_id: admin_principal_id,
            username: &payload.config.admin_username,
            kind: PrincipalKind::Human,
            role: Role::OrgAdmin,
            ttl_days: payload.config.pki.user_cert_ttl_days,
        },
    )?;
    let out_dir = payload_path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp/ucloud-stage"));
    write_file_mode(
        &out_dir.join("admin-cert.json"),
        &serde_json::to_string_pretty(&admin_cert)?,
        0o644,
    )
}

async fn wait_for_ha_raft_peer(initial_cluster: &str, self_wg_ip: Ipv4Addr) {
    let self_marker = format!("{self_wg_ip}:2480");
    let peer_addrs: Vec<String> = initial_cluster
        .split(',')
        .filter_map(|entry| {
            let url = entry.split('=').nth(1)?;
            let host_port = url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/');
            (host_port != self_marker).then(|| host_port.to_string())
        })
        .collect();
    if peer_addrs.is_empty() {
        return;
    }
    for _ in 0..40 {
        for addr in &peer_addrs {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                info!(
                    peer = %addr,
                    "existing ucloud-etcd Raft peer reachable over wg0"
                );
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    warn!(
        peers = ?peer_addrs,
        "timed out waiting for any existing etcd Raft peer over wg0"
    );
}

async fn start_controller_etcd_and_ctl(
    driver: &dyn OsDriver,
    payload: &ControllerApplyPayload,
    identity_ca: &CaMaterial,
    infra_ca: &CaMaterial,
    certs: &LocalControllerCerts,
    pending: &PendingControllerKeys,
    admin_principal_id: &PrincipalId,
) -> Result<()> {
    let ca_bundle = payload.manifest.ca_bundle_pem();
    let (etcd_cluster, etcd_state) = match &payload.ha_join {
        Some(ha) => (ha.etcd_initial_cluster.clone(), "existing"),
        None => (
            format!(
                "{}=https://{}:2480",
                payload.hostname, payload.wireguard_ip
            ),
            "new",
        ),
    };
    setup_ucloud_etcd_unit(
        driver,
        &EtcdUnitParams {
            hostname: &payload.hostname,
            wg_ip: payload.wireguard_ip,
            initial_cluster: &etcd_cluster,
            initial_cluster_state: etcd_state,
            ca_pem: &ca_bundle,
            server_cert_pem: &certs.etcd_server.chain_pem,
            server_key_pem: certs
                .etcd_server
                .key_pem
                .as_deref()
                .context("missing etcd server key")?,
            peer_cert_pem: &certs.etcd_peer.chain_pem,
            peer_key_pem: certs
                .etcd_peer
                .key_pem
                .as_deref()
                .context("missing etcd peer key")?,
        },
    )?;

    stage_ctl_files(
        payload,
        identity_ca,
        infra_ca,
        certs,
        pending,
        admin_principal_id,
    )?;
    if let Some(ha) = &payload.ha_join {
        promote_etcd_learner(
            &ha.etcd_initial_cluster,
            payload.wireguard_ip,
            &ca_bundle,
            &certs.etcd_client.chain_pem,
            certs
                .etcd_client
                .key_pem
                .as_deref()
                .context("missing etcd client key")?,
        )
        .await?;
    }
    install_ucloud_ctl_unit(
        driver,
        payload.wireguard_ip,
        payload.config.network.api_port,
        payload.config.network.expose_external_api,
    )?;
    wait_for_ctl_health(
        &payload.manifest,
        payload.wireguard_ip,
        payload.config.network.api_port,
    )
    .await
}

/// Promotes this controller's newly synced `ucloud-etcd` Raft learner to a full
/// voting member via any reachable peer over `wg0:2479`.
async fn promote_etcd_learner(
    initial_cluster: &str,
    self_wg_ip: Ipv4Addr,
    ca_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<()> {
    let self_peer_url = format!("https://{self_wg_ip}:2480");
    let peer_client_eps: Vec<String> = initial_cluster
        .split(',')
        .filter_map(|entry| {
            let url = entry.split('=').nth(1)?;
            if url == self_peer_url {
                return None;
            }
            let host = url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split(':')
                .next()?;
            Some(format!("https://{host}:2479"))
        })
        .collect();
    if peer_client_eps.is_empty() {
        bail!("could not resolve any existing etcd peer client endpoint");
    }

    let client = ucloud_api::build_mtls_client(
        ca_pem,
        client_cert_pem,
        client_key_pem,
    )?;

    let mut last_err = String::new();
    for _ in 0..45 {
        for peer_ep in &peer_client_eps {
            match try_promote_via_peer(&client, peer_ep, &self_peer_url).await
            {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(msg) => last_err = msg,
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("timed out promoting ucloud-etcd learner ({last_err})")
}

async fn try_promote_via_peer(
    client: &reqwest::Client,
    peer_ep: &str,
    self_peer_url: &str,
) -> std::result::Result<bool, String> {
    let list_url = format!("{peer_ep}/v3/cluster/member/list");
    let promote_url = format!("{peer_ep}/v3/cluster/member/promote");

    let resp = client
        .post(&list_url)
        .json(&serde_json::json!({}))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let body = resp
        .json::<serde_json::Value>()
        .await
        .map_err(|e| e.to_string())?;
    let Some(member) = body
        .get("members")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| {
            arr.iter().find(|m| {
                m.get("peerURLs")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|urls| {
                        urls.iter().any(|u| u.as_str() == Some(self_peer_url))
                    })
            })
        })
    else {
        return Ok(false);
    };

    let is_learner = member
        .get("isLearner")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !is_learner {
        info!("ucloud-etcd member is already a voting peer");
        return Ok(true);
    }
    let id = member
        .get("ID")
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
        .unwrap_or_default();
    let prom = client
        .post(&promote_url)
        .json(&serde_json::json!({ "ID": id }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if prom.status().is_success() {
        info!(
            member_id = %id,
            peer = %peer_ep,
            "promoted ucloud-etcd learner to voting Raft member"
        );
        return Ok(true);
    }
    Err(prom.text().await.unwrap_or_default())
}

fn start_controller_k3s(
    driver: &dyn OsDriver,
    payload: &ControllerApplyPayload,
    infra_ca: &CaMaterial,
) -> Result<()> {
    if let Some(ha) = &payload.ha_join {
        return install_k3s_ha_server(
            driver,
            payload.wireguard_ip,
            &payload.config.org_domain,
            payload.config.network.pod_cidr,
            payload.config.network.service_cidr,
            &ha.k3s_server_url,
            &ha.k3s_token,
            &payload.k3s_agent_token,
        );
    }

    let k3s_cas = generate_k3s_cas_from_infra(
        infra_ca,
        &payload.manifest.authoritative.org_id,
        &payload.config.org_name,
        payload.config.pki.intermediate_ca_ttl_days,
    )?;
    let parent_chain = format!(
        "{}{}",
        infra_ca.cert_pem, payload.manifest.authoritative.root_ca_cert_pem
    );
    write_k3s_custom_cas(&k3s_cas, &parent_chain)?;
    install_k3s_primary(
        driver,
        payload.wireguard_ip,
        &payload.config.org_domain,
        payload.config.network.pod_cidr,
        payload.config.network.service_cidr,
        &payload.k3s_token,
        &payload.k3s_agent_token,
    )?;
    if payload.config.deploy_cert_manager {
        deploy_cert_manager_with_org_ca(
            &payload.manifest,
            payload.wireguard_ip,
            payload.config.network.api_port,
            &payload.acme_eab_kid,
            &payload.acme_eab_hmac_key_b64url,
        )?;
    }
    Ok(())
}

struct LocalControllerCerts {
    controller: ucloud_pki::IssuedCertBundle,
    etcd_server: ucloud_pki::IssuedCertBundle,
    etcd_peer: ucloud_pki::IssuedCertBundle,
    etcd_client: ucloud_pki::IssuedCertBundle,
    node: ucloud_pki::IssuedCertBundle,
}

fn issue_local_controller_certs(
    payload: &ControllerApplyPayload,
    infra_ca: &CaMaterial,
) -> Result<LocalControllerCerts> {
    let org_id = &payload.manifest.authoritative.org_id;
    let root_pem = &payload.manifest.authoritative.root_ca_cert_pem;
    let wg_ip = payload.wireguard_ip;

    let mut ctl_dns = vec![
        format!("c0.{}", payload.config.org_domain),
        format!("ctl.{}", payload.config.org_domain),
        "ucloud-ctl-acme.cert-manager.svc.cluster.local".to_string(),
        "ucloud-ctl-acme.cert-manager.svc".to_string(),
        payload.hostname.clone(),
        "localhost".to_string(),
    ];
    let mut ctl_ips = vec![IpAddr::V4(wg_ip), IpAddr::V4(Ipv4Addr::LOCALHOST)];
    if let Ok(ip) = payload.external_endpoint.parse::<IpAddr>() {
        if !ctl_ips.contains(&ip) {
            ctl_ips.push(ip);
        }
    } else if !payload.external_endpoint.is_empty()
        && !ctl_dns.contains(&payload.external_endpoint)
    {
        ctl_dns.push(payload.external_endpoint.clone());
    }

    let controller = issue_infra_cert(
        infra_ca,
        root_pem,
        &InfraCertRequest {
            org_id,
            common_name: &format!("ucloud-ctl-{}", payload.hostname),
            spiffe_path: &format!("controller/{}", payload.node_id),
            dns_names: &ctl_dns,
            ip_addrs: &ctl_ips,
            ttl_days: payload.config.pki.node_cert_ttl_days,
            client_auth: true,
        },
    )?;

    let etcd_ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V4(wg_ip)];
    let etcd_dns = vec![
        "localhost".to_string(),
        format!("etcd.{}", payload.config.org_domain),
        payload.hostname.clone(),
    ];
    let etcd_ttl = payload.config.pki.intermediate_ca_ttl_days;
    let issue_etcd = |cn: &str, kind: &str| {
        issue_infra_cert(
            infra_ca,
            root_pem,
            &InfraCertRequest {
                org_id,
                common_name: cn,
                spiffe_path: &format!("etcd/{kind}/{}", payload.hostname),
                dns_names: &etcd_dns,
                ip_addrs: &etcd_ips,
                ttl_days: etcd_ttl,
                client_auth: true,
            },
        )
    };
    let etcd_server = issue_etcd("ucloud-etcd-server", "server")?;
    let etcd_peer = issue_etcd("ucloud-etcd-peer", "peer")?;
    let etcd_client = issue_etcd("ucloud-etcd-client", "client")?;

    let node_dns = vec![
        payload.hostname.clone(),
        format!("{}.nodes.{}", payload.hostname, payload.config.org_domain),
    ];
    let node = issue_infra_cert(
        infra_ca,
        root_pem,
        &InfraCertRequest {
            org_id,
            common_name: &payload.hostname,
            spiffe_path: &format!("node/{}", payload.node_id),
            dns_names: &node_dns,
            ip_addrs: &ctl_ips,
            ttl_days: payload.config.pki.node_cert_ttl_days,
            client_auth: true,
        },
    )?;

    Ok(LocalControllerCerts {
        controller,
        etcd_server,
        etcd_peer,
        etcd_client,
        node,
    })
}

fn stage_ctl_files(
    payload: &ControllerApplyPayload,
    identity_ca: &CaMaterial,
    infra_ca: &CaMaterial,
    certs: &LocalControllerCerts,
    pending: &PendingControllerKeys,
    admin_principal_id: &PrincipalId,
) -> Result<()> {
    let ctl_dir = Path::new("/var/lib/ucloud/ctl");
    std::fs::create_dir_all(ctl_dir)?;

    let keys_json = serde_json::json!({
        "identity_ca": identity_ca,
        "infra_ca": infra_ca,
        "controller_cert": certs.controller,
        "root_ca_cert_pem": payload.manifest.authoritative.root_ca_cert_pem,
    });
    write_file_mode(
        &ctl_dir.join("controller-keys.json"),
        &serde_json::to_string_pretty(&keys_json)?,
        0o600,
    )?;
    write_file_mode(
        &ctl_dir.join("ca.crt"),
        &payload.manifest.ca_bundle_pem(),
        0o644,
    )?;
    write_file_mode(
        &ctl_dir.join("etcd-client.crt"),
        &certs.etcd_client.chain_pem,
        0o644,
    )?;
    write_file_mode(
        &ctl_dir.join("etcd-client.key"),
        certs
            .etcd_client
            .key_pem
            .as_deref()
            .context("missing etcd client key")?,
        0o600,
    )?;

    // Only primary node1 seeds ucloud-etcd on initial bootstrap; HA secondary
    // controllers load shared state directly from the Raft cluster.
    if payload.ha_join.is_none() {
        let k3s_cas = generate_k3s_cas_from_infra(
            infra_ca,
            &payload.manifest.authoritative.org_id,
            &payload.config.org_name,
            payload.config.pki.intermediate_ca_ttl_days,
        )?;
        let seed = BootstrapBundle {
            version: 1,
            config: payload.config.clone(),
            manifest: payload.manifest.clone(),
            node0_id: payload.node_id.clone(),
            node0_wg_ip: payload.wireguard_ip,
            node0_wg_private_key: String::new(),
            node0_wg_public_key: pending.wireguard_public_key.clone(),
            identity_ca: identity_ca.clone(),
            infra_ca: infra_ca.clone(),
            k3s_cas,
            controller_cert: certs.controller.clone(),
            etcd_server_cert: certs.etcd_server.clone(),
            etcd_peer_cert: certs.etcd_peer.clone(),
            etcd_client_cert: certs.etcd_client.clone(),
            node0_cert: certs.node.clone(),
            k3s_token: payload.k3s_token.clone(),
            k3s_agent_token: payload.k3s_agent_token.clone(),
            acme_eab_kid: payload.acme_eab_kid.clone(),
            acme_eab_hmac_key_b64url: payload.acme_eab_hmac_key_b64url.clone(),
            admin_principal_id: Some(admin_principal_id.clone()),
        };
        write_file_mode(
            &ctl_dir.join("seed-bundle.json"),
            &serde_json::to_string_pretty(&seed)?,
            0o600,
        )?;
    }
    Ok(())
}

fn persist_controller_node_state(
    payload: &ControllerApplyPayload,
    node_cert: &ucloud_pki::IssuedCertBundle,
    pending: &PendingControllerKeys,
    peer_psks: BTreeMap<ucloud_core::NodeId, String>,
) -> Result<()> {
    let node_dir = Path::new(NODE_STATE_DIR);
    std::fs::create_dir_all(node_dir)?;
    write_file_mode(
        &node_dir.join("manifest.json"),
        &payload.manifest.to_pretty_json()?,
        0o644,
    )?;
    write_file_mode(&node_dir.join("node.crt"), &node_cert.chain_pem, 0o644)?;
    write_file_mode(
        &node_dir.join("node.key"),
        node_cert
            .key_pem
            .as_deref()
            .context("missing local node key")?,
        0o600,
    )?;

    let state = NodeStateFile {
        node_id: payload.node_id.clone(),
        hostname: payload.hostname.clone(),
        role: NodeRole::Controller,
        wireguard_ip: payload.wireguard_ip,
        wireguard_prefix_len: payload.wireguard_prefix_len,
        wireguard_port: payload.config.network.wireguard_port,
        wireguard_private_key: pending.wireguard_private_key.clone(),
        peer_psks,
        applied_maintenance_policy: Some(payload.config.maintenance.clone()),
        api_port: payload.config.network.api_port,
        expose_api_port: payload
            .config
            .network
            .expose_external_api
            .then_some(payload.config.network.api_port),
        expose_public_ingress: payload.config.network.expose_public_ingress,
        allow_breakglass_ssh: payload.config.node0.keep_breakglass_ssh,
        applied_allow_breakglass_ssh: Some(
            payload.config.node0.keep_breakglass_ssh,
        ),
        claim_storage: payload.claim_storage,
    };
    write_file_mode(
        &node_dir.join("state.json"),
        &serde_json::to_string_pretty(&state)?,
        0o600,
    )?;
    Ok(())
}

/// Zero-SSH worker -> controller promotion Phase 1: generates fresh local
/// Identity CA and Infrastructure CA private keys while preserving the
/// worker's existing `wg0` WireGuard keypair so the tunnel never drops.
pub fn generate_promotion_csrs(
    org_id: &OrgId,
    hostname: &str,
    existing_wg_private_key: &str,
) -> Result<ControllerCsrReport> {
    ensure_system_user("ucloud")?;
    ensure_system_user("ucloud-etcd")?;
    std::fs::create_dir_all("/var/lib/ucloud/ctl")?;
    run_cmd("chmod", &["0755", "/var/lib/ucloud"])?;

    let report = generate_promotion_csrs_to_path(
        org_id,
        hostname,
        existing_wg_private_key,
        Path::new(PENDING_KEYS_PATH),
    )?;
    info!(
        hostname,
        "generated local controller CA CSRs for zero-SSH promotion"
    );
    Ok(report)
}

fn generate_promotion_csrs_to_path(
    org_id: &OrgId,
    hostname: &str,
    existing_wg_private_key: &str,
    pending_path: &Path,
) -> Result<ControllerCsrReport> {
    let wg_kp = WireGuardKeypair::from_private_b64(existing_wg_private_key)
        .context("deriving existing WireGuard public key for promotion")?;
    let (identity_csr, identity_key) =
        generate_sub_ca_csr(&format!("{hostname} User Identity CA"), org_id)?;
    let (infra_csr, infra_key) =
        generate_sub_ca_csr(&format!("{hostname} Infrastructure CA"), org_id)?;
    let pq_kp = PqPskKeypair::generate();

    let pending = PendingControllerKeys {
        org_id: org_id.clone(),
        hostname: hostname.to_string(),
        identity_ca_key_pem: identity_key,
        infra_ca_key_pem: infra_key,
        wireguard_private_key: wg_kp.private_key_b64.clone(),
        wireguard_public_key: wg_kp.public_key_b64.clone(),
    };
    write_file_mode(
        pending_path,
        &serde_json::to_string_pretty(&pending)?,
        0o600,
    )?;

    Ok(ControllerCsrReport {
        version: 1,
        org_id: org_id.clone(),
        hostname: hostname.to_string(),
        identity_ca_csr_pem: identity_csr,
        infra_ca_csr_pem: infra_csr,
        wireguard_pubkey: wg_kp.public_key_b64.clone(),
        pq_encapsulation_key_b64: pq_kp.encapsulation_key_b64(),
    })
}

/// Verifies `expected_sha256` against `bytes` and atomically installs the
/// executable binary at `dest` with mode `0755`.
pub fn verify_and_install_ctl_binary(
    dest: &Path,
    bytes: &[u8],
    expected_sha256: &str,
) -> Result<()> {
    let actual = hex::encode(Sha256::digest(bytes));
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if actual != expected {
        bail!(
            "ucloud-ctl binary SHA-256 mismatch: expected {expected}, \
             got {actual}"
        );
    }
    write_bytes_mode(dest, bytes, 0o755)
}

/// Zero-SSH worker -> controller promotion Phase 2: verifies and installs
/// `ucloud-ctl`, joins `ucloud-etcd` Raft, starts `ucloud-ctl`, transitions
/// `k3s-agent` -> `k3s server`, and updates `state` while keeping TCP 22
/// sealed according to the signed Global Manifest.
pub async fn run_apply_promoted_controller(
    driver: &dyn OsDriver,
    payload: &ControllerApplyPayload,
    ctl_binary_bytes: &[u8],
    expected_ctl_sha256: &str,
    state: &mut NodeStateFile,
    state_dir: &Path,
) -> Result<()> {
    payload
        .manifest
        .verify()
        .context("Global Manifest verification failed in promotion apply")?;
    let ha = payload
        .ha_join
        .as_ref()
        .context("promotion apply payload missing ha_join metadata")?;

    verify_and_install_ctl_binary(
        Path::new("/usr/local/bin/ucloud-ctl"),
        ctl_binary_bytes,
        expected_ctl_sha256,
    )?;

    let pending: PendingControllerKeys = serde_json::from_str(
        &std::fs::read_to_string(PENDING_KEYS_PATH)
            .context("reading local pending-keys.json for promotion")?,
    )?;
    if pending.org_id != payload.manifest.authoritative.org_id
        || pending.hostname != payload.hostname
    {
        bail!("pending promotion keys do not match payload org_id/hostname");
    }

    let identity_ca = CaMaterial {
        cert_pem: payload.identity_ca_cert_pem.clone(),
        key_pem: pending.identity_ca_key_pem.clone(),
    };
    let infra_ca = CaMaterial {
        cert_pem: payload.infra_ca_cert_pem.clone(),
        key_pem: pending.infra_ca_key_pem.clone(),
    };

    driver.configure_wireguard(
        payload.wireguard_ip,
        payload.wireguard_prefix_len,
        payload.config.network.wireguard_port,
        &pending.wireguard_private_key,
        &payload.manifest.bootstrap_cache.wireguard_peers,
        &ha.peer_psks,
    )?;

    let desired_ssh = payload
        .manifest
        .bootstrap_cache
        .allow_breakglass_ssh_at(state.allow_breakglass_ssh, Utc::now());
    let (controller_wg_ips, cluster_node_wg_ips) =
        firewall_peer_sets(&payload.manifest.bootstrap_cache.wireguard_peers);
    driver.apply_firewall(&FirewallSpec {
        wireguard_port: payload.config.network.wireguard_port,
        api_port: payload.config.network.api_port,
        expose_api_port: payload
            .config
            .network
            .expose_external_api
            .then_some(payload.config.network.api_port),
        expose_public_ingress: payload.config.network.expose_public_ingress,
        allow_breakglass_ssh: desired_ssh,
        controller_wg_ips,
        cluster_node_wg_ips,
    })?;

    wait_for_ha_raft_peer(&ha.etcd_initial_cluster, payload.wireguard_ip)
        .await;

    clear_stale_etcd_data_if_inactive();

    let certs = issue_local_controller_certs(payload, &infra_ca)?;
    start_controller_etcd_and_ctl(
        driver,
        payload,
        &identity_ca,
        &infra_ca,
        &certs,
        &pending,
        &PrincipalId::default(),
    )
    .await?;

    teardown_k3s_agent()?;
    start_controller_k3s(driver, payload, &infra_ca)?;

    persist_promoted_node_state(
        state_dir,
        payload,
        &certs.node,
        &pending,
        ha.peer_psks.clone(),
        desired_ssh,
        state,
    )?;

    let _ = std::fs::remove_file(PENDING_KEYS_PATH);
    info!(
        hostname = %payload.hostname,
        "zero-SSH worker -> controller HA promotion complete"
    );
    Ok(())
}

fn clear_stale_etcd_data_if_inactive() {
    let active = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "ucloud-etcd"])
        .status()
        .is_ok_and(|s| s.success());
    if !active {
        let _ = std::fs::remove_dir_all("/var/lib/ucloud/etcd/data");
    }
}

fn teardown_k3s_agent() -> Result<()> {
    let _ = run_cmd("systemctl", &["stop", "k3s-agent"]);
    let _ = run_cmd("systemctl", &["disable", "k3s-agent"]);
    for path in [
        "/etc/systemd/system/k3s-agent.service",
        "/etc/systemd/system/k3s-agent.service.d/10-ucloud-wg.conf",
        "/etc/rancher/k3s/k3s-agent.env",
    ] {
        let _ = std::fs::remove_file(path);
    }
    run_cmd("systemctl", &["daemon-reload"])?;
    Ok(())
}

fn persist_promoted_node_state(
    state_dir: &Path,
    payload: &ControllerApplyPayload,
    node_cert: &ucloud_pki::IssuedCertBundle,
    pending: &PendingControllerKeys,
    peer_psks: BTreeMap<ucloud_core::NodeId, String>,
    desired_ssh: bool,
    state: &mut NodeStateFile,
) -> Result<()> {
    std::fs::create_dir_all(state_dir)?;
    write_file_mode(
        &state_dir.join("manifest.json"),
        &payload.manifest.to_pretty_json()?,
        0o644,
    )?;
    write_file_mode(&state_dir.join("node.crt"), &node_cert.chain_pem, 0o644)?;
    write_file_mode(
        &state_dir.join("node.key"),
        node_cert
            .key_pem
            .as_deref()
            .context("missing promoted node key")?,
        0o600,
    )?;

    state.role = NodeRole::Controller;
    state
        .wireguard_private_key
        .clone_from(&pending.wireguard_private_key);
    state.peer_psks = peer_psks;
    state.api_port = payload.config.network.api_port;
    state.expose_api_port = payload
        .config
        .network
        .expose_external_api
        .then_some(payload.config.network.api_port);
    state.expose_public_ingress = payload.config.network.expose_public_ingress;
    state.applied_allow_breakglass_ssh = Some(desired_ssh);
    state.applied_maintenance_policy =
        Some(payload.config.maintenance.clone());

    write_file_mode(
        &state_dir.join("state.json"),
        &serde_json::to_string_pretty(state)?,
        0o600,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promotion_csrs_preserve_existing_wireguard_keypair() {
        let tmp = std::env::temp_dir()
            .join(format!("clud-prom-csr-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let pending_path = tmp.join("pending-keys.json");

        let wg = WireGuardKeypair::generate();
        let org_id = OrgId::new();
        let report = generate_promotion_csrs_to_path(
            &org_id,
            "worker-1",
            &wg.private_key_b64,
            &pending_path,
        )
        .unwrap();

        assert_eq!(report.org_id, org_id);
        assert_eq!(report.hostname, "worker-1");
        assert_eq!(report.wireguard_pubkey, wg.public_key_b64);
        assert!(report
            .identity_ca_csr_pem
            .contains("BEGIN CERTIFICATE REQUEST"));
        assert!(report
            .infra_ca_csr_pem
            .contains("BEGIN CERTIFICATE REQUEST"));

        let saved: PendingControllerKeys = serde_json::from_str(
            &std::fs::read_to_string(&pending_path).unwrap(),
        )
        .unwrap();
        assert_eq!(saved.wireguard_private_key, wg.private_key_b64);
        assert_eq!(saved.wireguard_public_key, wg.public_key_b64);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ctl_binary_install_verifies_sha256_and_rejects_corruption() {
        let tmp = std::env::temp_dir()
            .join(format!("clud-bin-sha-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dest = tmp.join("ucloud-ctl");

        let bytes = b"fake-elf-binary-payload";
        let good_sha = hex::encode(Sha256::digest(bytes));

        let err = verify_and_install_ctl_binary(
            &dest,
            bytes,
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
        assert!(!dest.exists());

        verify_and_install_ctl_binary(&dest, bytes, &good_sha).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
