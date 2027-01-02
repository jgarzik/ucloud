use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use dialoguer::Confirm;
use rand::RngExt;
use ucloud_api::{
    build_pinned_client, AdminRecoveryPayload, AdminRecoveryRequest,
    AllocateControllerIpRequest, AllocateControllerIpResponse,
    CommitNodePromoteRequest, EnableHaResponse, NodePromotionStatusResponse,
    PromotionPhase, RegisterControllerRequest, RegisterControllerResponse,
    RevokeControllerRequest, RevokeResponse, UpdateManifestRequest,
    UserEnrollResponse,
};
use ucloud_bundle::{ControllerApplyPayload, HaControllerJoinInfo};
use ucloud_core::{
    ClusterConfig, ClusterId, HaMode, NetworkId, NodeId, NodeRecord, NodeRole,
    NodeState, OrgId, PrincipalId, Role, WireGuardPeer,
};
use ucloud_manifest::{
    AuthoritativeSection, BootstrapCacheSection, ClusterDirectoryEntry,
    ControllerCaEntry, GlobalManifest, GovernancePolicy,
    MANIFEST_SCHEMA_VERSION,
};
use ucloud_pki::{
    generate_p384_csr, generate_self_signed_root_ca, sign_dual_cms,
    sign_sub_ca_csr, DualRootKeypair, RecoveryKit, SubCaBranch,
};

use crate::ansible::{
    remote_controller_already_initialized, resolve_stage_bins_dir,
    run_stage2_controller_finish, run_stage2_controller_prep,
    run_stage2_controller_prep_deb, ssh_check_reachable, SshTarget,
};
use crate::client::CluClient;
use crate::context::{load_active_context, save_context, write_mode};
use crate::vault::{
    load_local_org_root, load_org_root_or_kit, load_recovery_kit,
    save_local_org_root, unlock_org_root, LocalOrgRoot,
};

pub struct BootstrapCeremonyOpts {
    pub org: Option<String>,
    pub ssh: SshTarget,
    pub hostname_override: Option<String>,
    pub site: Option<String>,
    pub node_endpoint: Option<String>,
    pub ha_peers: Vec<String>,
    pub connect: bool,
    pub seal: bool,
    pub stage_bins: Option<PathBuf>,
    pub deb: Option<PathBuf>,
    pub kit: Option<PathBuf>,
    pub passphrase: Option<String>,
    pub shares: Vec<String>,
    pub endpoint_override: Option<String>,
    pub distro_channel: Option<ucloud_distro::Channel>,
    pub distro_dir: Option<PathBuf>,
}

/// Wave 2 primary `node1` bootstrap ceremony over local Ansible (with optional
/// one-unlock multi-controller `--ha-peers` expansion and `--connect`).
///
/// Zero controller CA private keys or admin private keys cross the wire.
/// Refuses to overwrite an already-initialized primary controller (or safely
/// resumes HA peer expansion when re-run with `--ha-peers`).
pub async fn cmd_bootstrap_ceremony(
    opts: BootstrapCeremonyOpts,
) -> Result<()> {
    let (org_root, _) =
        load_org_root_or_kit(opts.kit.as_deref(), opts.org.as_deref())?;
    let cfg = resolve_bootstrap_config(&org_root.config, &opts)?;
    if cfg.node0.endpoint.trim().is_empty() {
        bail!(
            "could not determine Node 0 external IP/hostname; pass \
             `--node-endpoint <ip-or-hostname>`"
        );
    }
    let parsed_peers =
        parse_ha_peer_specs(&opts.ha_peers, &cfg.node0.hostname, &opts.ssh)?;
    let has_enrolled_ctx = load_active_context(Some(&cfg.org_name)).is_ok();
    guard_implicit_bootstrap_target(
        opts.org.as_deref(),
        opts.kit.as_deref(),
        &cfg.org_name,
        !parsed_peers.is_empty(),
        has_enrolled_ctx,
        false,
    )?;
    let stage_source = resolve_controller_stage_source(
        opts.deb.as_deref(),
        opts.stage_bins.as_deref(),
    )?;

    // Pre-flight SSH reachability to primary and every HA peer before
    // unlocking the Org Root or mutating node1.
    preflight_bootstrap_ssh(&opts.ssh, &parsed_peers)?;

    let primary_already_up = remote_controller_already_initialized(&opts.ssh)?;
    if !primary_already_up {
        guard_implicit_bootstrap_target(
            opts.org.as_deref(),
            opts.kit.as_deref(),
            &cfg.org_name,
            false,
            has_enrolled_ctx,
            true,
        )?;
    }
    let root_kp = unlock_org_root(
        &org_root.recovery_kit,
        opts.passphrase,
        &opts.shares,
    )?;

    let (node0_wg_ip, ctx_dir, enrolled_factor) = if primary_already_up {
        resume_existing_primary_for_ha(&cfg, &opts.ssh, &parsed_peers)?
    } else {
        bootstrap_primary_and_enroll(
            &org_root,
            &cfg,
            &root_kp,
            &stage_source,
            &opts.ssh,
            opts.endpoint_override.clone(),
        )
        .await?
    };

    // Acquire a single 60-minute in-memory elevation lease ONLY when expanding
    // `--ha-peers` (so `--connect` always runs before any `--seal` elevation
    // prompt when bootstrapping a single node).
    let mut bootstrap_lease = if parsed_peers.is_empty() {
        None
    } else {
        Some(
            acquire_ha_bootstrap_lease(
                &cfg.org_name,
                opts.endpoint_override.clone(),
                enrolled_factor.as_ref(),
            )
            .await?,
        )
    };

    let res = run_post_bootstrap_actions(
        &org_root,
        &cfg,
        &root_kp,
        &stage_source,
        &opts.ssh,
        opts.endpoint_override,
        &parsed_peers,
        node0_wg_ip,
        &ctx_dir,
        opts.connect,
        opts.seal,
        bootstrap_lease.as_mut().map(|l| &mut l.elevated_client),
        enrolled_factor.as_ref(),
        opts.distro_channel,
        opts.distro_dir.as_deref(),
    )
    .await;

    if let Some(lease) = bootstrap_lease {
        lease.revoke().await;
    }
    res
}

fn resume_existing_primary_for_ha(
    cfg: &ClusterConfig,
    ssh: &SshTarget,
    parsed_peers: &[(String, String)],
) -> Result<(Ipv4Addr, PathBuf, Option<crate::sudo::EnrolledFactorInfo>)> {
    if parsed_peers.is_empty() {
        bail!(
            "controller `{}` ({}) is already initialized; refusing to \
             re-run genesis over a live controller (add secondary \
             controllers with `clu sudo --ttl 30m -- clu node add <host> \
             --role controller --ssh ...`)",
            cfg.node0.hostname,
            ssh.target
        );
    }
    let existing =
        load_active_context(Some(&cfg.org_name)).with_context(|| {
            format!(
                "controller `{}` ({}) is already initialized, but no \
                 local admin context exists for `{}`; recover admin \
                 credentials with `clu recovery admin-cert` first",
                cfg.node0.hostname, ssh.target, cfg.org_name
            )
        })?;
    println!(
        "Primary controller `{}` ({}) is already bootstrapped; resuming \
         HA expansion for remaining peer(s)...",
        cfg.node0.hostname, ssh.target
    );
    Ok((cfg.node0_wireguard_ip()?, existing.dir, None))
}

async fn acquire_ha_bootstrap_lease(
    org_name: &str,
    endpoint_override: Option<String>,
    enrolled_factor: Option<&crate::sudo::EnrolledFactorInfo>,
) -> Result<crate::sudo::InMemoryElevationLease> {
    let ctx = load_active_context(Some(org_name))?;
    let base_client = CluClient::connect(ctx, endpoint_override).await?;
    let _ = wait_for_primary_manifest(&base_client).await?;
    crate::sudo::acquire_in_memory_elevation(
        base_client,
        Role::OrgAdmin,
        ucloud_api::MAX_ELEVATION_TTL_SECS,
        "clu bootstrap HA expansion",
        enrolled_factor,
    )
    .await
}

fn guard_implicit_bootstrap_target(
    org_override: Option<&str>,
    kit_path: Option<&Path>,
    resolved_org: &str,
    allow_ha_resume: bool,
    has_enrolled_ctx: bool,
    genesis_confirmed: bool,
) -> Result<()> {
    if org_override.is_some() || kit_path.is_some() || !has_enrolled_ctx {
        return Ok(());
    }
    if allow_ha_resume && !genesis_confirmed {
        return Ok(());
    }
    bail!(
        "refusing to bootstrap `{resolved_org}` implicitly because an \
         enrolled local context already exists for `{resolved_org}`; pass \
         `--org <org>` explicitly to target another initialized org (or \
         delete the existing context with `clu context delete {resolved_org}` \
         first)"
    )
}

enum ControllerStageSource {
    DebFile(PathBuf),
    BinsDir(PathBuf),
}

fn resolve_controller_stage_source(
    deb: Option<&Path>,
    stage_bins: Option<&Path>,
) -> Result<ControllerStageSource> {
    if let Some(p) = deb {
        if !p.is_file() {
            bail!("ucloud-node package `{}` not found", p.display());
        }
        return Ok(ControllerStageSource::DebFile(p.to_path_buf()));
    }
    let dir = resolve_stage_bins_dir(stage_bins, &["clud", "ucloud-ctl"])?;
    Ok(ControllerStageSource::BinsDir(dir))
}

fn stage2_prep_controller(
    ssh: &SshTarget,
    source: &ControllerStageSource,
    org_id: &OrgId,
    hostname: &str,
) -> Result<ucloud_bundle::ControllerCsrReport> {
    match source {
        ControllerStageSource::DebFile(deb) => {
            run_stage2_controller_prep_deb(ssh, deb, org_id, hostname)
        }
        ControllerStageSource::BinsDir(dir) => {
            run_stage2_controller_prep(ssh, dir, org_id, hostname)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_post_bootstrap_actions(
    org_root: &LocalOrgRoot,
    cfg: &ClusterConfig,
    root_kp: &DualRootKeypair,
    stage_source: &ControllerStageSource,
    ssh: &SshTarget,
    endpoint_override: Option<String>,
    parsed_peers: &[(String, String)],
    node0_wg_ip: Ipv4Addr,
    ctx_dir: &Path,
    connect: bool,
    seal: bool,
    mut elevated_client: Option<&mut CluClient>,
    enrolled_factor: Option<&crate::sudo::EnrolledFactorInfo>,
    distro_channel: Option<ucloud_distro::Channel>,
    distro_dir: Option<&Path>,
) -> Result<()> {
    if !parsed_peers.is_empty() {
        let client = elevated_client
            .as_deref_mut()
            .context("missing elevated client for HA peer expansion")?;
        bootstrap_ha_peers(
            client,
            org_root,
            cfg,
            root_kp,
            stage_source,
            ssh,
            parsed_peers,
        )
        .await
        .with_context(|| {
            format!(
                "HA peer expansion failed (primary controller `{}` is \
                 already running; re-run this command to resume remaining \
                 peers, or add them individually with `clu --org {} sudo \
                 --ttl 30m -- clu node add <host> --role controller \
                 --ssh ...`)",
                cfg.node0.hostname, cfg.org_name
            )
        })?;
    }

    let mode = if parsed_peers.is_empty() {
        "single-node"
    } else {
        "ha"
    };
    finish_bootstrap_summary(
        cfg,
        &org_root.org_id,
        node0_wg_ip,
        ctx_dir,
        mode,
        connect,
        seal,
        endpoint_override,
        elevated_client.as_deref(),
        enrolled_factor,
        distro_channel,
        distro_dir,
    )
    .await
}

fn preflight_bootstrap_ssh(
    primary: &SshTarget,
    peers: &[(String, String)],
) -> Result<()> {
    ssh_check_reachable(primary)?;
    for (_, peer_target) in peers {
        let peer_ssh = SshTarget {
            target: peer_target.clone(),
            port: primary.port,
            ssh_key: primary.ssh_key.clone(),
        };
        ssh_check_reachable(&peer_ssh)?;
    }
    Ok(())
}

async fn bootstrap_primary_and_enroll(
    org_root: &LocalOrgRoot,
    cfg: &ClusterConfig,
    root_kp: &DualRootKeypair,
    stage_source: &ControllerStageSource,
    ssh: &SshTarget,
    endpoint_override: Option<String>,
) -> Result<(Ipv4Addr, PathBuf, Option<crate::sudo::EnrolledFactorInfo>)> {
    let (wg_ip, ctx_dir) = bootstrap_primary_node(
        org_root,
        cfg,
        root_kp,
        stage_source,
        ssh,
        endpoint_override.clone(),
    )?;
    let info =
        enroll_founding_admin_elevation(&cfg.org_name, endpoint_override)
            .await;
    Ok((wg_ip, ctx_dir, info))
}

fn bootstrap_primary_node(
    org_root: &LocalOrgRoot,
    cfg: &ClusterConfig,
    root_kp: &DualRootKeypair,
    stage_source: &ControllerStageSource,
    ssh: &SshTarget,
    endpoint_override: Option<String>,
) -> Result<(Ipv4Addr, PathBuf)> {
    println!(
        "Stage 2a: generating local CA & WireGuard keys on `{}` ({})...",
        cfg.node0.hostname, ssh.target
    );
    let csrs = stage2_prep_controller(
        ssh,
        stage_source,
        &org_root.org_id,
        &cfg.node0.hostname,
    )?;
    let (id_ca_cert, infra_ca_cert) = sign_controller_sub_cas(
        root_kp,
        &org_root.root_ca_cert_pem,
        &org_root.org_id,
        cfg.pki.intermediate_ca_ttl_days,
        &cfg.node0.hostname,
        &csrs.identity_ca_csr_pem,
        &csrs.infra_ca_csr_pem,
    )?;
    let node0_id = NodeId::new();
    let node0_wg_ip = cfg.node0_wireguard_ip()?;
    let manifest = build_genesis_manifest(
        org_root,
        cfg,
        root_kp,
        &node0_id,
        node0_wg_ip,
        &csrs.wireguard_pubkey,
        &id_ca_cert,
        &infra_ca_cert,
    )?;
    let (admin_csr_pem, admin_key_pem) =
        generate_p384_csr(&cfg.admin_username, &[], &[])?;
    let payload = build_genesis_apply_payload(
        org_root,
        cfg,
        &manifest,
        node0_id,
        node0_wg_ip,
        id_ca_cert,
        infra_ca_cert,
        admin_csr_pem,
    );
    println!(
        "Stage 2b: applying signed CA certs and starting Cluster 0 on `{}`...",
        cfg.node0.hostname
    );
    let admin_cert = run_stage2_controller_finish(ssh, &payload, true)?
        .context("missing signed founding admin certificate from node1")?;

    let ctx_dir = save_context(
        &manifest,
        &admin_cert,
        &admin_key_pem,
        &cfg.admin_username,
        Role::OrgAdmin,
        &format!("u-{}", cfg.admin_username),
        endpoint_override,
        true,
    )?;
    Ok((node0_wg_ip, ctx_dir))
}

async fn maybe_seed_bootstrap_distro(
    elevated_client: Option<&CluClient>,
    distro_channel: Option<ucloud_distro::Channel>,
    distro_dir: Option<&Path>,
) {
    let Some(client) = elevated_client else {
        return;
    };
    if let Err(err) = crate::distro::seed_bootstrap_distro(
        client,
        distro_channel,
        distro_dir,
    )
    .await
    {
        eprintln!(
            "Warning: failed to seed Cluster Distribution cache during \
             bootstrap ({err}); run `clu sudo clu update` later."
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_bootstrap_summary(
    cfg: &ClusterConfig,
    org_id: &OrgId,
    node0_wg_ip: Ipv4Addr,
    ctx_dir: &Path,
    mode: &str,
    connect: bool,
    seal: bool,
    endpoint_override: Option<String>,
    elevated_client: Option<&CluClient>,
    enrolled_factor: Option<&crate::sudo::EnrolledFactorInfo>,
    distro_channel: Option<ucloud_distro::Channel>,
    distro_dir: Option<&Path>,
) -> Result<()> {
    println!(
        "\nCluster 0 `{}` bootstrapped in {mode} mode.",
        cfg.node0.hostname
    );
    println!("  Org:           {} ({org_id})", cfg.org_name);
    println!("  WireGuard IP:  {node0_wg_ip}");
    println!("  Local context: {}", ctx_dir.display());
    if connect {
        println!(
            "\nConnecting workstation WireGuard tunnel and kubeconfig..."
        );
        crate::wg::cmd_wg_up(
            Some(&cfg.org_name),
            endpoint_override.clone(),
            None,
            false,
            false,
        )
        .await?;
        crate::wg::cmd_kubeconfig(
            Some(&cfg.org_name),
            endpoint_override.clone(),
            None,
            false,
        )
        .await?;
        maybe_seed_bootstrap_distro(
            elevated_client,
            distro_channel,
            distro_dir,
        )
        .await;
        if seal {
            println!(
                "Verifying WireGuard overlay + k3s health and sealing SSH..."
            );
            let seal_res = if let Some(client) = elevated_client {
                crate::commands::seal_cluster_with_elevated_client(
                    client,
                    Some(
                        "sealed via clu bootstrap --connect --seal"
                            .to_string(),
                    ),
                    false,
                )
                .await
            } else {
                crate::commands::cmd_cluster_seal_elevated(
                    Some(&cfg.org_name),
                    endpoint_override,
                    Some(
                        "sealed via clu bootstrap --connect --seal"
                            .to_string(),
                    ),
                    false,
                    enrolled_factor,
                )
                .await
            };
            if let Err(err) = seal_res {
                eprintln!(
                    "\nWarning: cluster `{}` is bootstrapped and WireGuard + \
                     kubeconfig are connected, but sealing break-glass SSH \
                     did not complete ({err}).\nFinish sealing once ready \
                     with: `clu --org {} sudo -- clu cluster seal`",
                    cfg.org_name, cfg.org_name
                );
            }
        }
    } else {
        maybe_seed_bootstrap_distro(
            elevated_client,
            distro_channel,
            distro_dir,
        )
        .await;
        if seal {
            println!(
                "Note: `--seal` is applied only after `--connect` verifies \
                 WireGuard + k3s; run `clu --org {} wg up --seal` or \
                 `clu --org {} sudo -- clu cluster seal` once connected.",
                cfg.org_name, cfg.org_name
            );
        }
        println!("Next:");
        println!("  clu --org {} status", cfg.org_name);
        println!("  clu --org {} wg up --seal", cfg.org_name);
        println!("  clu --org {} kubeconfig", cfg.org_name);
    }
    Ok(())
}

/// Parses `--ha-peers` entries of the form `user@host` (auto-named `node2`,
/// `node3`, ...) or `hostname=user@host`, rejecting duplicate hostnames and
/// duplicate SSH `(host, port)` targets (including the primary controller).
pub fn parse_ha_peer_specs(
    raw: &[String],
    primary_hostname: &str,
    primary_ssh: &SshTarget,
) -> Result<Vec<(String, String)>> {
    let mut peers = Vec::new();
    let mut seen_hosts = std::collections::BTreeSet::new();
    let mut seen_endpoints = std::collections::BTreeSet::new();
    seen_hosts.insert(primary_hostname.to_string());
    seen_endpoints.insert((
        extract_ssh_host(&primary_ssh.target).to_ascii_lowercase(),
        primary_ssh.port,
    ));

    for (idx, item) in raw.iter().enumerate() {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (hostname, ssh_target) =
            if let Some((h, t)) = trimmed.split_once('=') {
                (h.trim().to_string(), t.trim().to_string())
            } else {
                (format!("node{}", idx + 2), trimmed.to_string())
            };
        ucloud_core::validate_dns_label(&hostname, "ha-peer hostname")?;
        if !seen_hosts.insert(hostname.clone()) {
            bail!(
                "duplicate controller hostname `{hostname}` in `--ha-peers`"
            );
        }
        if ssh_target.is_empty() {
            bail!("empty SSH target in `--ha-peers` entry `{item}`");
        }
        let norm_host = extract_ssh_host(&ssh_target).to_ascii_lowercase();
        if norm_host.is_empty() {
            bail!("empty SSH host in `--ha-peers` entry `{item}`");
        }
        if !seen_endpoints.insert((norm_host.clone(), primary_ssh.port)) {
            bail!(
                "duplicate SSH host `{norm_host}` (port {}) in `--ha-peers` \
                 (matches primary `--ssh` or another peer)",
                primary_ssh.port
            );
        }
        peers.push((hostname, ssh_target));
    }
    Ok(peers)
}

#[allow(clippy::too_many_arguments)]
async fn bootstrap_ha_peers(
    client: &mut CluClient,
    org_root: &LocalOrgRoot,
    cfg: &ClusterConfig,
    root_kp: &DualRootKeypair,
    stage_source: &ControllerStageSource,
    base_ssh: &SshTarget,
    peers: &[(String, String)],
) -> Result<()> {
    println!(
        "\nEnabling HA mode and joining {} secondary controller(s)...",
        peers.len()
    );
    let mut current = wait_for_primary_manifest(client).await?;
    bootstrap_ha_peers_elevated(
        client,
        &mut current,
        org_root,
        cfg,
        root_kp,
        stage_source,
        base_ssh,
        peers,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn bootstrap_ha_peers_elevated(
    client: &mut CluClient,
    current: &mut GlobalManifest,
    org_root: &LocalOrgRoot,
    cfg: &ClusterConfig,
    root_kp: &DualRootKeypair,
    stage_source: &ControllerStageSource,
    base_ssh: &SshTarget,
    peers: &[(String, String)],
) -> Result<()> {
    if current.authoritative.governance.ha_mode != HaMode::Ha {
        let mut next_auth = current.authoritative.clone();
        next_auth.revision += 1;
        next_auth.governance.ha_mode = HaMode::Ha;
        let live_root_pem = current.authoritative.root_ca_cert_pem.clone();
        let updated = current
            .update_authoritative(next_auth, &[(root_kp, &live_root_pem)])?;
        let _: EnableHaResponse = client
            .post_json(
                "/v1/cluster/enable-ha",
                &UpdateManifestRequest {
                    manifest: updated.clone(),
                },
            )
            .await?;
        client.ctx.update_manifest(updated.clone())?;
        *current = updated;
    }

    let existing_controllers: std::collections::BTreeSet<String> = client
        .get_json::<Vec<NodeRecord>>("/v1/nodes")
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.role == NodeRole::Controller)
        .map(|n| n.hostname)
        .collect();

    for (hostname, ssh_target) in peers {
        if existing_controllers.contains(hostname) {
            println!(
                "HA controller `{hostname}` is already registered in Cluster 0; skipping."
            );
            continue;
        }
        let peer_ssh = SshTarget {
            target: ssh_target.clone(),
            port: base_ssh.port,
            ssh_key: base_ssh.ssh_key.clone(),
        };
        let alloc: AllocateControllerIpResponse = client
            .post_json(
                "/v1/controllers/allocate-ip",
                &AllocateControllerIpRequest {
                    hostname: hostname.clone(),
                },
            )
            .await?;
        let (ext_host, wg_endpoint) = resolve_controller_endpoint(
            None,
            &peer_ssh.target,
            cfg.network.wireguard_port,
        );
        println!(
            "Stage 2a: generating local CA & WireGuard keys on HA controller \
             `{hostname}` ({})...",
            peer_ssh.target
        );
        let csrs = stage2_prep_controller(
            &peer_ssh,
            stage_source,
            &org_root.org_id,
            hostname,
        )?;
        let (node_id, payload) = register_ha_controller_and_build_payload(
            client,
            current,
            root_kp,
            cfg,
            hostname,
            Some(&cfg.node0.site),
            alloc.wireguard_ip,
            ext_host,
            wg_endpoint,
            csrs,
        )
        .await?;
        *current = client.ctx.manifest.clone();
        println!(
            "Stage 2b: starting HA controller `{hostname}` (wg_ip={})...",
            alloc.wireguard_ip
        );
        let _ = run_stage2_controller_finish(&peer_ssh, &payload, false)?;
        println!(
            "HA controller `{hostname}` ({node_id}, wg_ip={}) joined Cluster 0.",
            alloc.wireguard_ip
        );
    }
    Ok(())
}

async fn enroll_founding_admin_elevation(
    org_name: &str,
    endpoint_override: Option<String>,
) -> Option<crate::sudo::EnrolledFactorInfo> {
    let has_env = crate::sudo::read_non_interactive_passphrase(None)
        .ok()
        .flatten()
        .is_some();
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) && !has_env {
        println!(
            "\nZero Standing Privileges: run `clu --org {org_name} sudo \
             enroll` before running admin commands."
        );
        return None;
    }
    let Ok(ctx) = load_active_context(Some(org_name)) else {
        return None;
    };
    let Ok(client) = CluClient::connect_standing(ctx, endpoint_override).await
    else {
        return None;
    };
    if wait_for_primary_manifest(&client).await.is_err() {
        println!(
            "\nNote: controller API not yet reachable; run `clu --org \
             {org_name} sudo enroll` once connected."
        );
        return None;
    }
    println!(
        "\nZero Standing Privileges: configuring `clu sudo` step-up auth for \
         founding admin..."
    );
    match crate::sudo::enroll_elevation_with_client(&client, None, None).await
    {
        Ok(info) => Some(info),
        Err(err) => {
            eprintln!(
                "Warning: could not enroll step-up auth during bootstrap \
                 ({err}); run `clu --org {org_name} sudo enroll` manually."
            );
            None
        }
    }
}

async fn wait_for_primary_manifest(
    client: &CluClient,
) -> Result<GlobalManifest> {
    let mut last_err = String::new();
    for _ in 0..15 {
        match client.get_json::<GlobalManifest>("/v1/manifest").await {
            Ok(m) => return Ok(m),
            Err(e) => {
                last_err = e.to_string();
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
    bail!(
        "primary controller did not become reachable for HA expansion: \
         {last_err}"
    )
}

#[allow(clippy::too_many_arguments)]
fn build_genesis_apply_payload(
    org_root: &LocalOrgRoot,
    cfg: &ClusterConfig,
    manifest: &GlobalManifest,
    node0_id: NodeId,
    node0_wg_ip: Ipv4Addr,
    identity_ca_cert_pem: String,
    infra_ca_cert_pem: String,
    admin_csr_pem: String,
) -> ControllerApplyPayload {
    let k3s_token_bytes: [u8; 32] = rand::rng().random();
    let k3s_agent_token_bytes: [u8; 32] = rand::rng().random();
    let eab_key_bytes: [u8; 32] = rand::rng().random();
    ControllerApplyPayload {
        version: 1,
        config: cfg.clone(),
        manifest: manifest.clone(),
        node_id: node0_id,
        hostname: cfg.node0.hostname.clone(),
        wireguard_ip: node0_wg_ip,
        wireguard_prefix_len: cfg.network.wireguard_cidr.prefix_len(),
        external_endpoint: cfg.node0.endpoint.clone(),
        identity_ca_cert_pem,
        infra_ca_cert_pem,
        k3s_token: hex::encode(k3s_token_bytes),
        k3s_agent_token: hex::encode(k3s_agent_token_bytes),
        acme_eab_kid: format!("ucloud-eab-{}", org_root.org_id),
        acme_eab_hmac_key_b64url: URL_SAFE_NO_PAD.encode(eab_key_bytes),
        ha_join: None,
        admin_csr_pem: Some(admin_csr_pem),
        admin_principal_id: Some(PrincipalId::new()),
        claim_storage: false,
    }
}

fn resolve_bootstrap_config(
    base: &ClusterConfig,
    opts: &BootstrapCeremonyOpts,
) -> Result<ClusterConfig> {
    let mut cfg = base.clone();
    if let Some(h) = &opts.hostname_override {
        cfg.node0.hostname.clone_from(h);
    }
    if let Some(site) = &opts.site {
        ucloud_core::validate_site_name(site)?;
        cfg.node0.site.clone_from(site);
    }
    if let Some(ep) = &opts.node_endpoint {
        cfg.node0.endpoint = strip_port(ep).to_string();
        return Ok(cfg);
    }
    let ext_host = extract_ssh_host(&opts.ssh.target);
    let is_loopback = ext_host.eq_ignore_ascii_case("localhost")
        || ext_host == "127.0.0.1"
        || ext_host == "::1"
        || ext_host == "[::1]";
    let is_placeholder =
        cfg.node0.endpoint.is_empty() || cfg.node0.endpoint == "192.168.77.10";

    if is_placeholder {
        if !ext_host.is_empty() && !is_loopback {
            cfg.node0.endpoint = ext_host;
        }
    } else if !ext_host.is_empty()
        && !is_loopback
        && !cfg.node0.endpoint.eq_ignore_ascii_case(&ext_host)
    {
        bail!(
            "configured node0.endpoint `{}` differs from SSH host `{ext_host}`; \
             pass `--node-endpoint {ext_host}` (or `--node-endpoint {}`) \
             explicitly to confirm which address to advertise in the manifest",
            cfg.node0.endpoint,
            cfg.node0.endpoint
        );
    }
    Ok(cfg)
}

fn sign_controller_sub_cas(
    root_kp: &DualRootKeypair,
    root_ca_cert_pem: &str,
    org_id: &OrgId,
    ttl: u32,
    hostname: &str,
    id_csr_pem: &str,
    infra_csr_pem: &str,
) -> Result<(String, String)> {
    let id_cert = sign_sub_ca_csr(
        root_kp,
        root_ca_cert_pem,
        id_csr_pem,
        org_id,
        &format!("{hostname} User Identity CA"),
        SubCaBranch::Identity,
        ttl,
    )?;
    let infra_cert = sign_sub_ca_csr(
        root_kp,
        root_ca_cert_pem,
        infra_csr_pem,
        org_id,
        &format!("{hostname} Infrastructure CA"),
        SubCaBranch::Infrastructure,
        ttl,
    )?;
    Ok((id_cert, infra_cert))
}

#[allow(clippy::too_many_arguments)]
fn build_genesis_manifest(
    org_root: &LocalOrgRoot,
    cfg: &ClusterConfig,
    root_kp: &DualRootKeypair,
    node0_id: &NodeId,
    node0_wg_ip: Ipv4Addr,
    node0_wg_pubkey: &str,
    identity_ca_cert_pem: &str,
    infra_ca_cert_pem: &str,
) -> Result<GlobalManifest> {
    let root_pub = root_kp.public_key()?;
    let authoritative = AuthoritativeSection {
        schema_version: MANIFEST_SCHEMA_VERSION,
        revision: 1,
        org_id: org_root.org_id.clone(),
        org_name: cfg.org_name.clone(),
        org_domain: cfg.org_domain.clone(),
        network_id: org_root.network_id.clone(),
        cluster0_id: org_root.cluster0_id.clone(),
        root_public_key: root_pub,
        governance_signers: Vec::new(),
        root_ca_cert_pem: org_root.root_ca_cert_pem.clone(),
        identity_cas: vec![ControllerCaEntry {
            controller_node_id: node0_id.clone(),
            hostname: cfg.node0.hostname.clone(),
            cert_pem: identity_ca_cert_pem.to_string(),
            revoked: false,
        }],
        infra_cas: vec![ControllerCaEntry {
            controller_node_id: node0_id.clone(),
            hostname: cfg.node0.hostname.clone(),
            cert_pem: infra_ca_cert_pem.to_string(),
            revoked: false,
        }],
        founding_admins: vec![cfg.admin_username.clone()],
        governance: GovernancePolicy::default(),
        issued_at: Utc::now(),
    };

    let mut endpoints =
        vec![format!("https://{node0_wg_ip}:{}", cfg.network.api_port)];
    if cfg.network.expose_external_api {
        endpoints.push(format!(
            "https://{}:{}",
            cfg.node0.endpoint, cfg.network.api_port
        ));
    }
    let now = Utc::now();
    let cache = BootstrapCacheSection {
        revision: 1,
        org_id: org_root.org_id.clone(),
        updated_at: now,
        expires_at: BootstrapCacheSection::default_expires_at(now),
        cluster0_endpoints: endpoints.clone(),
        wireguard_peers: vec![WireGuardPeer {
            node_id: node0_id.clone(),
            hostname: cfg.node0.hostname.clone(),
            public_key: node0_wg_pubkey.to_string(),
            preshared_key_id: None,
            wireguard_ip: node0_wg_ip,
            endpoint: Some(format!(
                "{}:{}",
                cfg.node0.endpoint, cfg.network.wireguard_port
            )),
            is_relay: true,
            is_workstation: false,
        }],
        clusters: vec![ClusterDirectoryEntry {
            cluster_id: org_root.cluster0_id.clone(),
            name: "cluster-0".to_string(),
            is_cluster0: true,
            endpoints,
        }],
        recovery_snapshot_refs: Vec::new(),
        ssh_sealed: false,
        ssh_unsealed_until: None,
    };

    let signers = [(root_kp, org_root.root_ca_cert_pem.as_str())];
    Ok(GlobalManifest::build_and_sign(
        authoritative,
        &signers,
        cache,
        root_kp.p384_private_key_pem(),
        &org_root.root_ca_cert_pem,
    )?)
}

/// Permanently flips Cluster 0 from `single-node` to `ha` mode (one-way
/// ratchet) and, unless `--no-promote` is set, promotes selected (or
/// auto-selected) Ready worker nodes in-place into HA controllers without SSH.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_cluster_enable_ha(
    org: Option<&str>,
    endpoint: Option<String>,
    requested_nodes: &[String],
    no_promote: bool,
    kit_path: Option<&Path>,
    passphrase: Option<String>,
    shares: &[String],
    yes: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let org_name = ctx.meta.org_name.clone();
    let recovery_kit = load_recovery_kit(kit_path, Some(&org_name))?;
    let mut client = CluClient::connect(ctx, endpoint).await?;

    let current: GlobalManifest = client.get_json("/v1/manifest").await?;
    let targets =
        wait_for_ha_targets(&mut client, requested_nodes, no_promote).await?;

    let already_ha = current.authoritative.governance.ha_mode == HaMode::Ha;
    if already_ha && targets.is_empty() {
        println!(
            "Cluster 0 `{org_name}` is already in HA mode (auth rev {}).",
            current.authoritative.revision
        );
        return Ok(());
    }

    confirm_enable_ha(&org_name, already_ha, &targets, yes)?;

    let root_kp = unlock_org_root(&recovery_kit, passphrase, shares)?;
    if !already_ha {
        flip_manifest_to_ha(&mut client, &current, &root_kp, &org_name)
            .await?;
    }

    if targets.is_empty() {
        println!(
            "Note: Cluster 0 is operating in degraded HA mode until 2 \
             additional controllers join via `clu sudo clu node promote \
             <worker>` or `clu sudo --ttl 30m clu node add <host> --role \
             controller --ssh ubuntu@<ip>`."
        );
        return Ok(());
    }

    for target in &targets {
        promote_worker_zero_ssh(
            &mut client,
            &root_kp,
            target.node_id.as_str(),
        )
        .await?;
    }

    let final_nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    let ctrl_count = final_nodes
        .iter()
        .filter(|n| {
            n.role == NodeRole::Controller && n.state != NodeState::Revoked
        })
        .count();
    println!(
        "\nCluster 0 `{org_name}` is now running in HA mode ({ctrl_count} \
         controllers; TCP 22 remained sealed)."
    );
    println!(
        "Tip: run `clu wg up` to update your workstation tunnel with all \
         controller relay endpoints."
    );
    Ok(())
}

/// Promotes a single Ready worker node in-place into an HA Cluster 0
/// controller strictly over mTLS + WireGuard `wg0` (zero SSH).
pub async fn cmd_node_promote(
    org: Option<&str>,
    endpoint: Option<String>,
    node_ref: &str,
    kit_path: Option<&Path>,
    passphrase: Option<String>,
    shares: &[String],
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let org_name = ctx.meta.org_name.clone();
    let recovery_kit = load_recovery_kit(kit_path, Some(&org_name))?;
    let mut client = CluClient::connect(ctx, endpoint).await?;

    let current: GlobalManifest = client.get_json("/v1/manifest").await?;
    if current.authoritative.governance.ha_mode != HaMode::Ha {
        bail!(
            "Cluster 0 `{org_name}` is in single-node mode; run `clu sudo \
             clu cluster enable-ha` first"
        );
    }

    let root_kp = unlock_org_root(&recovery_kit, passphrase, shares)?;
    promote_worker_zero_ssh(&mut client, &root_kp, node_ref).await?;
    println!(
        "Tip: run `clu wg up` to update your workstation tunnel with the \
         new controller relay endpoint."
    );
    Ok(())
}

fn confirm_enable_ha(
    org_name: &str,
    already_ha: bool,
    targets: &[NodeRecord],
    yes: bool,
) -> Result<()> {
    if yes {
        return Ok(());
    }
    let prompt = if targets.is_empty() {
        format!(
            "Permanently switch Cluster 0 `{org_name}` from single-node to \
             HA mode? (one-way switch)"
        )
    } else {
        let names = targets
            .iter()
            .map(|n| n.hostname.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if already_ha {
            format!(
                "Promote Ready worker(s) [{names}] into HA controllers for \
                 `{org_name}` without opening SSH?"
            )
        } else {
            format!(
                "Permanently switch Cluster 0 `{org_name}` to HA mode \
                 (one-way) and promote [{names}] in-place without opening SSH?"
            )
        }
    };
    let confirmed = Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact()?;
    if !confirmed {
        bail!("aborted by operator");
    }
    Ok(())
}

async fn flip_manifest_to_ha(
    client: &mut CluClient,
    current: &GlobalManifest,
    root_kp: &DualRootKeypair,
    org_name: &str,
) -> Result<()> {
    let mut next_auth = current.authoritative.clone();
    next_auth.revision += 1;
    next_auth.governance.ha_mode = HaMode::Ha;

    let live_root_pem = current.authoritative.root_ca_cert_pem.clone();
    let signers = [(root_kp, live_root_pem.as_str())];
    let updated = current.update_authoritative(next_auth, &signers)?;

    let resp: EnableHaResponse = client
        .post_json(
            "/v1/cluster/enable-ha",
            &UpdateManifestRequest {
                manifest: updated.clone(),
            },
        )
        .await?;
    client.ctx.update_manifest(updated)?;
    println!(
        "Cluster 0 `{org_name}` switched to HA mode (auth rev {}, mode={}).",
        resp.authoritative_revision, resp.ha_mode
    );
    Ok(())
}

/// Enough workers exist for HA, but not all of them are ready.
#[derive(Debug)]
struct WorkersNotReady(Vec<String>);

impl std::fmt::Display for WorkersNotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HA needs 3 controllers, but these workers are not ready: {}; \
             check `clu node list`, or pass `--no-promote` to switch to HA \
             mode with the controllers you have",
            self.0.join(", ")
        )
    }
}

impl std::error::Error for WorkersNotReady {}

/// Selects the workers to promote, and gives them time to become ready.
///
/// Workers that have just joined restart `k3s` and may miss a few heartbeats.
async fn wait_for_ha_targets(
    client: &mut CluClient,
    requested: &[String],
    no_promote: bool,
) -> Result<Vec<NodeRecord>> {
    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(120);
    const POLL: std::time::Duration = std::time::Duration::from_secs(5);
    let start = std::time::Instant::now();
    let mut told = false;
    loop {
        let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
        let found = select_ha_promotion_targets(&nodes, requested, no_promote);
        match found {
            Err(why)
                if why.is::<WorkersNotReady>()
                    && start.elapsed() < PATIENCE =>
            {
                if !told {
                    println!("Waiting up to 2 minutes: {why}");
                    told = true;
                }
            }
            settled => return settled,
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Selects worker nodes to promote as part of `clu cluster enable-ha`.
fn select_ha_promotion_targets(
    all_nodes: &[NodeRecord],
    requested: &[String],
    no_promote: bool,
) -> Result<Vec<NodeRecord>> {
    if no_promote {
        return Ok(Vec::new());
    }
    let active_controllers = all_nodes
        .iter()
        .filter(|n| {
            n.role == NodeRole::Controller && n.state != NodeState::Revoked
        })
        .count();

    if !requested.is_empty() {
        let mut selected = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for name in requested {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let node =
                crate::commands::resolve_node_by_target(all_nodes, trimmed)?;
            if node.state == NodeState::Revoked {
                bail!("node `{}` is revoked", node.hostname);
            }
            if node.role == NodeRole::Controller {
                if node.state == NodeState::Ready {
                    println!(
                        "Node `{}` is already a Ready controller; skipping.",
                        node.hostname
                    );
                    continue;
                }
                bail!(
                    "controller `{}` is in state {:?}",
                    node.hostname,
                    node.state
                );
            }
            if node.state != NodeState::Ready {
                bail!(
                    "worker `{}` is in state {:?}; must be Ready before \
                     promotion",
                    node.hostname,
                    node.state
                );
            }
            if seen.insert(node.node_id.clone()) {
                selected.push(node.clone());
            }
        }
        return Ok(selected);
    }

    let needed = 3usize.saturating_sub(active_controllers);
    if needed == 0 {
        return Ok(Vec::new());
    }
    let mut ready_workers: Vec<NodeRecord> = all_nodes
        .iter()
        .filter(|n| n.role == NodeRole::Worker && n.state == NodeState::Ready)
        .cloned()
        .collect();
    ready_workers.sort_by(|a, b| a.hostname.cmp(&b.hostname));

    match ready_workers.len().cmp(&needed) {
        std::cmp::Ordering::Equal => Ok(ready_workers),
        std::cmp::Ordering::Less => {
            let late: Vec<String> = all_nodes
                .iter()
                .filter(|n| n.role == NodeRole::Worker)
                .filter(|n| {
                    ![NodeState::Ready, NodeState::Revoked].contains(&n.state)
                })
                .map(|n| n.hostname.clone())
                .collect();
            if ready_workers.len() + late.len() >= needed {
                return Err(WorkersNotReady(late).into());
            }
            Ok(Vec::new())
        }
        std::cmp::Ordering::Greater => {
            let avail = ready_workers
                .iter()
                .map(|n| n.hostname.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "{} Ready workers available ({avail}), but only {needed} \
                 needed for 3-controller HA quorum; pass `--nodes <w1>,<w2>` \
                 to choose explicitly (or `--no-promote` to flip HA mode \
                 without promoting)",
                ready_workers.len()
            );
        }
    }
}

async fn promote_worker_zero_ssh(
    client: &mut CluClient,
    root_kp: &DualRootKeypair,
    target_ref: &str,
) -> Result<()> {
    let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    let node =
        crate::commands::resolve_node_by_target(&nodes, target_ref)?.clone();
    if node.state == NodeState::Revoked {
        bail!("node `{}` ({}) is revoked", node.hostname, node.node_id);
    }

    if node.role == NodeRole::Controller && node.state == NodeState::Ready {
        println!(
            "Node `{}` is already a Ready controller; skipping.",
            node.hostname
        );
        return Ok(());
    }
    if node.role != NodeRole::Worker {
        bail!(
            "node `{}` has role {:?} and state {:?}",
            node.hostname,
            node.role,
            node.state
        );
    }

    println!(
        "\nPromoting worker `{}` ({}, wg_ip={}) to HA controller over mTLS \
         (zero SSH)...",
        node.hostname, node.node_id, node.wireguard_ip
    );
    let begin_path = format!("/v1/nodes/{}/promote/begin", node.node_id);
    let _: NodePromotionStatusResponse = client
        .post_json(&begin_path, &serde_json::json!({}))
        .await?;

    println!(
        "  [1/3] Waiting for `{}` to generate local CA CSRs...",
        node.hostname
    );
    let status_path = format!("/v1/nodes/{}/promote", node.node_id);
    let csrs_status = poll_promotion_phase(
        client,
        &status_path,
        PromotionPhase::CsrsReady,
        90,
    )
    .await?;
    let csr_report = csrs_status
        .record
        .csr_report
        .context("promotion CsrsReady response missing csr_report")?;

    println!(
        "  [2/3] Signing `{}` Identity & Infrastructure CAs with Org Root \
         and adding Raft learner...",
        node.hostname
    );
    sign_and_commit_promotion(
        client,
        root_kp,
        &node,
        &csr_report,
        csrs_status.config.pki.intermediate_ca_ttl_days,
    )
    .await?;

    println!(
        "  [3/3] Waiting for `{}` to join ucloud-etcd Raft, start \
         ucloud-ctl, and transition k3s-agent -> k3s server...",
        node.hostname
    );
    let _ = poll_promotion_phase(
        client,
        &status_path,
        PromotionPhase::Completed,
        300,
    )
    .await?;

    let final_manifest: GlobalManifest =
        client.get_json("/v1/manifest").await?;
    client.ctx.update_manifest(final_manifest)?;
    println!(
        "Promoted `{}` ({}, wg_ip={}) to HA Cluster 0 controller.",
        node.hostname, node.node_id, node.wireguard_ip
    );
    Ok(())
}

async fn sign_and_commit_promotion(
    client: &mut CluClient,
    root_kp: &DualRootKeypair,
    node: &NodeRecord,
    csr_report: &ucloud_bundle::ControllerCsrReport,
    sub_ca_ttl_days: u32,
) -> Result<()> {
    let current: GlobalManifest = client.get_json("/v1/manifest").await?;
    let (id_ca_cert, infra_ca_cert) = sign_controller_sub_cas(
        root_kp,
        &current.authoritative.root_ca_cert_pem,
        &current.authoritative.org_id,
        sub_ca_ttl_days,
        &node.hostname,
        &csr_report.identity_ca_csr_pem,
        &csr_report.infra_ca_csr_pem,
    )?;
    let updated_manifest = append_controller_cas_and_sign(
        &current,
        root_kp,
        &current.authoritative.root_ca_cert_pem,
        &node.node_id,
        &node.hostname,
        &id_ca_cert,
        &infra_ca_cert,
    )?;

    // `/promote/commit` synchronously cordons and drains the node before
    // adding the Raft learner. Avoid blind retries after transmission.
    let commit_path = format!("/v1/nodes/{}/promote/commit", node.node_id);
    let _: NodePromotionStatusResponse = client
        .post_json_non_idempotent_with_timeout(
            &commit_path,
            &CommitNodePromoteRequest {
                identity_ca_cert_pem: id_ca_cert,
                infra_ca_cert_pem: infra_ca_cert,
                updated_manifest: updated_manifest.clone(),
            },
            promote_commit_timeout(),
        )
        .await?;
    client.ctx.update_manifest(updated_manifest)?;
    Ok(())
}

/// The controller works for up to 6 minutes before it answers: it moves two
/// single-pod Longhorn deployments (105 s each), and then drains the node
/// (120 s). If `clu` gives up first, the promotion stops half-way.
fn promote_commit_timeout() -> std::time::Duration {
    std::time::Duration::from_secs(600)
}

async fn poll_promotion_phase(
    client: &CluClient,
    status_path: &str,
    target: PromotionPhase,
    timeout_secs: u64,
) -> Result<NodePromotionStatusResponse> {
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(timeout_secs);
    loop {
        let st: NodePromotionStatusResponse =
            client.get_json(status_path).await?;
        if st.record.phase == target {
            return Ok(st);
        }
        if st.record.phase == PromotionPhase::Failed {
            bail!(
                "promotion of `{}` failed: {}",
                st.node.hostname,
                st.record
                    .error
                    .as_deref()
                    .unwrap_or("unknown error on worker")
            );
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "timed out after {timeout_secs}s waiting for `{}` promotion \
                 phase {:?} (currently {:?})",
                st.node.hostname,
                target,
                st.record.phase
            );
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

pub struct ControllerAddOpts {
    pub org: Option<String>,
    pub endpoint: Option<String>,
    pub hostname: String,
    pub site: Option<String>,
    /// Erase unused disks, and use all storage of the node.
    pub claim_storage: bool,
    pub node_endpoint: Option<String>,
    pub ssh: SshTarget,
    pub stage_bins: Option<PathBuf>,
    pub deb: Option<PathBuf>,
    pub kit: Option<PathBuf>,
    pub passphrase: Option<String>,
    pub shares: Vec<String>,
}

/// Joins a secondary HA Cluster 0 controller (`node2`, `node3`) via the Wave 2
/// server-side CSR ceremony and live `ucloud-etcd` Raft + `k3s` expansion.
pub async fn cmd_node_add_controller(opts: ControllerAddOpts) -> Result<()> {
    let ctx = load_active_context(opts.org.as_deref())?;
    let org_name = ctx.meta.org_name.clone();
    let (org_root, _) =
        load_org_root_or_kit(opts.kit.as_deref(), Some(&org_name))?;
    let mut client = CluClient::connect(ctx, opts.endpoint).await?;

    let current: GlobalManifest = client.get_json("/v1/manifest").await?;
    if current.authoritative.governance.ha_mode != HaMode::Ha {
        bail!(
            "Cluster 0 is in single-node mode; run `clu sudo -- clu cluster \
             enable-ha` before adding controller nodes"
        );
    }
    ssh_check_reachable(&opts.ssh)?;

    let root_kp = unlock_org_root(
        &org_root.recovery_kit,
        opts.passphrase,
        &opts.shares,
    )?;
    let stage_source = resolve_controller_stage_source(
        opts.deb.as_deref(),
        opts.stage_bins.as_deref(),
    )?;
    let alloc: AllocateControllerIpResponse = client
        .post_json(
            "/v1/controllers/allocate-ip",
            &AllocateControllerIpRequest {
                hostname: opts.hostname.clone(),
            },
        )
        .await?;
    let assigned_wg_ip = alloc.wireguard_ip;
    let (ext_host, wg_endpoint) = resolve_controller_endpoint(
        opts.node_endpoint.as_deref(),
        &opts.ssh.target,
        org_root.config.network.wireguard_port,
    );

    println!(
        "Stage 2a: generating local CA & WireGuard keys on HA controller \
         `{}` ({})...",
        opts.hostname, opts.ssh.target
    );
    let csrs = stage2_prep_controller(
        &opts.ssh,
        &stage_source,
        &org_root.org_id,
        &opts.hostname,
    )?;
    let (node_id, mut payload) = register_ha_controller_and_build_payload(
        &mut client,
        &current,
        &root_kp,
        &org_root.config,
        &opts.hostname,
        opts.site.as_deref(),
        assigned_wg_ip,
        ext_host,
        wg_endpoint,
        csrs,
    )
    .await?;
    payload.claim_storage = opts.claim_storage;
    println!(
        "Stage 2b: starting HA controller `{}` (wg_ip={assigned_wg_ip})...",
        opts.hostname
    );
    let _ = run_stage2_controller_finish(&opts.ssh, &payload, false)?;
    println!(
        "HA controller `{}` ({node_id}, wg_ip={assigned_wg_ip}) joined \
         Cluster 0.",
        opts.hostname
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn register_ha_controller_and_build_payload(
    client: &mut CluClient,
    current: &GlobalManifest,
    root_kp: &DualRootKeypair,
    cfg: &ClusterConfig,
    hostname: &str,
    site: Option<&str>,
    assigned_wg_ip: Ipv4Addr,
    ext_host: String,
    wg_endpoint: String,
    csrs: ucloud_bundle::ControllerCsrReport,
) -> Result<(NodeId, ControllerApplyPayload)> {
    let live_root_pem = &current.authoritative.root_ca_cert_pem;
    let node_id = NodeId::new();
    let (id_ca_cert, infra_ca_cert) = sign_controller_sub_cas(
        root_kp,
        live_root_pem,
        &current.authoritative.org_id,
        cfg.pki.intermediate_ca_ttl_days,
        hostname,
        &csrs.identity_ca_csr_pem,
        &csrs.infra_ca_csr_pem,
    )?;
    let signed_manifest = append_controller_cas_and_sign(
        current,
        root_kp,
        live_root_pem,
        &node_id,
        hostname,
        &id_ca_cert,
        &infra_ca_cert,
    )?;
    let reg: RegisterControllerResponse = client
        .post_json(
            "/v1/controllers/register",
            &RegisterControllerRequest {
                node_id: node_id.clone(),
                hostname: hostname.to_string(),
                site: site.map(ToString::to_string),
                wireguard_ip: assigned_wg_ip,
                wireguard_pubkey: csrs.wireguard_pubkey,
                endpoint: Some(wg_endpoint),
                updated_manifest: signed_manifest,
            },
        )
        .await?;
    client.ctx.update_manifest(reg.manifest.clone())?;
    let payload = build_ha_controller_payload(
        cfg,
        &node_id,
        hostname,
        assigned_wg_ip,
        ext_host,
        id_ca_cert,
        infra_ca_cert,
        reg,
    );
    Ok((node_id, payload))
}

fn append_controller_cas_and_sign(
    current: &GlobalManifest,
    root_kp: &DualRootKeypair,
    root_ca_cert_pem: &str,
    node_id: &NodeId,
    hostname: &str,
    id_ca_cert: &str,
    infra_ca_cert: &str,
) -> Result<GlobalManifest> {
    let mut next_auth = current.authoritative.clone();
    next_auth.revision += 1;
    next_auth.identity_cas.push(ControllerCaEntry {
        controller_node_id: node_id.clone(),
        hostname: hostname.to_string(),
        cert_pem: id_ca_cert.to_string(),
        revoked: false,
    });
    next_auth.infra_cas.push(ControllerCaEntry {
        controller_node_id: node_id.clone(),
        hostname: hostname.to_string(),
        cert_pem: infra_ca_cert.to_string(),
        revoked: false,
    });
    Ok(current
        .update_authoritative(next_auth, &[(root_kp, root_ca_cert_pem)])?)
}

#[allow(clippy::too_many_arguments)]
fn build_ha_controller_payload(
    cfg: &ClusterConfig,
    node_id: &NodeId,
    hostname: &str,
    assigned_wg_ip: Ipv4Addr,
    ext_host: String,
    id_ca_cert: String,
    infra_ca_cert: String,
    reg: RegisterControllerResponse,
) -> ControllerApplyPayload {
    ControllerApplyPayload {
        version: 1,
        config: cfg.clone(),
        manifest: reg.manifest,
        node_id: node_id.clone(),
        hostname: hostname.to_string(),
        wireguard_ip: assigned_wg_ip,
        wireguard_prefix_len: cfg.network.wireguard_cidr.prefix_len(),
        external_endpoint: ext_host,
        identity_ca_cert_pem: id_ca_cert,
        infra_ca_cert_pem: infra_ca_cert,
        k3s_token: reg.k3s_token.clone(),
        k3s_agent_token: reg.k3s_agent_token,
        acme_eab_kid: String::new(),
        acme_eab_hmac_key_b64url: String::new(),
        ha_join: Some(HaControllerJoinInfo {
            etcd_initial_cluster: reg.etcd_initial_cluster,
            k3s_server_url: reg.k3s_server_url,
            k3s_token: reg.k3s_token,
            peer_psks: reg.peer_psks,
        }),
        admin_csr_pem: None,
        admin_principal_id: None,
        claim_storage: false,
    }
}

/// Revokes an HA Cluster 0 controller by signing a Global Manifest revision
/// with the offline Org Root that marks its Identity and Infrastructure CAs
/// revoked, removing its `ucloud-etcd` Raft member and `k3s` node.
pub async fn cmd_controller_revoke(
    org: Option<&str>,
    endpoint: Option<String>,
    node_id: &NodeId,
    kit_path: Option<&Path>,
    passphrase: Option<String>,
    shares: &[String],
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let org_name = ctx.meta.org_name.clone();
    let recovery_kit = load_recovery_kit(kit_path, Some(&org_name))?;
    let mut client = CluClient::connect(ctx, endpoint).await?;

    let current: GlobalManifest = client.get_json("/v1/manifest").await?;
    let root_kp = unlock_org_root(&recovery_kit, passphrase, shares)?;
    let mut next_auth = current.authoritative.clone();
    next_auth.revision += 1;
    for entry in &mut next_auth.identity_cas {
        if &entry.controller_node_id == node_id {
            entry.revoked = true;
        }
    }
    for entry in &mut next_auth.infra_cas {
        if &entry.controller_node_id == node_id {
            entry.revoked = true;
        }
    }
    let live_root_pem = current.authoritative.root_ca_cert_pem.clone();
    let updated = current.update_authoritative(
        next_auth,
        &[(&root_kp, live_root_pem.as_str())],
    )?;

    let resp: RevokeResponse = client
        .post_json(
            &format!("/v1/controllers/{node_id}/revoke"),
            &RevokeControllerRequest {
                updated_manifest: updated.clone(),
            },
        )
        .await?;
    client.ctx.update_manifest(updated)?;
    println!(
        "Revoked HA controller `{}` (revoked={}, CAs marked revoked in manifest)",
        resp.target, resp.revoked
    );
    Ok(())
}

/// Deterministically restores an Org Root recovery record from a 24-word
/// BIP-39 recovery phrase.
#[allow(clippy::too_many_arguments)]
pub fn cmd_recovery_restore(
    org_name: &str,
    org_id: &OrgId,
    mnemonic: Option<String>,
    mnemonic_file: Option<&PathBuf>,
    config_path: Option<&PathBuf>,
    allow_default_network: bool,
    passphrase: Option<String>,
    out_kit: Option<&PathBuf>,
    force: bool,
) -> Result<()> {
    let cfg = if let Some(path) = config_path {
        let raw = std::fs::read_to_string(path)?;
        let parsed = ClusterConfig::from_toml(&raw)?;
        if parsed.org_name != org_name {
            bail!(
                "config {} is for org `{}`, not `{org_name}`",
                path.display(),
                parsed.org_name
            );
        }
        parsed
    } else if allow_default_network {
        eprintln!(
            "Warning: restoring `{org_name}` with legacy static 10.90/91/92 \
             network CIDRs (`--allow-default-network`)."
        );
        ClusterConfig::with_defaults(org_name, "admin", "")
    } else {
        bail!(
            "`clu recovery restore` requires `--config <ucloud.toml>` so the \
             restored Org Root retains the cluster's exact network CIDRs \
             (printed on `paper-backup.txt`); pass `--allow-default-network` \
             only for legacy clusters on static 10.90/91/92 CIDRs"
        );
    };
    let phrase = match (mnemonic, mnemonic_file) {
        (_, Some(path)) => std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?
            .trim()
            .to_string(),
        (Some(m), None) => m,
        (None, None) => match std::env::var("UCLOUD_RECOVERY_MNEMONIC") {
            Ok(env_m) if !env_m.trim().is_empty() => env_m.trim().to_string(),
            _ => dialoguer::Password::new()
                .with_prompt("24-word BIP-39 Org Root recovery phrase")
                .interact()?,
        },
    };
    let root_kp = DualRootKeypair::from_mnemonic(&phrase)?;
    let root_ca_cert_pem = generate_self_signed_root_ca(
        &root_kp,
        org_id,
        &cfg.org_name,
        cfg.pki.root_ca_ttl_days,
    )?;

    let pass = match passphrase {
        Some(p) => p,
        None => match std::env::var("UCLOUD_RECOVERY_PASSPHRASE") {
            Ok(env_p) if !env_p.is_empty() => env_p,
            _ => dialoguer::Password::new()
                .with_prompt("New local Org Root passphrase (min 12 chars)")
                .with_confirmation("Confirm passphrase", "Passphrases differ")
                .interact()?,
        },
    };
    let kit = RecoveryKit::seal_with_passphrase(
        org_id,
        &cfg.org_name,
        &root_ca_cert_pem,
        &root_kp,
        &pass,
    )?;

    let local_root = LocalOrgRoot {
        version: 1,
        org_id: org_id.clone(),
        network_id: NetworkId::new(),
        cluster0_id: ClusterId::new(),
        config: cfg,
        root_ca_cert_pem,
        recovery_kit: kit.clone(),
        init_output_dir: out_kit
            .and_then(|p| p.parent().map(Path::to_path_buf)),
    };
    let saved_path = save_local_org_root(&local_root, force)?;
    if let Some(out) = out_kit {
        write_mode(out, &serde_json::to_string_pretty(&kit)?, 0o600)?;
    }

    let pub_key = root_kp.public_key()?;
    println!("Restored Org Root for `{org_name}` ({org_id})");
    println!("  Suite:       {}", pub_key.suite);
    println!("  Fingerprint: {}", pub_key.fingerprint_sha384);
    println!("  Local store: {}", saved_path.display());
    Ok(())
}

/// Recovers an expired human `org-admin` client certificate by proving
/// possession of the offline Org Root keypair to `/v1/recovery/admin-cert`.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_recovery_admin_cert(
    org: Option<&str>,
    username: Option<&str>,
    endpoint: Option<String>,
    kit_path: Option<&Path>,
    passphrase: Option<String>,
    shares: &[String],
    reset_elevation_auth: bool,
) -> Result<()> {
    // Load the recovery kit FIRST so any local root/context lookup is strictly
    // scoped to `recovery_kit.org_name` and can never pull settings from a
    // different organization.
    let recovery_kit = load_recovery_kit(kit_path, org)?;
    let root_kp = unlock_org_root(&recovery_kit, passphrase, shares)?;
    let local_root = load_local_org_root(Some(&recovery_kit.org_name)).ok();
    let existing_ctx = load_active_context(Some(&recovery_kit.org_name)).ok();

    let admin_user = username
        .map(str::to_string)
        .or_else(|| {
            existing_ctx
                .as_ref()
                .filter(|c| c.meta.role == Role::OrgAdmin)
                .map(|c| c.meta.username.clone())
        })
        .or_else(|| {
            local_root.as_ref().map(|r| r.config.admin_username.clone())
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "could not determine org-admin username for `{}`; pass \
                 `--username <user>`",
                recovery_kit.org_name
            )
        })?;
    let (csr_pem, key_pem) = generate_p384_csr(&admin_user, &[], &[])?;

    let nonce_bytes: [u8; 24] = rand::rng().random();
    let payload = AdminRecoveryPayload {
        org_id: recovery_kit.org_id.clone(),
        username: admin_user.clone(),
        csr_pem,
        nonce: hex::encode(nonce_bytes),
        issued_at: Utc::now(),
        reset_elevation_auth,
    };
    let payload_json = serde_json::to_string(&payload)?;
    let mut msg = b"ucloud-admin-recovery-v1:".to_vec();
    msg.extend_from_slice(payload_json.as_bytes());
    let signature = sign_dual_cms(
        &msg,
        &[(&root_kp, recovery_kit.root_ca_cert_pem.as_str())],
    )?;
    let req = AdminRecoveryRequest {
        payload_json,
        signature,
    };

    let ca_pem = existing_ctx.as_ref().map_or_else(
        || recovery_kit.root_ca_cert_pem.clone(),
        |c| c.manifest.ca_bundle_pem(),
    );
    let endpoints = collect_admin_recovery_endpoints(
        endpoint.as_deref(),
        existing_ctx.as_ref(),
        local_root.as_ref(),
        &recovery_kit.org_name,
    )?;

    let client = build_pinned_client(&ca_pem)?;
    let mut last_err = String::new();
    let mut recovered: Option<UserEnrollResponse> = None;
    for ep in &endpoints {
        let url = format!("{ep}/v1/recovery/admin-cert");
        match client.post(&url).json(&req).send().await {
            Ok(resp) if resp.status().is_success() => {
                recovered = Some(resp.json::<UserEnrollResponse>().await?);
                break;
            }
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                bail!("{url} returned {status}: {body}");
            }
            Err(err) => last_err = format!("{url}: {err}"),
        }
    }
    let resp = recovered.ok_or_else(|| {
        anyhow::anyhow!("admin recovery failed on all endpoints: {last_err}")
    })?;
    resp.manifest.verify()?;

    let ctx_dir = save_context(
        &resp.manifest,
        &resp.cert,
        &key_pem,
        &admin_user,
        Role::OrgAdmin,
        &resp.k8s_namespace,
        endpoint,
        true,
    )?;
    println!(
        "Recovered org-admin certificate for `{admin_user}` (serial {}, expires {})",
        resp.cert.serial_hex, resp.cert.expires_at
    );
    println!("Updated context: {}", ctx_dir.display());
    Ok(())
}

fn collect_admin_recovery_endpoints(
    endpoint: Option<&str>,
    existing_ctx: Option<&crate::context::LoadedContext>,
    local_root: Option<&LocalOrgRoot>,
    org_name: &str,
) -> Result<Vec<String>> {
    let mut endpoints = Vec::new();
    if let Some(ep) = endpoint {
        endpoints.push(ep.trim_end_matches('/').to_string());
    }
    if let Some(ctx) = existing_ctx {
        for ep in &ctx.manifest.bootstrap_cache.cluster0_endpoints {
            let clean = ep.trim_end_matches('/').to_string();
            if !endpoints.contains(&clean) {
                endpoints.push(clean);
            }
        }
    }
    if endpoints.is_empty() {
        if let Some(org_root) = local_root {
            let wg_ip = org_root.config.node0_wireguard_ip()?;
            endpoints.push(format!(
                "https://{wg_ip}:{}",
                org_root.config.network.api_port
            ));
            if org_root.config.network.expose_external_api
                && !org_root.config.node0.endpoint.is_empty()
            {
                endpoints.push(format!(
                    "https://{}:{}",
                    org_root.config.node0.endpoint,
                    org_root.config.network.api_port
                ));
            }
        }
    }
    if endpoints.is_empty() {
        bail!(
            "no Cluster 0 endpoint known for `{org_name}`; pass \
             `--endpoint https://<host>:8443`"
        );
    }
    Ok(endpoints)
}

fn resolve_controller_endpoint(
    node_endpoint: Option<&str>,
    ssh_target: &str,
    wg_port: u16,
) -> (String, String) {
    let ext_host = node_endpoint
        .map(strip_port)
        .filter(|s| !s.is_empty())
        .map_or_else(|| extract_ssh_host(ssh_target), str::to_string);
    let wg_endpoint = node_endpoint
        .map_or_else(|| format!("{ext_host}:{wg_port}"), str::to_string);
    (ext_host, wg_endpoint)
}

pub(crate) fn extract_ssh_host(target: &str) -> String {
    let host = target.rsplit_once('@').map_or(target, |(_, h)| h);
    host.trim().to_string()
}

fn strip_port(ep: &str) -> &str {
    ep.rsplit_once(':').map_or(ep, |(h, _)| h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promote_commit_timeout_covers_server_drain_window() {
        // Server-side `cordon_and_drain_for_promotion` allows up to 120s for
        // `kubectl drain` plus cordon + Raft member add overhead.
        assert!(
            promote_commit_timeout() >= std::time::Duration::from_secs(360)
        );
    }

    #[test]
    fn parses_ha_peer_specs_with_default_and_explicit_hostnames() {
        let primary = SshTarget {
            target: "ubuntu@203.0.113.10".to_string(),
            port: 22,
            ssh_key: None,
        };
        let specs = vec![
            "ubuntu@203.0.113.11".to_string(),
            "ctrl-c=ubuntu@203.0.113.12".to_string(),
        ];
        let parsed = parse_ha_peer_specs(&specs, "node1", &primary).unwrap();
        assert_eq!(
            parsed,
            vec![
                ("node2".to_string(), "ubuntu@203.0.113.11".to_string()),
                ("ctrl-c".to_string(), "ubuntu@203.0.113.12".to_string()),
            ]
        );

        let bad = vec!["BAD_HOST=ubuntu@203.0.113.13".to_string()];
        assert!(parse_ha_peer_specs(&bad, "node1", &primary).is_err());

        let dup_primary = vec!["node1=ubuntu@203.0.113.11".to_string()];
        assert!(parse_ha_peer_specs(&dup_primary, "node1", &primary).is_err());

        let dup_peer = vec![
            "ctrl-b=ubuntu@203.0.113.11".to_string(),
            "ctrl-b=ubuntu@203.0.113.12".to_string(),
        ];
        assert!(parse_ha_peer_specs(&dup_peer, "node1", &primary).is_err());

        // Reject peer targeting primary's own host or duplicating another peer's host.
        let same_as_primary = vec!["ubuntu@203.0.113.10".to_string()];
        assert!(
            parse_ha_peer_specs(&same_as_primary, "node1", &primary).is_err()
        );

        let dup_ssh_host = vec![
            "ubuntu@203.0.113.11".to_string(),
            "root@203.0.113.11".to_string(),
        ];
        assert!(parse_ha_peer_specs(&dup_ssh_host, "node1", &primary).is_err());
    }

    #[test]
    fn resolve_bootstrap_config_excludes_loopback_and_rejects_mismatched_endpoint(
    ) {
        let base_empty = ClusterConfig::with_defaults("acme", "alice", "");
        let loopback_opts = BootstrapCeremonyOpts {
            org: Some("acme".to_string()),
            ssh: SshTarget {
                target: "ubuntu@127.0.0.1".to_string(),
                port: 2222,
                ssh_key: None,
            },
            hostname_override: None,
            site: None,
            node_endpoint: None,
            ha_peers: Vec::new(),
            connect: false,
            seal: false,
            stage_bins: None,
            deb: None,
            kit: None,
            passphrase: None,
            shares: Vec::new(),
            endpoint_override: None,
            distro_channel: None,
            distro_dir: None,
        };
        let resolved =
            resolve_bootstrap_config(&base_empty, &loopback_opts).unwrap();
        assert_eq!(resolved.node0.endpoint, "");

        let base_explicit =
            ClusterConfig::with_defaults("acme", "alice", "203.0.113.10");
        let new_host_opts = BootstrapCeremonyOpts {
            ssh: SshTarget {
                target: "ubuntu@203.0.113.99".to_string(),
                port: 22,
                ssh_key: None,
            },
            ..loopback_opts
        };
        assert!(
            resolve_bootstrap_config(&base_explicit, &new_host_opts).is_err()
        );

        let override_opts = BootstrapCeremonyOpts {
            node_endpoint: Some("203.0.113.99".to_string()),
            ..new_host_opts
        };
        let ok =
            resolve_bootstrap_config(&base_explicit, &override_opts).unwrap();
        assert_eq!(ok.node0.endpoint, "203.0.113.99");
    }

    #[test]
    fn implicit_bootstrap_refuses_to_overwrite_existing_enrolled_org() {
        // Implicit bootstrap (no --org, no --kit) against an already-enrolled
        // org must fail unless resuming HA peers on a live primary.
        assert!(guard_implicit_bootstrap_target(
            None, None, "home", false, true, false
        )
        .is_err());
        // With --ha-peers before checking primary, allow proceeding to check
        // if primary is already up; if primary is NOT up (genesis), still fail.
        assert!(guard_implicit_bootstrap_target(
            None, None, "home", true, true, false
        )
        .is_ok());
        assert!(guard_implicit_bootstrap_target(
            None, None, "home", false, true, true
        )
        .is_err());
        // Explicit --org or init-only org (no enrolled context) succeeds.
        assert!(guard_implicit_bootstrap_target(
            Some("home"),
            None,
            "home",
            false,
            true,
            false
        )
        .is_ok());
        assert!(guard_implicit_bootstrap_target(
            None, None, "work", false, false, false
        )
        .is_ok());
    }

    #[test]
    fn selects_ha_promotion_targets_for_single_3node_resume_and_large_clusters(
    ) {
        let mk = |host: &str, role: NodeRole, state: NodeState| NodeRecord {
            node_id: NodeId::new(),
            cluster_id: ClusterId::new(),
            hostname: host.to_string(),
            role,
            state,
            site: ucloud_core::default_node_site(),
            site_settled: false,
            wireguard_ip: Ipv4Addr::new(10, 90, 0, 1),
            wireguard_pubkey: "PUB".to_string(),
            endpoint: None,
            capabilities: ucloud_core::NodeCapabilities::default(),
            enrolled_at: Utc::now(),
            last_seen: Utc::now(),
            cordoned: false,
            boot_id: None,
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            reboot_requested_at: None,
            reboot_force: false,
        };

        // 1-node cluster (0 workers) -> flip HA only, no auto targets.
        let one = vec![mk("node1", NodeRole::Controller, NodeState::Ready)];
        assert_eq!(
            select_ha_promotion_targets(&one, &[], false).unwrap().len(),
            0
        );

        // 3-node cluster (1 ctrl + 2 Ready workers) -> auto-select both sorted.
        let three = vec![
            mk("node1", NodeRole::Controller, NodeState::Ready),
            mk("worker-2", NodeRole::Worker, NodeState::Ready),
            mk("worker-1", NodeRole::Worker, NodeState::Ready),
        ];
        let picked = select_ha_promotion_targets(&three, &[], false).unwrap();
        let names: Vec<_> =
            picked.iter().map(|n| n.hostname.as_str()).collect();
        assert_eq!(names, vec!["worker-1", "worker-2"]);

        // A worker that is late must not leave HA with a single controller.
        let mut late = three.clone();
        late[1].state = NodeState::Offline;
        let err = select_ha_promotion_targets(&late, &[], false).unwrap_err();
        assert!(err.to_string().contains("worker-2"), "{err}");
        late[1].state = NodeState::Revoked;
        let none = select_ha_promotion_targets(&late, &[], false).unwrap();
        assert_eq!(none.len(), 0);

        // --no-promote overrides auto-selection.
        assert_eq!(
            select_ha_promotion_targets(&three, &[], true)
                .unwrap()
                .len(),
            0
        );

        // Interrupted resume (2 ctrls + 1 Ready worker) -> auto-selects remaining.
        let resumed = vec![
            mk("node1", NodeRole::Controller, NodeState::Ready),
            mk("worker-1", NodeRole::Controller, NodeState::Ready),
            mk("worker-2", NodeRole::Worker, NodeState::Ready),
        ];
        let rem = select_ha_promotion_targets(&resumed, &[], false).unwrap();
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].hostname, "worker-2");

        // Large cluster (1 ctrl + 3 Ready workers) -> refuses to guess; requires --nodes.
        let large = vec![
            mk("node1", NodeRole::Controller, NodeState::Ready),
            mk("worker-1", NodeRole::Worker, NodeState::Ready),
            mk("worker-2", NodeRole::Worker, NodeState::Ready),
            mk("worker-3", NodeRole::Worker, NodeState::Ready),
        ];
        assert!(select_ha_promotion_targets(&large, &[], false).is_err());

        // Explicit --nodes picks requested workers and skips already-Ready controllers.
        let explicit = select_ha_promotion_targets(
            &resumed,
            &["worker-1".to_string(), "worker-2".to_string()],
            false,
        )
        .unwrap();
        assert_eq!(explicit.len(), 1);
        assert_eq!(explicit[0].hostname, "worker-2");
    }
}
