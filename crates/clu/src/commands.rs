use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use dialoguer::Password;
use ucloud_api::{
    build_pinned_client, CreateNodeRequest, CreateNodeResponse,
    CreateUserRequest, CreateUserResponse, IssueServiceCertRequest,
    MaintenanceStatusResponse, NodeRebootRequest, NodeRebootResponse,
    PauseMaintenanceRequest, ResumeMaintenanceRequest, RevokeResponse,
    UserEnrollRequest, UserEnrollResponse,
};
use ucloud_bundle::{
    emit_autoinstall_yaml, emit_bootstrap_script, emit_cloud_init_yaml,
    emit_node_join_cloud_init, emit_node_join_script, emit_stage1_autoinstall,
    emit_stage1_cloud_init, init_org_root, init_organization, BinarySource,
    BootstrapBundle, UserInviteBundle,
};
use ucloud_core::{
    ClusterConfig, ClusterStatus, IssuedCertRecord, MaintenanceState,
    NodeRecord, NodeRole, PolicyConstraints, PrincipalKind, PrincipalRecord,
    Role,
};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::{generate_p384_csr, IssuedCertBundle, RecoveryKit};

use crate::ansible::{
    apply_ssh_host_opts, resolve_stage_bins_dir, run_stage2_worker, SshTarget,
};
use crate::ceremony::{cmd_node_add_controller, ControllerAddOpts};
use crate::client::CluClient;
use crate::context::{
    list_contexts, load_active_context, save_context, set_active_context,
    write_mode,
};
use crate::interview::run_interview;
use crate::vault::{confirm_mnemonic_quiz, save_local_org_root, LocalOrgRoot};

pub struct InitOpts {
    pub config: Option<PathBuf>,
    pub advanced: bool,
    pub output_dir: Option<PathBuf>,
    pub binary_base_url: Option<String>,
    pub passphrase: Option<String>,
    pub ssh_pubkey: Option<String>,
    pub yes: bool,
    pub no_paper_file: bool,
    pub one_shot: bool,
}

pub fn cmd_init(opts: InitOpts) -> Result<()> {
    let interactive = opts.config.is_none();
    let (mut cfg, passphrase) = match opts.config {
        Some(path) => {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            let cfg = ClusterConfig::from_toml(&raw)?;
            let pass = resolve_preseed_passphrase(&cfg, opts.passphrase)?;
            (cfg, pass)
        }
        None => run_interview(opts.advanced)?,
    };

    if let Some(key_arg) = opts.ssh_pubkey {
        cfg.node0.ssh_pubkey = Some(resolve_ssh_pubkey(&key_arg)?);
    }

    let out_dir = opts.output_dir.unwrap_or_else(|| {
        PathBuf::from(format!("ucloud-init-{}", cfg.org_name))
    });
    std::fs::create_dir_all(&out_dir)?;

    if opts.one_shot {
        return run_init_one_shot(
            &cfg,
            passphrase.as_deref(),
            &out_dir,
            opts.binary_base_url,
        );
    }

    run_init_stage1(
        &cfg,
        passphrase.as_deref(),
        &out_dir,
        interactive && !opts.yes,
        opts.no_paper_file,
    )
}

fn run_init_stage1(
    cfg: &ClusterConfig,
    passphrase: Option<&str>,
    out_dir: &Path,
    run_quiz: bool,
    no_paper_file: bool,
) -> Result<()> {
    let artifacts = init_org_root(cfg, passphrase)?;
    write_mode(&out_dir.join("ucloud.toml"), &cfg.to_toml()?, 0o644)?;
    write_mode(
        &out_dir.join("recovery-kit.ucloud-recovery.json"),
        &serde_json::to_string_pretty(&artifacts.recovery_kit)?,
        0o600,
    )?;
    if !artifacts.shamir_shares.is_empty() {
        write_mode(
            &out_dir.join("shamir-shares.txt"),
            &format!("{}\n", artifacts.shamir_shares.join("\n")),
            0o600,
        )?;
    }
    if !no_paper_file {
        write_mode(
            &out_dir.join("paper-backup.txt"),
            &artifacts.paper_backup_sheet,
            0o600,
        )?;
    }

    write_mode(
        &out_dir.join("cloud-init.yaml"),
        &emit_stage1_cloud_init(None, cfg.node0.ssh_pubkey.as_deref()),
        0o644,
    )?;
    write_mode(
        &out_dir.join("autoinstall.yaml"),
        &emit_stage1_autoinstall(
            &cfg.node0.hostname,
            &cfg.node0.ssh_user,
            cfg.node0.ssh_pubkey.as_deref(),
        ),
        0o644,
    )?;

    let root_store_path = save_local_org_root(&LocalOrgRoot {
        version: 1,
        org_id: artifacts.org_id.clone(),
        network_id: artifacts.network_id,
        cluster0_id: artifacts.cluster0_id,
        config: cfg.clone(),
        root_ca_cert_pem: artifacts.root_ca_cert_pem,
        recovery_kit: artifacts.recovery_kit.clone(),
    })?;

    println!("Initialized Ulti-cloud Org Root `{}`", cfg.org_name);
    println!("  Org ID:        {}", artifacts.org_id);
    println!(
        "  Crypto suite:  {}",
        artifacts.recovery_kit.root_public_key.suite
    );
    println!("  Local root:    {}", root_store_path.display());
    println!("  Output dir:    {}", out_dir.display());
    println!("\n{}", *artifacts.paper_backup_sheet);

    if run_quiz {
        confirm_mnemonic_quiz(&artifacts.mnemonic_24_words)?;
    }

    println!(
        "Stage 1 cloud-init.yaml contains ZERO secrets and can be pasted into \
         OVH, AWS, Hetzner, or KVM for one or many servers at once."
    );
    println!(
        "Next: install Ubuntu 24.04 LTS with `{}/cloud-init.yaml`, then run:\n  \
         clu bootstrap --org {} --ssh {}@{}",
        out_dir.display(),
        cfg.org_name,
        cfg.node0.ssh_user,
        cfg.node0.endpoint
    );
    Ok(())
}

fn run_init_one_shot(
    cfg: &ClusterConfig,
    passphrase: Option<&str>,
    out_dir: &Path,
    binary_base_url: Option<String>,
) -> Result<()> {
    let artifacts = init_organization(cfg, passphrase)?;
    write_mode(&out_dir.join("ucloud.toml"), &cfg.to_toml()?, 0o644)?;
    write_mode(
        &out_dir.join("manifest.json"),
        &artifacts.manifest.to_pretty_json()?,
        0o644,
    )?;
    write_mode(
        &out_dir.join("recovery-kit.ucloud-recovery.json"),
        &serde_json::to_string_pretty(&artifacts.recovery_kit)?,
        0o600,
    )?;
    if !artifacts.shamir_shares.is_empty() {
        write_mode(
            &out_dir.join("shamir-shares.txt"),
            &format!("{}\n", artifacts.shamir_shares.join("\n")),
            0o600,
        )?;
    }
    write_mode(
        &out_dir.join("bootstrap-bundle.json"),
        &serde_json::to_string_pretty(&artifacts.bootstrap_bundle)?,
        0o600,
    )?;

    let src = BinarySource {
        base_url: binary_base_url,
    };
    write_mode(
        &out_dir.join("cloud-init.yaml"),
        &emit_cloud_init_yaml(&artifacts.bootstrap_bundle, &src)?,
        0o644,
    )?;
    write_mode(
        &out_dir.join("autoinstall.yaml"),
        &emit_autoinstall_yaml(&artifacts.bootstrap_bundle, &src)?,
        0o644,
    )?;
    write_mode(
        &out_dir.join("bootstrap.sh"),
        &emit_bootstrap_script(&artifacts.bootstrap_bundle, &src)?,
        0o755,
    )?;

    let admin_key = artifacts
        .admin_cert
        .key_pem
        .as_deref()
        .context("missing admin key")?;
    let ctx_dir = save_context(
        &artifacts.manifest,
        &artifacts.admin_cert,
        admin_key,
        &cfg.admin_username,
        Role::OrgAdmin,
        &format!("u-{}", cfg.admin_username),
        None,
    )?;
    let _ = save_local_org_root(&LocalOrgRoot {
        version: 1,
        org_id: artifacts.manifest.authoritative.org_id.clone(),
        network_id: artifacts.manifest.authoritative.network_id.clone(),
        cluster0_id: artifacts.manifest.authoritative.cluster0_id.clone(),
        config: cfg.clone(),
        root_ca_cert_pem: artifacts
            .manifest
            .authoritative
            .root_ca_cert_pem
            .clone(),
        recovery_kit: artifacts.recovery_kit.clone(),
    })?;

    println!(
        "Initialized Ulti-cloud organization `{}` (one-shot mode)",
        cfg.org_name
    );
    println!(
        "  Org ID:        {}",
        artifacts.manifest.authoritative.org_id
    );
    println!("  Output dir:    {}", out_dir.display());
    println!("  Local context: {}", ctx_dir.display());
    Ok(())
}

fn resolve_ssh_pubkey(arg: &str) -> Result<String> {
    let path = Path::new(arg);
    if path.exists() {
        return Ok(std::fs::read_to_string(path)?.trim().to_string());
    }
    Ok(arg.trim().to_string())
}

pub struct SshPushOpts {
    pub bundle: PathBuf,
    pub target: String,
    pub port: u16,
    pub ssh_key: Option<PathBuf>,
    pub stage_bins_dir: Option<PathBuf>,
    pub binary_base_url: Option<String>,
}

pub fn cmd_bootstrap_ssh(opts: SshPushOpts) -> Result<()> {
    let raw = std::fs::read_to_string(&opts.bundle)
        .with_context(|| format!("reading {}", opts.bundle.display()))?;
    let bundle: BootstrapBundle = serde_json::from_str(&raw)?;
    bundle.manifest.verify()?;

    if let Some(bin_dir) = &opts.stage_bins_dir {
        stage_binaries_over_ssh(
            &opts.target,
            opts.port,
            opts.ssh_key.as_deref(),
            bin_dir,
            &["clud", "ucloud-ctl"],
        )?;
    }

    let script = emit_bootstrap_script(
        &bundle,
        &BinarySource {
            base_url: opts.binary_base_url,
        },
    )?;
    run_remote_script(
        &opts.target,
        opts.port,
        opts.ssh_key.as_deref(),
        &script,
    )?;
    println!(
        "Cluster 0 Node 0 `{}` bootstrapped successfully.",
        bundle.config.node0.hostname
    );
    Ok(())
}

pub async fn cmd_enroll(
    invite_arg: &str,
    endpoint_override: Option<String>,
) -> Result<()> {
    let raw = if Path::new(invite_arg).exists() {
        std::fs::read_to_string(invite_arg)?
    } else {
        invite_arg.to_string()
    };
    let invite = UserInviteBundle::from_compact_string(&raw)?;
    let (csr_pem, key_pem) = generate_p384_csr(&invite.username, &[], &[])?;

    let client = build_pinned_client(&invite.manifest.ca_bundle_pem())?;
    let endpoints: Vec<String> = match &endpoint_override {
        Some(ep) => vec![ep.trim_end_matches('/').to_string()],
        None => invite
            .manifest
            .bootstrap_cache
            .cluster0_endpoints
            .iter()
            .map(|e| e.trim_end_matches('/').to_string())
            .collect(),
    };

    let req = UserEnrollRequest {
        enroll_token: invite.enroll_token.clone(),
        csr_pem,
    };
    let mut enrolled: Option<UserEnrollResponse> = None;
    let mut last_err = String::new();
    for ep in &endpoints {
        let url = format!("{ep}/v1/enroll/user");
        match client.post(&url).json(&req).send().await {
            Ok(resp) if resp.status().is_success() => {
                enrolled = Some(resp.json::<UserEnrollResponse>().await?);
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

    let resp = enrolled
        .ok_or_else(|| anyhow::anyhow!("enrollment failed: {last_err}"))?;
    invite.manifest.verify_update(&resp.manifest)?;

    let ctx_dir = save_context(
        &resp.manifest,
        &resp.cert,
        &key_pem,
        &invite.username,
        invite.role,
        &resp.k8s_namespace,
        endpoint_override,
    )?;
    println!(
        "Enrolled `{}` (role: {}, namespace: {}) in `{}`",
        invite.username,
        invite.role,
        resp.k8s_namespace,
        resp.manifest.authoritative.org_name
    );
    println!("Credentials saved to {}", ctx_dir.display());
    Ok(())
}

pub async fn cmd_status(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let st: ClusterStatus = client.get_json("/v1/status").await?;

    println!("Organization: {} ({})", st.org_name, st.org_domain);
    println!("Org ID:       {}", st.org_id);
    println!("Cluster 0 ID: {}", st.cluster_id);
    let ha_note = match st.ha_mode {
        ucloud_core::HaMode::SingleNode => {
            format!("single-node ({} controller)", st.ready_controllers)
        }
        ucloud_core::HaMode::Ha => {
            let quorum_ok =
                st.ready_controllers * 2 > st.controller_nodes.max(1);
            let health = if quorum_ok {
                "quorum healthy"
            } else {
                "DEGRADED"
            };
            format!(
                "ha ({}/{} controllers ready, {health})",
                st.ready_controllers, st.controller_nodes
            )
        }
    };
    println!("HA Mode:      {ha_note}");
    println!(
        "Manifest:     authoritative rev {} / bootstrap cache rev {}",
        st.manifest_authoritative_rev, st.manifest_cache_rev
    );
    println!("Nodes:        {}/{} ready", st.ready_nodes, st.total_nodes);
    println!("Principals:   {} active", st.total_principals);
    println!("Certificates: {} active", st.active_certs);
    println!(
        "Kubernetes:   k3s={}, cert-manager={}",
        if st.k3s_healthy { "ready" } else { "unready" },
        if st.cert_manager_ready {
            "ready"
        } else {
            "pending"
        }
    );
    Ok(())
}

pub fn cmd_manifest_inspect(
    file: Option<&Path>,
    org: Option<&str>,
) -> Result<()> {
    let manifest = match file {
        Some(path) => {
            GlobalManifest::from_json(&std::fs::read_to_string(path)?)?
        }
        None => load_active_context(org)?.manifest,
    };
    manifest.verify()?;
    let a = &manifest.authoritative;
    let c = &manifest.bootstrap_cache;
    println!("Global Manifest VERIFIED (dual P-384 CMS + ML-DSA-87)");
    println!("  Org:           {} ({})", a.org_name, a.org_id);
    println!("  Domain:        {}", a.org_domain);
    println!("  Cluster 0 ID:  {}", a.cluster0_id);
    println!("  Crypto suite:  {}", a.root_public_key.suite);
    println!("  Root FP:       {}", a.root_public_key.fingerprint_sha384);
    println!("  Auth rev:      {}", a.revision);
    println!("  Cache rev:     {}", c.revision);
    println!("  Endpoints:     {}", c.cluster0_endpoints.join(", "));
    println!("  WG peers:      {}", c.wireguard_peers.len());
    Ok(())
}

pub async fn cmd_manifest_sync(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let mut client = CluClient::connect(ctx, endpoint).await?;
    let latest: GlobalManifest = client.get_json("/v1/manifest").await?;
    client.ctx.update_manifest(latest)?;
    println!(
        "Synced verified Global Manifest (auth rev {}, cache rev {})",
        client.ctx.manifest.authoritative.revision,
        client.ctx.manifest.bootstrap_cache.revision
    );
    Ok(())
}

pub fn cmd_recovery_verify(
    kit_path: &Path,
    passphrase: Option<String>,
    shares: &[String],
) -> Result<()> {
    let raw = std::fs::read_to_string(kit_path)?;
    let kit: RecoveryKit = serde_json::from_str(&raw)?;
    let restored = if shares.is_empty() {
        let pass = match passphrase {
            Some(p) => p,
            None => Password::new()
                .with_prompt("Recovery kit passphrase")
                .interact()?,
        };
        kit.unseal_with_passphrase(&pass)?
    } else {
        kit.unseal_with_shamir(shares)?
    };
    let pub_key = restored.public_key()?;
    if pub_key != kit.root_public_key {
        bail!("recovered public key does not match recovery kit metadata");
    }
    println!("Recovery kit VERIFIED for org `{}`", kit.org_name);
    println!("  Suite:       {}", pub_key.suite);
    println!("  Fingerprint: {}", pub_key.fingerprint_sha384);
    Ok(())
}

pub async fn cmd_user_add(
    org: Option<&str>,
    endpoint: Option<String>,
    username: String,
    email: Option<String>,
    kind: PrincipalKind,
    role: Role,
    out: Option<PathBuf>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: CreateUserResponse = client
        .post_json(
            "/v1/users",
            &CreateUserRequest {
                username,
                email,
                kind,
                role,
                constraints: PolicyConstraints::default(),
            },
        )
        .await?;

    println!(
        "Created principal `{}` (role: {}, kind: {}, namespace: {})",
        resp.principal.username,
        resp.principal.role,
        resp.principal.kind,
        resp.principal.k8s_namespace
    );
    if let Some(path) = out {
        write_mode(&path, &format!("{}\n", resp.invite_compact), 0o600)?;
        println!("Wrote single-use invite to {}", path.display());
    } else {
        println!("\nSingle-use invite (valid 24h):");
        println!("  clu enroll '{}'", resp.invite_compact);
    }
    Ok(())
}

pub async fn cmd_user_list(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let users: Vec<PrincipalRecord> = client.get_json("/v1/users").await?;
    for u in users {
        let state = if u.revoked { "REVOKED" } else { "active" };
        println!(
            "{:<18} {:<18} {:<8} {:<16} {}",
            u.username,
            u.role.to_string(),
            u.kind.to_string(),
            u.k8s_namespace,
            state
        );
    }
    Ok(())
}

pub async fn cmd_user_revoke(
    org: Option<&str>,
    endpoint: Option<String>,
    username: &str,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: RevokeResponse = client
        .post_empty(&format!("/v1/users/{username}/revoke"))
        .await?;
    println!("Revoked user `{}` (revoked={})", resp.target, resp.revoked);
    Ok(())
}

pub async fn cmd_user_invite(
    org: Option<&str>,
    endpoint: Option<String>,
    username: &str,
    out: Option<PathBuf>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: CreateUserResponse = client
        .post_empty(&format!("/v1/users/{username}/invite"))
        .await?;

    println!(
        "Issued fresh enrollment invite for `{}` (role: {}, namespace: {})",
        resp.principal.username,
        resp.principal.role,
        resp.principal.k8s_namespace
    );
    if let Some(path) = out {
        write_mode(&path, &format!("{}\n", resp.invite_compact), 0o600)?;
        println!("Wrote single-use invite to {}", path.display());
    } else {
        println!("\nSingle-use invite (valid 24h):");
        println!("  clu enroll '{}'", resp.invite_compact);
    }
    Ok(())
}

pub fn cmd_whoami(org: Option<&str>) -> Result<()> {
    let ctx = load_active_context(org)?;
    let remaining = ctx.meta.cert_expires_at - chrono::Utc::now();
    let hours = remaining.num_hours();
    let renew_note = if ctx.needs_auto_renewal() {
        "will auto-renew on next API call"
    } else {
        "healthy"
    };
    println!(
        "Organization: {} ({})",
        ctx.meta.org_name, ctx.manifest.authoritative.org_domain
    );
    println!(
        "Principal:    {} (role: {})",
        ctx.meta.username, ctx.meta.role
    );
    println!("Namespace:    {}", ctx.meta.k8s_namespace);
    println!(
        "Client cert:  expires {} ({hours}h remaining, {renew_note})",
        ctx.meta.cert_expires_at
    );
    if let Some(wg) = crate::wg::load_local_wg_state(&ctx.dir) {
        println!(
            "WireGuard:    {}/{} (device `{}`, iface `{}`)",
            wg.wireguard_ip,
            wg.wireguard_prefix_len,
            wg.device_name,
            wg.interface_name
        );
    } else {
        println!("WireGuard:    not configured (run `clu wg up` or `clu wg config`)");
    }
    Ok(())
}

pub struct NodeAddOpts {
    pub org: Option<String>,
    pub endpoint: Option<String>,
    pub hostname: String,
    pub role: NodeRole,
    pub node_endpoint: Option<String>,
    pub keep_breakglass_ssh: bool,
    pub out_dir: Option<PathBuf>,
    pub ssh_target: Option<String>,
    pub ssh_port: u16,
    pub ssh_key: Option<PathBuf>,
    pub stage_bins_dir: Option<PathBuf>,
    pub binary_base_url: Option<String>,
    pub passphrase: Option<String>,
    pub shares: Vec<String>,
}

pub async fn cmd_node_add(opts: NodeAddOpts) -> Result<()> {
    if opts.role == NodeRole::Controller {
        let Some(target) = opts.ssh_target else {
            bail!(
                "adding a controller node requires `--ssh <user@host>` for \
                 the Stage 2 CSR ceremony"
            );
        };
        return cmd_node_add_controller(ControllerAddOpts {
            org: opts.org,
            endpoint: opts.endpoint,
            hostname: opts.hostname,
            node_endpoint: opts.node_endpoint,
            ssh: SshTarget {
                target,
                port: opts.ssh_port,
                ssh_key: opts.ssh_key,
            },
            stage_bins: opts.stage_bins_dir,
            passphrase: opts.passphrase,
            shares: opts.shares,
        })
        .await;
    }

    let ctx = load_active_context(opts.org.as_deref())?;
    let client = CluClient::connect(ctx, opts.endpoint).await?;
    let resp: CreateNodeResponse = client
        .post_json(
            "/v1/nodes",
            &CreateNodeRequest {
                hostname: opts.hostname.clone(),
                role: opts.role,
                endpoint: opts.node_endpoint,
                keep_breakglass_ssh: opts.keep_breakglass_ssh,
            },
        )
        .await?;

    let src = BinarySource {
        base_url: opts.binary_base_url,
    };
    let out_dir = opts.out_dir.unwrap_or_else(|| {
        PathBuf::from(format!("ucloud-node-{}", opts.hostname))
    });
    std::fs::create_dir_all(&out_dir)?;

    write_mode(
        &out_dir.join("join-bundle.json"),
        &serde_json::to_string_pretty(&resp.join_bundle)?,
        0o600,
    )?;
    write_mode(
        &out_dir.join("cloud-init.yaml"),
        &emit_node_join_cloud_init(&resp.join_bundle, &src)?,
        0o644,
    )?;
    let join_script = emit_node_join_script(&resp.join_bundle, &src)?;
    write_mode(&out_dir.join("join.sh"), &join_script, 0o755)?;

    println!(
        "Created worker `{}` ({}, wg_ip={})",
        opts.hostname, resp.node_id, resp.join_bundle.assigned_wg_ip
    );
    println!("Join artifacts written to {}", out_dir.display());

    if let Some(ssh_target) = &opts.ssh_target {
        let ssh = SshTarget {
            target: ssh_target.clone(),
            port: opts.ssh_port,
            ssh_key: opts.ssh_key.clone(),
        };
        if let Ok(bins_dir) =
            resolve_stage_bins_dir(opts.stage_bins_dir.as_deref(), &["clud"])
        {
            run_stage2_worker(&ssh, &bins_dir, &resp.join_bundle)?;
        } else {
            run_remote_script(
                ssh_target,
                opts.ssh_port,
                opts.ssh_key.as_deref(),
                &join_script,
            )?;
        }
        println!("Worker `{}` joined over SSH.", opts.hostname);
    }
    Ok(())
}

pub async fn cmd_node_list(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    for n in nodes {
        let reboot_flag = if n.cordoned {
            "cordoned/rebooting"
        } else if n.reboot_requested_at.is_some() {
            "reboot-scheduled"
        } else if n.reboot_required {
            "reboot-required"
        } else {
            "-"
        };
        println!(
            "{:<16} {:<11} {:<9} {:<15} {:<18} {}",
            n.hostname,
            format!("{:?}", n.role).to_lowercase(),
            format!("{:?}", n.state).to_lowercase(),
            n.wireguard_ip,
            reboot_flag,
            n.node_id
        );
    }
    Ok(())
}

pub async fn cmd_node_reboot(
    org: Option<&str>,
    endpoint: Option<String>,
    target: &str,
    force: bool,
    reason: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let node_id = if target.starts_with("nd_") {
        target.to_string()
    } else {
        let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
        nodes
            .into_iter()
            .find(|n| n.hostname == target)
            .map(|n| n.node_id.to_string())
            .ok_or_else(|| anyhow::anyhow!("node `{target}` not found"))?
    };
    let resp: NodeRebootResponse = client
        .post_json(
            &format!("/v1/nodes/{node_id}/reboot"),
            &NodeRebootRequest { force, reason },
        )
        .await?;
    println!(
        "Scheduled coordinated reboot for `{}` ({}, force={})",
        resp.hostname, resp.node_id, resp.force
    );
    Ok(())
}

pub async fn cmd_maintenance_status(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let st: MaintenanceStatusResponse =
        client.get_json("/v1/maintenance").await?;
    println!("Maintenance Policy:");
    println!("  Unattended upgrades: {}", st.policy.unattended_upgrades);
    println!("  Auto-reboot:         {}", st.policy.auto_reboot);
    println!(
        "  Window (UTC):        {} (active now: {})",
        st.policy.window_utc, st.in_window_now
    );
    println!("  Max concurrent:      {}", st.policy.max_concurrent_nodes);
    println!("Coordinator State:");
    println!(
        "  Paused:              {}",
        if st.state.paused { "YES" } else { "no" }
    );
    if let Some(reason) = &st.state.pause_reason {
        println!("  Pause reason:        {reason}");
    }
    if let Some(by) = &st.state.paused_by {
        println!("  Paused by:           {by}");
    }
    println!("  Active reboot locks: {}", st.active_locks.len());
    for lock in &st.active_locks {
        println!(
            "    - {} ({:?}, phase={:?}, acquired={})",
            lock.hostname, lock.role, lock.phase, lock.acquired_at
        );
    }
    println!(
        "  Pending reboot:      {}",
        if st.pending_reboot_nodes.is_empty() {
            "none".to_string()
        } else {
            st.pending_reboot_nodes.join(", ")
        }
    );
    Ok(())
}

pub async fn cmd_maintenance_pause(
    org: Option<&str>,
    endpoint: Option<String>,
    reason: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let st: MaintenanceState = client
        .post_json(
            "/v1/maintenance/pause",
            &PauseMaintenanceRequest { reason },
        )
        .await?;
    println!(
        "Paused coordinated cluster maintenance (reason: {})",
        st.pause_reason.as_deref().unwrap_or("none")
    );
    Ok(())
}

pub async fn cmd_maintenance_resume(
    org: Option<&str>,
    endpoint: Option<String>,
    clear_locks: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let _: MaintenanceState = client
        .post_json(
            "/v1/maintenance/resume",
            &ResumeMaintenanceRequest { clear_locks },
        )
        .await?;
    println!(
        "Resumed coordinated cluster maintenance{}",
        if clear_locks {
            " (cleared active reboot locks)"
        } else {
            ""
        }
    );
    Ok(())
}

pub async fn cmd_node_revoke(
    org: Option<&str>,
    endpoint: Option<String>,
    node_id: &str,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: RevokeResponse = client
        .post_empty(&format!("/v1/nodes/{node_id}/revoke"))
        .await?;
    println!("Revoked node `{}` (revoked={})", resp.target, resp.revoked);
    Ok(())
}

pub async fn cmd_cert_issue(
    org: Option<&str>,
    endpoint: Option<String>,
    name: String,
    dns_names: Vec<String>,
    ip_addrs: Vec<IpAddr>,
    ttl_days: Option<u32>,
    out_dir: PathBuf,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let (csr_pem, key_pem) = generate_p384_csr(&name, &dns_names, &ip_addrs)?;
    let cert: IssuedCertBundle = client
        .post_json(
            "/v1/certs/service",
            &IssueServiceCertRequest {
                common_name: name.clone(),
                dns_names,
                ip_addrs,
                csr_pem,
                ttl_days,
            },
        )
        .await?;

    std::fs::create_dir_all(&out_dir)?;
    write_mode(&out_dir.join(format!("{name}.crt")), &cert.chain_pem, 0o644)?;
    write_mode(&out_dir.join(format!("{name}.key")), &key_pem, 0o600)?;
    write_mode(
        &out_dir.join("ca.crt"),
        &client.ctx.manifest.ca_bundle_pem(),
        0o644,
    )?;
    println!(
        "Issued service certificate `{name}` (serial {}, expires {})",
        cert.serial_hex, cert.expires_at
    );
    println!("Saved to {}", out_dir.display());
    Ok(())
}

pub async fn cmd_cert_renew(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let mut client = CluClient::connect(ctx, endpoint).await?;
    let cert = client.renew_self_cert().await?;
    println!(
        "Renewed client certificate (serial {}, expires {})",
        cert.serial_hex, cert.expires_at
    );
    Ok(())
}

pub async fn cmd_cert_list(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let certs: Vec<IssuedCertRecord> = client.get_json("/v1/certs").await?;
    for c in certs {
        let st = if c.revoked_at.is_some() {
            "REVOKED"
        } else {
            "active"
        };
        println!(
            "{:<26} {:<14} {:<8} {}",
            c.subject_cn, c.owner_username, st, c.serial_hex
        );
    }
    Ok(())
}

pub async fn cmd_cert_revoke(
    org: Option<&str>,
    endpoint: Option<String>,
    serial: &str,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: RevokeResponse = client
        .post_empty(&format!("/v1/certs/{serial}/revoke"))
        .await?;
    println!(
        "Revoked certificate `{}` (revoked={})",
        resp.target, resp.revoked
    );
    Ok(())
}

pub fn cmd_context_list() -> Result<()> {
    let (active, names) = list_contexts()?;
    if names.is_empty() {
        println!("No contexts configured. Run `clu init` or `clu enroll`.");
        return Ok(());
    }
    for name in names {
        let marker = if active.as_deref() == Some(name.as_str()) {
            "*"
        } else {
            " "
        };
        println!("{marker} {name}");
    }
    Ok(())
}

pub fn cmd_context_use(org_name: &str) -> Result<()> {
    set_active_context(org_name)?;
    println!("Switched active context to `{org_name}`");
    Ok(())
}

fn resolve_preseed_passphrase(
    cfg: &ClusterConfig,
    cli_pass: Option<String>,
) -> Result<Option<String>> {
    if cfg.pki.shamir_threshold.is_some() {
        return Ok(None);
    }
    if let Some(pass) = cli_pass {
        return Ok(Some(pass));
    }
    if let Ok(env_pass) = std::env::var("UCLOUD_RECOVERY_PASSPHRASE") {
        if !env_pass.is_empty() {
            return Ok(Some(env_pass));
        }
    }
    let pass = Password::new()
        .with_prompt("Offline Root CA recovery passphrase (min 8 chars)")
        .with_confirmation("Confirm passphrase", "Passphrases differ")
        .interact()?;
    Ok(Some(pass))
}

fn stage_binaries_over_ssh(
    target: &str,
    port: u16,
    ssh_key: Option<&Path>,
    bin_dir: &Path,
    bins: &[&str],
) -> Result<()> {
    for bin in bins {
        let local = bin_dir.join(bin);
        if !local.exists() {
            bail!("binary `{}` not found in {}", bin, bin_dir.display());
        }
        let mut scp = Command::new("scp");
        scp.args(["-o", "BatchMode=yes", "-P", &port.to_string()]);
        apply_ssh_host_opts(&mut scp);
        if let Some(key) = ssh_key {
            scp.arg("-i").arg(key);
        }
        scp.arg(&local).arg(format!("{target}:/tmp/{bin}"));
        let status = scp.status().context("running scp")?;
        if !status.success() {
            bail!("scp failed for `{bin}`");
        }
    }
    let install_cmd = bins
        .iter()
        .map(|b| format!("sudo install -m 0755 /tmp/{b} /usr/local/bin/{b} && rm -f /tmp/{b}"))
        .collect::<Vec<_>>()
        .join(" && ");
    run_remote_command(target, port, ssh_key, &install_cmd)
}

fn run_remote_script(
    target: &str,
    port: u16,
    ssh_key: Option<&Path>,
    script: &str,
) -> Result<()> {
    use std::io::Write;
    use std::process::Stdio;

    let mut ssh = Command::new("ssh");
    ssh.args(["-o", "BatchMode=yes", "-p", &port.to_string()]);
    apply_ssh_host_opts(&mut ssh);
    if let Some(key) = ssh_key {
        ssh.arg("-i").arg(key);
    }
    ssh.arg(target).arg("sudo bash -s").stdin(Stdio::piped());
    let mut child = ssh.spawn().context("spawning ssh")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("remote bootstrap script failed on {target}");
    }
    Ok(())
}

fn run_remote_command(
    target: &str,
    port: u16,
    ssh_key: Option<&Path>,
    cmd: &str,
) -> Result<()> {
    let mut ssh = Command::new("ssh");
    ssh.args(["-o", "BatchMode=yes", "-p", &port.to_string()]);
    apply_ssh_host_opts(&mut ssh);
    if let Some(key) = ssh_key {
        ssh.arg("-i").arg(key);
    }
    ssh.arg(target).arg(cmd);
    let status = ssh.status().context("running ssh command")?;
    if !status.success() {
        bail!("remote command failed on {target}");
    }
    Ok(())
}
