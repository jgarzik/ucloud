use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use dialoguer::{Confirm, Password};
use ucloud_api::{
    build_pinned_client, ClusterSshPolicyResponse, CreateNodeRequest,
    CreateNodeResponse, CreateUserRequest, CreateUserResponse,
    IssueServiceCertRequest, MaintenanceStatusResponse, NodeRebootRequest,
    NodeRebootResponse, PauseMaintenanceRequest, ResumeMaintenanceRequest,
    RevokeResponse, SealClusterSshRequest, UnsealClusterSshRequest,
    UserEnrollRequest, UserEnrollResponse,
};
use ucloud_bundle::{
    emit_node_join_cloud_init, emit_node_join_script, emit_stage1_autoinstall,
    emit_stage1_cloud_init, emit_stage1_post_install_script, init_org_root,
    BinarySource, UserInviteBundle,
};
use ucloud_core::{
    ClusterConfig, ClusterStatus, IssuedCertRecord, MaintenanceState,
    NodeRecord, NodeRole, PolicyConstraints, PrincipalKind, PrincipalRecord,
    Role,
};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::{generate_p384_csr, IssuedCertBundle, RecoveryKit};

use crate::absence::{
    check_leaving_date, format_leaving, format_node_state, load_departures,
    set_first_date,
};
use crate::ansible::{
    apply_ssh_host_opts, resolve_stage_bins_dir, run_stage2_worker,
    run_stage2_worker_deb, SshTarget,
};
use crate::ceremony::{cmd_node_add_controller, ControllerAddOpts};
use crate::client::CluClient;
use crate::context::{
    config_root, list_contexts, load_active_context, save_context,
    set_active_context, write_mode,
};
use crate::interview::run_interview;
use crate::net::{
    allocate_auto_network, parse_wg_allowed_ips, read_host_ipv4_routes,
};
use crate::vault::{
    confirm_mnemonic_quiz, init_search_dirs, lingering_plaintext_backups,
    lingering_plaintext_backups_in, lingering_recovery_kits_in,
    list_local_org_roots, load_local_org_root, org_root_path,
    save_local_org_root, secure_delete_file, LocalOrgRoot,
};

pub struct InitOpts {
    pub config: Option<PathBuf>,
    pub advanced: bool,
    pub output_dir: Option<PathBuf>,
    pub passphrase: Option<String>,
    pub ssh_pubkey: Option<String>,
    pub yes: bool,
    pub write_recovery_plaintext: bool,
    pub force: bool,
}

pub fn cmd_init(opts: InitOpts) -> Result<()> {
    let interactive = opts.config.is_none();
    let (mut cfg, passphrase) = match opts.config {
        Some(path) => {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            let mut cfg = ClusterConfig::from_toml(&raw)?;
            apply_preseed_network_policy(&raw, &mut cfg)?;
            let pass = resolve_preseed_passphrase(&cfg, opts.passphrase)?;
            (cfg, pass)
        }
        None => run_interview(opts.advanced)?,
    };

    if let Some(key_arg) = opts.ssh_pubkey {
        cfg.node0.ssh_pubkey = Some(resolve_ssh_pubkey(&key_arg)?);
    }

    if !opts.force && org_root_path(&cfg.org_name)?.exists() {
        bail!(
            "Org Root for `{}` already exists; pass `--force` to overwrite",
            cfg.org_name
        );
    }

    let out_dir = match opts.output_dir {
        Some(dir) => dir,
        None => config_root()?.join("init").join(&cfg.org_name),
    };
    if !opts.force
        && out_dir.join("recovery-kit.ucloud-recovery.json").exists()
    {
        bail!(
            "output directory {} already contains a recovery kit; pass \
             `--force` to overwrite",
            out_dir.display()
        );
    }
    run_init_stage1(
        &cfg,
        passphrase.as_deref(),
        &out_dir,
        interactive && !opts.yes,
        opts.write_recovery_plaintext,
        opts.force,
    )
}

fn run_init_stage1(
    cfg: &ClusterConfig,
    passphrase: Option<&str>,
    out_dir: &Path,
    run_quiz: bool,
    write_recovery_plaintext: bool,
    force: bool,
) -> Result<()> {
    // Generate Org Root and sealed RecoveryKit purely in RAM first.
    let artifacts = init_org_root(cfg, passphrase)?;
    let uses_shamir = !artifacts.shamir_shares.is_empty();
    display_and_confirm_recovery(
        cfg,
        &artifacts,
        uses_shamir,
        run_quiz,
        write_recovery_plaintext,
    )?;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(out_dir)?;

    write_mode(&out_dir.join("ucloud.toml"), &cfg.to_toml()?, 0o600)?;
    write_mode(
        &out_dir.join("recovery-kit.ucloud-recovery.json"),
        &serde_json::to_string_pretty(&artifacts.recovery_kit)?,
        0o600,
    )?;

    if write_recovery_plaintext {
        if uses_shamir {
            for (idx, share) in artifacts.shamir_shares.iter().enumerate() {
                write_mode(
                    &out_dir.join(format!("shamir-share-{}.txt", idx + 1)),
                    &format!("{share}\n"),
                    0o600,
                )?;
            }
        } else {
            write_mode(
                &out_dir.join("paper-backup.txt"),
                &artifacts.paper_backup_sheet,
                0o600,
            )?;
        }
    }

    write_mode(
        &out_dir.join("cloud-init.yaml"),
        &emit_stage1_cloud_init(None, cfg.node0.ssh_pubkey.as_deref()),
        0o644,
    )?;
    write_mode(
        &out_dir.join("post-install.sh"),
        &emit_stage1_post_install_script(),
        0o755,
    )?;
    if cfg.node0.ssh_pubkey.is_some() {
        write_mode(
            &out_dir.join("autoinstall.yaml"),
            &emit_stage1_autoinstall(
                &cfg.node0.hostname,
                &cfg.node0.ssh_user,
                cfg.node0.ssh_pubkey.as_deref(),
            ),
            0o644,
        )?;
    }

    let recorded_out = std::fs::canonicalize(out_dir)
        .unwrap_or_else(|_| out_dir.to_path_buf());
    let root_store_path = save_local_org_root(
        &LocalOrgRoot {
            version: 1,
            org_id: artifacts.org_id.clone(),
            network_id: artifacts.network_id.clone(),
            cluster0_id: artifacts.cluster0_id.clone(),
            config: cfg.clone(),
            root_ca_cert_pem: artifacts.root_ca_cert_pem.clone(),
            recovery_kit: artifacts.recovery_kit.clone(),
            init_output_dir: Some(recorded_out),
        },
        force,
    )?;

    let _ = set_active_context(&cfg.org_name);
    print_init_stage1_summary(
        cfg,
        &artifacts,
        &root_store_path,
        out_dir,
        uses_shamir,
        write_recovery_plaintext,
    );
    Ok(())
}

fn display_and_confirm_recovery(
    cfg: &ClusterConfig,
    artifacts: &ucloud_bundle::OrgRootArtifacts,
    uses_shamir: bool,
    run_quiz: bool,
    write_recovery_plaintext: bool,
) -> Result<()> {
    if uses_shamir {
        println!(
            "\nShamir M-of-N Org Root recovery shares for `{}` ({}):",
            cfg.org_name, artifacts.org_id
        );
        println!(
            "Network CIDRs: wg={}, svc={}, pod={}",
            cfg.network.wireguard_cidr,
            cfg.network.service_cidr,
            cfg.network.pod_cidr
        );
        for (idx, share) in artifacts.shamir_shares.iter().enumerate() {
            println!(
                "  Share {}/{}: {share}",
                idx + 1,
                artifacts.shamir_shares.len()
            );
        }
        println!(
            "Distribute each share to a separate custodian (plaintext shares \
             were {}written to disk).",
            if write_recovery_plaintext { "" } else { "NOT " }
        );
    } else {
        println!("\n{}", *artifacts.paper_backup_sheet);
        if run_quiz {
            confirm_mnemonic_quiz(&artifacts.mnemonic_24_words)?;
        }
    }
    Ok(())
}

fn print_init_stage1_summary(
    cfg: &ClusterConfig,
    artifacts: &ucloud_bundle::OrgRootArtifacts,
    root_store_path: &Path,
    out_dir: &Path,
    uses_shamir: bool,
    write_recovery_plaintext: bool,
) {
    println!("\nInitialized Ulti-cloud Org Root `{}`", cfg.org_name);
    println!("  Org ID:        {}", artifacts.org_id);
    println!(
        "  Crypto suite:  {}",
        artifacts.recovery_kit.root_public_key.suite
    );
    println!("  Network:       {}", cfg.network.supernet_summary());
    println!("  Local root:    {}", root_store_path.display());
    println!("  Output dir:    {}", out_dir.display());
    if cfg.node0.ssh_pubkey.is_none() {
        println!(
            "  Note:          autoinstall.yaml omitted (pass `--ssh-pubkey` \
             for bare-metal ISO installs so the host is SSH-accessible)."
        );
    }

    if write_recovery_plaintext {
        if uses_shamir {
            println!(
                "  WARNING:       wrote {} plaintext share files \
                 (shamir-share-1.txt .. shamir-share-{}.txt) to {}; move \
                 offline and run `clu recovery cleanup --org {}`.",
                artifacts.shamir_shares.len(),
                artifacts.shamir_shares.len(),
                out_dir.display(),
                cfg.org_name
            );
        } else {
            println!(
                "  WARNING:       wrote plaintext paper-backup.txt to {}; \
                 move offline and run `clu recovery cleanup --org {}`.",
                out_dir.display(),
                cfg.org_name
            );
        }
    } else {
        println!(
            "  Plaintext:     none written to disk (displayed on stdout only)."
        );
    }

    println!("\nStage 1 provisioning (both files contain ZERO secrets and preserve your provider SSH key):");
    println!(
        "  Cloud VMs (AWS, Hetzner, OVH Public Cloud, KVM): install Ubuntu 24.04 LTS\n\
         \x20   with your own SSH public key and optionally paste:\n\
         \x20   {}",
        out_dir.join("cloud-init.yaml").display()
    );
    println!(
        "  Dedicated / Bare Metal (OVH Dedicated, etc.): install Ubuntu 24.04 LTS\n\
         \x20   with your own SSH public key; leave post-install blank (auto-prepped\n\
         \x20   over SSH) or paste:\n\
         \x20   {}",
        out_dir.join("post-install.sh").display()
    );
    let target_host = if cfg.node0.endpoint.is_empty() {
        "<server-ip>"
    } else {
        cfg.node0.endpoint.as_str()
    };
    println!(
        "\nNext: once Ubuntu 24.04 LTS is SSH-accessible, run:\n  \
         clu bootstrap --org {} --ssh {}@{target_host} --connect",
        cfg.org_name, cfg.node0.ssh_user
    );
}

fn resolve_ssh_pubkey(arg: &str) -> Result<String> {
    let path = Path::new(arg);
    if path.exists() {
        return Ok(std::fs::read_to_string(path)?.trim().to_string());
    }
    Ok(arg.trim().to_string())
}

/// Applies auto-CIDR allocation rules to a preseed `ucloud.toml`:
/// - All 3 CIDR keys (`wireguard_cidr`, `pod_cidr`, `service_cidr`) omitted
///   (even if other `[network]` keys like `expose_public_ingress` are set):
///   auto-allocates a fresh non-overlapping supernet while keeping all other
///   `[network]` fields intact.
/// - 1 or 2 CIDR keys set: fails with an error instead of silently mixing
///   explicit CIDRs with shared static defaults.
/// - All 3 CIDR keys set: keeps the explicit CIDRs verbatim.
fn apply_preseed_network_policy(
    raw_toml: &str,
    cfg: &mut ClusterConfig,
) -> Result<()> {
    let val: toml::Value = toml::from_str(raw_toml)?;
    let net_table = val.get("network").and_then(toml::Value::as_table);
    let cidr_keys = ["wireguard_cidr", "pod_cidr", "service_cidr"];
    let present: Vec<&str> = match net_table {
        Some(tbl) => cidr_keys
            .iter()
            .copied()
            .filter(|k| tbl.contains_key(*k))
            .collect(),
        None => Vec::new(),
    };
    match present.len() {
        0 => {
            let alloc = allocate_auto_network()?;
            cfg.network.wireguard_cidr = alloc.wireguard_cidr;
            cfg.network.service_cidr = alloc.service_cidr;
            cfg.network.pod_cidr = alloc.pod_cidr;
            cfg.validate()?;
            Ok(())
        }
        3 => Ok(()),
        _ => bail!(
            "partial CIDR configuration under `[network]` (found: {}); \
             specify all three of `wireguard_cidr`, `service_cidr`, and \
             `pod_cidr`, or omit all three to auto-allocate a non-overlapping \
             supernet",
            present.join(", ")
        ),
    }
}

pub async fn cmd_enroll(
    invite_arg: &str,
    endpoint_override: Option<String>,
    force: bool,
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
        force,
    )?;
    println!(
        "Enrolled `{}` (role: {}, namespace: {}) in `{}`",
        invite.username,
        invite.role,
        resp.k8s_namespace,
        resp.manifest.authoritative.org_name
    );
    println!("Credentials saved to {}", ctx_dir.display());
    if matches!(invite.role, Role::OrgAdmin | Role::ClusterAdmin) {
        maybe_enroll_admin_elevation_after_invite(
            &resp.manifest.authoritative.org_name,
        )
        .await;
    }
    Ok(())
}

async fn maybe_enroll_admin_elevation_after_invite(org_name: &str) {
    let Ok(ctx) = load_active_context(Some(org_name)) else {
        return;
    };
    let Ok(client) = CluClient::connect_standing(ctx, None).await else {
        return;
    };
    if let Ok(st) = client
        .get_json::<ucloud_api::ElevationAuthStatusResponse>(
            "/v1/elevation/auth",
        )
        .await
    {
        if st.enrolled {
            println!(
                "Step-up elevation auth is already enrolled for `{}` \
                 (reusing existing factor).",
                st.username
            );
            return;
        }
    }
    let has_non_interactive =
        crate::sudo::read_non_interactive_passphrase(None)
            .ok()
            .flatten()
            .is_some();
    if std::io::IsTerminal::is_terminal(&std::io::stdin())
        || has_non_interactive
    {
        println!(
            "\nAdmin principals operate with Zero Standing Privileges. \
             Setting up your `clu sudo` step-up factor..."
        );
        if let Err(err) =
            crate::sudo::enroll_elevation_with_client(&client, None, None)
                .await
        {
            eprintln!(
                "Warning: step-up auth enrollment was not completed ({err}); \
                 run `clu --org {org_name} sudo enroll` before running admin \
                 actions."
            );
        }
    } else {
        println!(
            "Note: enroll your `clu sudo` step-up factor before running \
             admin actions (`clu --org {org_name} sudo enroll`)."
        );
    }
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
    print_status_capacity_and_quota(&st);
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
    if st.storage_pool_count > 0 {
        let engine = st.storage_engine.as_deref().unwrap_or("longhorn");
        println!(
            "Storage:      {engine}={}, {} pool(s) (run `clu df`)",
            if st.storage_engine_ready {
                "ready"
            } else {
                "initializing"
            },
            st.storage_pool_count
        );
    }
    let ssh_note = if st.ssh_sealed {
        match st.ssh_unsealed_until {
            Some(until) => format!(
                "temporarily unsealed until {} (auto-reseals)",
                until.to_rfc3339()
            ),
            None => "sealed (TCP 22 dropped cluster-wide)".to_string(),
        }
    } else {
        "open (run `clu sudo -- clu cluster seal` once WireGuard + k3s are verified)"
            .to_string()
    };
    println!("SSH Policy:   {ssh_note}");
    for notice in &st.notices {
        println!("Notice:       {notice}");
    }
    warn_if_plaintext_backups_linger(&st.org_name);
    Ok(())
}

fn print_status_capacity_and_quota(st: &ClusterStatus) {
    if st.total_cpu_cores > 0 || st.total_memory_bytes > 0 {
        let ram = crate::format::format_bytes_binary(st.total_memory_bytes);
        let storage = if st.total_fs_bytes > 0 {
            let total = crate::format::format_bytes_binary(st.total_fs_bytes);
            let avail =
                crate::format::format_bytes_binary(st.available_fs_bytes);
            if st.unclaimed_storage_bytes > 0 {
                let free = crate::format::format_bytes_binary(
                    st.unclaimed_storage_bytes,
                );
                format!(", {total} fs ({avail} avail) + {free} free")
            } else {
                format!(", {total} fs ({avail} avail)")
            }
        } else if st.total_storage_bytes > 0 {
            let total =
                crate::format::format_bytes_binary(st.total_storage_bytes);
            if st.unclaimed_storage_bytes > 0 {
                let free = crate::format::format_bytes_binary(
                    st.unclaimed_storage_bytes,
                );
                format!(", {total} disk ({free} free)")
            } else {
                format!(", {total} disk")
            }
        } else {
            String::new()
        };
        let gpu_label = if st.total_gpus == 1 { "GPU" } else { "GPUs" };
        println!(
            "Capacity:     {} vCPU, {ram} RAM{storage}, {} {gpu_label}",
            st.total_cpu_cores, st.total_gpus
        );
    }
    if let Some(q) = &st.default_user_quota {
        match q.mode {
            ucloud_core::UserQuotaMode::Unlimited => {
                println!(
                    "User Quota:   unlimited (fair-share; opt-in caps via `clu user quota set`)"
                );
            }
            ucloud_core::UserQuotaMode::Auto => {
                println!(
                    "User Quota:   default {} CPU / {} RAM / {} pods (auto)",
                    q.cpu_limits, q.memory_limits, q.max_pods
                );
            }
            ucloud_core::UserQuotaMode::Fixed => {
                println!(
                    "User Quota:   default {} CPU / {} RAM / {} pods (fixed)",
                    q.cpu_limits, q.memory_limits, q.max_pods
                );
            }
        }
    }
}

pub async fn cmd_cluster_seal(
    org: Option<&str>,
    endpoint: Option<String>,
    reason: Option<String>,
    force: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    seal_cluster_with_client(&client, reason, force).await
}

/// Verifies that BOTH the WireGuard overlay tunnel passes traffic AND `k3s` is
/// reporting healthy (retrying up to `timeout_secs` so post-bootstrap startups
/// settle cleanly) before allowing `--seal` to drop TCP 22 cluster-wide.
async fn verify_overlay_and_k3s_before_seal(
    client: &CluClient,
    timeout_secs: u64,
) -> Result<()> {
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(timeout_secs);
    loop {
        let last_err = match client
            .get_json_over_overlay::<ClusterStatus>("/v1/status")
            .await
        {
            Ok(st) if st.k3s_healthy => return Ok(()),
            Ok(_) => "WireGuard overlay reachable, waiting for k3s=ready"
                .to_string(),
            Err(err) => format!("WireGuard overlay check failed: {err}"),
        };
        if std::time::Instant::now() >= deadline {
            bail!(
                "refusing to seal break-glass SSH: {last_err}; verify \
                 WireGuard UDP 51820 and `clu status` (`k3s=ready`), or run \
                 `clu sudo -- clu cluster seal --force`"
            );
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// Seals break-glass SSH cluster-wide, verifying WireGuard overlay + k3s
/// health first (unless `force`), and automatically acquiring (and immediately
/// revoking) a short-lived in-memory elevation lease when not already elevated.
pub async fn cmd_cluster_seal_elevated(
    org: Option<&str>,
    endpoint: Option<String>,
    reason: Option<String>,
    force: bool,
    enrolled: Option<&crate::sudo::EnrolledFactorInfo>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    if !force {
        verify_overlay_and_k3s_before_seal(&client, 45).await?;
    }
    let lease = crate::sudo::acquire_in_memory_elevation(
        client,
        Role::ClusterAdmin,
        ucloud_api::DEFAULT_ELEVATION_CMD_TTL_SECS,
        reason.as_deref().unwrap_or("seal break-glass SSH"),
        enrolled,
    )
    .await?;
    let res =
        seal_cluster_with_client(&lease.elevated_client, reason, true).await;
    lease.revoke().await;
    res
}

/// Seals break-glass SSH using an already-elevated `CluClient` (reused by
/// `clu bootstrap --connect --seal` to share a single elevation lease).
pub async fn seal_cluster_with_elevated_client(
    client: &CluClient,
    reason: Option<String>,
    force: bool,
) -> Result<()> {
    if !force {
        verify_overlay_and_k3s_before_seal(client, 45).await?;
    }
    seal_cluster_with_client(client, reason, true).await
}

async fn seal_cluster_with_client(
    client: &CluClient,
    reason: Option<String>,
    force: bool,
) -> Result<()> {
    if !force {
        verify_overlay_and_k3s_before_seal(client, 45).await?;
    }
    let resp: ClusterSshPolicyResponse = client
        .post_json("/v1/cluster/seal", &SealClusterSshRequest { reason })
        .await?;
    println!(
        "Break-glass SSH sealed cluster-wide (manifest cache rev {}).",
        resp.manifest_cache_rev
    );
    println!(
        "All nodes will drop inbound TCP 22 on their next heartbeat \
         (~15s). Use `clu sudo -- clu cluster unseal --ttl 30m` for \
         time-boxed emergency access."
    );
    Ok(())
}

pub async fn cmd_cluster_unseal(
    org: Option<&str>,
    endpoint: Option<String>,
    ttl: Option<&str>,
    reason: Option<String>,
) -> Result<()> {
    let ttl_secs = match ttl {
        Some(raw) => Some(ucloud_core::parse_duration_secs(raw)?),
        None => None,
    };
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: ClusterSshPolicyResponse = client
        .post_json(
            "/v1/cluster/unseal",
            &UnsealClusterSshRequest { ttl_secs, reason },
        )
        .await?;
    if let Some(until) = resp.ssh_unsealed_until {
        println!(
            "Break-glass SSH temporarily unsealed until {} (manifest cache \
             rev {}).",
            until.to_rfc3339(),
            resp.manifest_cache_rev
        );
        println!(
            "Nodes will automatically re-seal TCP 22 when the window expires \
             (or immediately via `clu sudo -- clu cluster seal`)."
        );
    } else {
        println!(
            "Updated SSH policy (manifest cache rev {}).",
            resp.manifest_cache_rev
        );
    }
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

/// Securely overwrites and deletes lingering plaintext `paper-backup.txt` and
/// `shamir-share-*.txt` files for an organization (and with
/// `--remove-local-root`, also removes `roots/<org>.root.json` and any local
/// `recovery-kit.ucloud-recovery.json` copies for true zero-root-material
/// offline custody).
pub fn cmd_recovery_cleanup(
    org: Option<&str>,
    dir: Option<&Path>,
    yes: bool,
    remove_local_root: bool,
) -> Result<()> {
    let org_name = resolve_cleanup_org(org)?;
    let checked_dirs = init_search_dirs(&org_name, dir);
    let mut targets = lingering_plaintext_backups_in(&org_name, dir);
    let local_root_file = org_root_path(&org_name)?;
    if remove_local_root {
        if local_root_file.exists() {
            targets.push(local_root_file.clone());
        }
        for kit in lingering_recovery_kits_in(&org_name, dir) {
            if !targets.contains(&kit) {
                targets.push(kit);
            }
        }
    }
    if targets.is_empty() {
        let checked: Vec<String> = checked_dirs
            .iter()
            .map(|d| d.display().to_string())
            .collect();
        println!(
            "No lingering recovery files found for `{org_name}` \
             (checked: {}).",
            checked.join(", ")
        );
        return Ok(());
    }

    println!(
        "Files scheduled for secure deletion (zero-overwrite + unlink) for `{org_name}`:"
    );
    for t in &targets {
        println!("  - {}", t.display());
    }
    if remove_local_root {
        println!(
            "Note: removing local sealed Org Root and recovery kit requires \
             passing `--kit <offline-path>` for future governance ceremonies."
        );
    }
    if !yes {
        let confirmed = Confirm::new()
            .with_prompt(
                "Confirm you have verified an offline backup and want to \
                 securely delete these local files?",
            )
            .default(false)
            .interact()?;
        if !confirmed {
            bail!("aborted by operator");
        }
    }
    for t in &targets {
        secure_delete_file(t)?;
    }
    println!(
        "Securely deleted {} recovery file(s) for `{org_name}`.",
        targets.len()
    );
    Ok(())
}

fn resolve_cleanup_org(org: Option<&str>) -> Result<String> {
    if let Some(name) = org {
        ucloud_core::validate_dns_label(name, "org_name")?;
        return Ok(name.to_string());
    }
    let (active, enrolled) = list_contexts()?;
    if let Some(active_org) = active {
        return Ok(active_org);
    }
    let mut candidates = BTreeSet::new();
    for name in enrolled {
        candidates.insert(name);
    }
    for root in list_local_org_roots()? {
        candidates.insert(root.config.org_name);
    }
    match candidates.len() {
        1 => Ok(candidates.into_iter().next().unwrap_or_default()),
        0 => bail!("no local organization found; pass `--org <org_name>`"),
        _ => bail!(
            "multiple local organizations exist; pass `--org <org_name>`"
        ),
    }
}

fn warn_if_plaintext_backups_linger(org_name: &str) {
    let lingering = lingering_plaintext_backups(org_name);
    if !lingering.is_empty() {
        let names: Vec<String> = lingering
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()))
            .map(str::to_string)
            .collect();
        eprintln!(
            "Warning: plaintext recovery file(s) still on disk for `{org_name}` \
             ({}). Move offline and run `clu recovery cleanup --org {org_name}`.",
            names.join(", ")
        );
    }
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
    let mut users: Vec<PrincipalRecord> = client.get_json("/v1/users").await?;
    if users.is_empty() {
        println!("No principals registered.");
        return Ok(());
    }
    users.sort_by(|a, b| a.username.cmp(&b.username));
    let rows: Vec<Vec<String>> = users
        .into_iter()
        .map(|u| {
            let state = if u.revoked { "REVOKED" } else { "active" };
            vec![
                u.username,
                u.role.to_string(),
                u.kind.to_string(),
                u.k8s_namespace,
                state.to_string(),
            ]
        })
        .collect();
    crate::format::print_table(
        &["USER", "ROLE", "KIND", "NAMESPACE", "STATE"],
        &rows,
    );
    Ok(())
}

pub async fn cmd_user_show(
    org: Option<&str>,
    endpoint: Option<String>,
    username: Option<&str>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let default_user = ctx.meta.username.clone();
    let target = username.unwrap_or(&default_user);
    let client = CluClient::connect(ctx, endpoint).await?;
    let users: Vec<PrincipalRecord> = client.get_json("/v1/users").await?;
    let u = users
        .into_iter()
        .find(|p| p.username == target)
        .ok_or_else(|| anyhow::anyhow!("principal `{target}` not found"))?;
    let now = chrono::Utc::now();
    let state = if u.revoked {
        match u.revoked_at {
            Some(ts) => {
                format!("REVOKED ({})", crate::format::format_utc_ts(ts))
            }
            None => "REVOKED".to_string(),
        }
    } else {
        "active".to_string()
    };
    let role_display = if u.is_admin_eligible() {
        format!(
            "{} (standing: {}; elevate via `clu sudo`)",
            u.role,
            u.standing_role()
        )
    } else {
        u.role.to_string()
    };
    println!("Principal:    {} ({})", u.username, u.principal_id);
    println!("Kind:         {}", u.kind);
    println!("Role:         {role_display}");
    println!("State:        {state}");
    println!("Email:        {}", u.email.as_deref().unwrap_or("-"));
    println!("Namespace:    {}", u.k8s_namespace);
    println!(
        "Created:      {} ({})",
        crate::format::format_utc_ts(u.created_at),
        crate::format::format_relative_age(u.created_at, now)
    );
    if !u.constraints.allowed_dns_suffixes.is_empty() {
        println!(
            "DNS suffixes: {}",
            u.constraints.allowed_dns_suffixes.join(", ")
        );
    }
    if let Some(max) = u.constraints.max_concurrent_nodes {
        println!("Max nodes:    {max}");
    }
    if let Ok(q) = client
        .get_json::<ucloud_api::UserQuotaResponse>(&format!(
            "/v1/users/{}/quota",
            u.username
        ))
        .await
    {
        print_user_quota_summary(&q);
    }
    Ok(())
}

fn format_quota_val(v: &str) -> &str {
    if v.is_empty() {
        "unlimited"
    } else {
        v
    }
}

fn format_quota_pods(pods: u32) -> String {
    if pods == 0 {
        "unlimited".to_string()
    } else {
        pods.to_string()
    }
}

fn print_user_quota_summary(q: &ucloud_api::UserQuotaResponse) {
    if q.effective.is_unlimited() {
        println!("Quota:        unlimited [cluster default, fair-share]");
        return;
    }
    let source = if q.is_override {
        "per-user override"
    } else {
        match q.effective.mode {
            ucloud_core::UserQuotaMode::Unlimited => "cluster default",
            ucloud_core::UserQuotaMode::Auto => "cluster default (auto)",
            ucloud_core::UserQuotaMode::Fixed => "cluster default (fixed)",
        }
    };
    println!(
        "Quota:        CPU req={} / lim={}, RAM req={} / lim={}, pods={} [{source}]",
        format_quota_val(&q.effective.cpu_requests),
        format_quota_val(&q.effective.cpu_limits),
        format_quota_val(&q.effective.memory_requests),
        format_quota_val(&q.effective.memory_limits),
        format_quota_pods(q.effective.max_pods)
    );
}

pub async fn cmd_user_quota_show(
    org: Option<&str>,
    endpoint: Option<String>,
    username: Option<&str>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let default_user = ctx.meta.username.clone();
    let target = username.unwrap_or(&default_user);
    let client = CluClient::connect(ctx, endpoint).await?;
    let q: ucloud_api::UserQuotaResponse = client
        .get_json(&format!("/v1/users/{target}/quota"))
        .await?;
    println!("User:            {} ({})", q.username, q.k8s_namespace);
    println!(
        "Source:          {}",
        if q.is_override {
            "per-user override"
        } else {
            "cluster default"
        }
    );
    if q.effective.is_unlimited() {
        println!("Limits:          unlimited (Linux fair-share default)");
        return Ok(());
    }
    println!(
        "CPU:             requests={}, limits={}",
        format_quota_val(&q.effective.cpu_requests),
        format_quota_val(&q.effective.cpu_limits)
    );
    println!(
        "Memory:          requests={}, limits={}",
        format_quota_val(&q.effective.memory_requests),
        format_quota_val(&q.effective.memory_limits)
    );
    println!(
        "Max Pods:        {}",
        format_quota_pods(q.effective.max_pods)
    );
    if q.is_override {
        if q.cluster_default.is_unlimited() {
            println!("Cluster Default: unlimited (fair-share)");
        } else {
            println!(
                "Cluster Default: {} CPU / {} RAM / {} pods",
                q.cluster_default.cpu_limits,
                q.cluster_default.memory_limits,
                q.cluster_default.max_pods
            );
        }
    }
    Ok(())
}

pub async fn cmd_user_quota_set(
    org: Option<&str>,
    endpoint: Option<String>,
    username: &str,
    req: ucloud_api::SetUserQuotaRequest,
) -> Result<()> {
    if !req.reset
        && req.cpu_requests.is_none()
        && req.cpu_limits.is_none()
        && req.memory_requests.is_none()
        && req.memory_limits.is_none()
        && req.max_pods.is_none()
    {
        bail!(
            "specify at least one quota flag (`--cpu`, `--memory`, \
             `--cpu-requests`, `--cpu-limits`, `--memory-requests`, \
             `--memory-limits`, `--max-pods`)"
        );
    }
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: ucloud_api::UserQuotaResponse = client
        .put_json(&format!("/v1/users/{username}/quota"), &req)
        .await?;
    if resp.is_override {
        println!(
            "Updated quota override for `{}` ({}): CPU req={} / lim={}, \
             RAM req={} / lim={}, max_pods={}",
            resp.username,
            resp.k8s_namespace,
            format_quota_val(&resp.effective.cpu_requests),
            format_quota_val(&resp.effective.cpu_limits),
            format_quota_val(&resp.effective.memory_requests),
            format_quota_val(&resp.effective.memory_limits),
            format_quota_pods(resp.effective.max_pods)
        );
    } else if resp.effective.is_unlimited() {
        println!(
            "Reset quota for `{}` ({}) to cluster default: unlimited (fair-share)",
            resp.username, resp.k8s_namespace
        );
    } else {
        println!(
            "Reset quota for `{}` ({}) to cluster default: CPU req={} / lim={}, \
             RAM req={} / lim={}, max_pods={}",
            resp.username,
            resp.k8s_namespace,
            resp.effective.cpu_requests,
            resp.effective.cpu_limits,
            resp.effective.memory_requests,
            resp.effective.memory_limits,
            resp.effective.max_pods
        );
    }
    if !resp.k8s_applied {
        eprintln!(
            "Warning: saved in Cluster 0, but Kubernetes ResourceQuota apply \
             failed ({}); Cluster 0 will retry automatically.",
            resp.k8s_error.as_deref().unwrap_or("k3s unreachable")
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
    let now = chrono::Utc::now();
    let remaining =
        crate::format::format_remaining(ctx.meta.cert_expires_at, now);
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
    let cached_slot = crate::sudo_cache::SessionBinding::capture_current()
        .and_then(|binding| {
            crate::sudo_cache::verified_tmpfs_cache_root(binding.uid).and_then(
                |root| {
                    crate::sudo_cache::load_matching_slot(
                        &root,
                        &binding,
                        &ctx.meta.org_name,
                        &ctx.meta.username,
                        ctx.meta.endpoint_override.as_deref(),
                    )
                },
            )
        });
    if let Some(elev) =
        crate::sudo::active_elevation_for_org(&ctx.meta.org_name)
    {
        println!(
            "Session:      ELEVATED (role: {}, lease: {}, expires: {})",
            elev.role, elev.lease_id, elev.expires
        );
    } else if let Some(slot) = cached_slot {
        println!(
            "Session:      ELEVATED (role: {}, lease: {}, {} remaining — run \
             `clu sudo -k` to drop)",
            slot.meta.role,
            slot.meta.lease_id,
            crate::format::format_remaining(slot.meta.expires_at, now)
        );
    } else if matches!(ctx.meta.role, Role::OrgAdmin | Role::ClusterAdmin) {
        println!(
            "Session:      standing (non-admin; run `clu sudo` for admin \
             actions)"
        );
    }
    println!("Namespace:    {}", ctx.meta.k8s_namespace);
    println!(
        "Client cert:  expires {} ({remaining} remaining, {renew_note})",
        crate::format::format_utc_ts(ctx.meta.cert_expires_at)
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
        println!(
            "WireGuard:    not configured (run `clu wg up` or `clu wg config`)"
        );
    }
    warn_if_plaintext_backups_linger(&ctx.meta.org_name);
    Ok(())
}

pub struct NodeAddOpts {
    pub org: Option<String>,
    pub endpoint: Option<String>,
    pub hostname: Option<String>,
    pub role: NodeRole,
    pub site: Option<String>,
    pub until: Option<chrono::NaiveDate>,
    /// Erase unused disks, and use all storage of the node.
    pub claim_storage: bool,
    pub node_endpoint: Option<String>,
    pub keep_breakglass_ssh: bool,
    pub out_dir: Option<PathBuf>,
    pub ssh_target: Option<String>,
    pub ssh_port: u16,
    pub ssh_key: Option<PathBuf>,
    pub stage_bins_dir: Option<PathBuf>,
    pub deb: Option<PathBuf>,
    pub binary_base_url: Option<String>,
    pub kit: Option<PathBuf>,
    pub passphrase: Option<String>,
    pub shares: Vec<String>,
}

fn check_node_add(opts: &NodeAddOpts) -> Result<()> {
    if let Some(site) = opts.site.as_deref() {
        ucloud_core::validate_site_name(site)?;
    }
    if let Some(date) = opts.until {
        check_leaving_date(opts.role, date)?;
    }
    Ok(())
}

pub async fn cmd_node_add(opts: NodeAddOpts) -> Result<()> {
    check_node_add(&opts)?;
    let ctx = load_active_context(opts.org.as_deref())?;
    let wg_port = manifest_wg_port(&ctx.manifest);
    let client = CluClient::connect(ctx, opts.endpoint.clone()).await?;
    let hostname = if let Some(h) = opts.hostname {
        h
    } else {
        let existing: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
        resolve_next_node_hostname(opts.role, &existing)
    };

    if opts.role == NodeRole::Controller {
        let Some(target) = opts.ssh_target else {
            bail!(
                "adding a controller node requires `--ssh <user@host>` for \
                 the Stage 2 CSR ceremony"
            );
        };
        let ssh = SshTarget {
            target,
            port: opts.ssh_port,
            ssh_key: opts.ssh_key,
        };
        return cmd_node_add_controller(ControllerAddOpts {
            org: opts.org,
            endpoint: opts.endpoint,
            hostname,
            site: opts.site,
            claim_storage: opts.claim_storage,
            node_endpoint: opts.node_endpoint,
            ssh,
            stage_bins: opts.stage_bins_dir,
            deb: opts.deb,
            kit: opts.kit,
            passphrase: opts.passphrase,
            shares: opts.shares,
        })
        .await;
    }

    let ssh = opts.ssh_target.as_ref().map(|target| SshTarget {
        target: target.clone(),
        port: opts.ssh_port,
        ssh_key: opts.ssh_key.clone(),
    });
    if let Some(ssh_ref) = &ssh {
        crate::ansible::ssh_check_reachable(ssh_ref)?;
    }

    let worker_endpoint = resolve_worker_endpoint(
        opts.node_endpoint.as_deref(),
        opts.ssh_target.as_deref(),
        wg_port,
    );
    let mut resp: CreateNodeResponse = client
        .post_json(
            "/v1/nodes",
            &CreateNodeRequest {
                hostname: hostname.clone(),
                role: opts.role,
                endpoint: worker_endpoint,
                keep_breakglass_ssh: opts.keep_breakglass_ssh,
                site: opts.site.clone(),
            },
        )
        .await?;

    resp.join_bundle.claim_storage = opts.claim_storage;

    let src = BinarySource {
        base_url: opts.binary_base_url,
    };
    let join_script = emit_node_join_script(&resp.join_bundle, &src)?;

    // Only write join artifacts to disk for pull-join mode (no `--ssh`) or
    // when `--out-dir` is explicitly requested, avoiding stray local files.
    if ssh.is_none() || opts.out_dir.is_some() {
        write_pull_join_artifacts(
            &hostname,
            opts.out_dir,
            &resp.join_bundle,
            &src,
            &join_script,
        )?;
    }

    println!(
        "Created worker `{hostname}` ({}, wg_ip={})",
        resp.node_id, resp.join_bundle.assigned_wg_ip
    );
    if let Some(date) = opts.until {
        set_first_date(&client, &hostname, &resp.node_id, date).await;
    }

    if let Some(ssh) = ssh {
        push_worker_over_ssh(
            &ssh,
            opts.deb.as_deref(),
            opts.stage_bins_dir.as_deref(),
            src.base_url.is_some(),
            &resp.join_bundle,
            &join_script,
        )?;
        println!("Worker `{hostname}` joined over SSH.");
    }
    Ok(())
}

fn write_pull_join_artifacts(
    hostname: &str,
    out_dir: Option<PathBuf>,
    join_bundle: &ucloud_bundle::NodeJoinBundle,
    src: &BinarySource,
    join_script: &str,
) -> Result<()> {
    let out_dir = out_dir
        .unwrap_or_else(|| PathBuf::from(format!("ucloud-node-{hostname}")));
    std::fs::create_dir_all(&out_dir)?;
    write_mode(
        &out_dir.join("join-bundle.json"),
        &serde_json::to_string_pretty(join_bundle)?,
        0o600,
    )?;
    write_mode(
        &out_dir.join("cloud-init.yaml"),
        &emit_node_join_cloud_init(join_bundle, src)?,
        0o600,
    )?;
    write_mode(&out_dir.join("join.sh"), join_script, 0o700)?;
    println!("Join artifacts written to {}", out_dir.display());
    Ok(())
}

fn push_worker_over_ssh(
    ssh: &SshTarget,
    deb: Option<&Path>,
    stage_bins_dir: Option<&Path>,
    has_binary_base_url: bool,
    join_bundle: &ucloud_bundle::NodeJoinBundle,
    join_script: &str,
) -> Result<()> {
    if let Some(deb_path) = deb {
        if !deb_path.is_file() {
            bail!("ucloud-node package `{}` not found", deb_path.display());
        }
        return run_stage2_worker_deb(ssh, deb_path, join_bundle);
    }
    // When `--binary-base-url` is specified without explicit `--stage-bins`,
    // always run the pull-join script so cross-architecture downloads are
    // never silently overridden by a local workstation `clud` binary.
    let use_local_bins = stage_bins_dir.is_some() || !has_binary_base_url;
    if use_local_bins {
        if let Ok(bins_dir) = resolve_stage_bins_dir(stage_bins_dir, &["clud"])
        {
            return run_stage2_worker(ssh, &bins_dir, join_bundle);
        }
    }
    run_remote_script(
        &ssh.target,
        ssh.port,
        ssh.ssh_key.as_deref(),
        join_script,
    )
}

fn manifest_wg_port(manifest: &GlobalManifest) -> u16 {
    for peer in &manifest.bootstrap_cache.wireguard_peers {
        if let Some(ep) = &peer.endpoint {
            if let Some((_, raw_port)) = ep.rsplit_once(':') {
                if let Ok(port) = raw_port.parse::<u16>() {
                    return port;
                }
            }
        }
    }
    51820
}

fn resolve_next_node_hostname(
    role: NodeRole,
    existing: &[NodeRecord],
) -> String {
    let used: BTreeSet<&str> =
        existing.iter().map(|n| n.hostname.as_str()).collect();
    match role {
        NodeRole::Worker => {
            for idx in 1u32.. {
                let candidate = format!("worker-{idx}");
                if !used.contains(candidate.as_str()) {
                    return candidate;
                }
            }
            "worker-1".to_string()
        }
        NodeRole::Controller => {
            for idx in 2u32.. {
                let candidate = format!("node{idx}");
                if !used.contains(candidate.as_str()) {
                    return candidate;
                }
            }
            "node2".to_string()
        }
    }
}

fn resolve_worker_endpoint(
    explicit: Option<&str>,
    ssh_target: Option<&str>,
    wg_port: u16,
) -> Option<String> {
    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            return None;
        }
        return Some(ensure_endpoint_port(trimmed, wg_port));
    }
    let ssh = ssh_target?;
    let host = crate::ceremony::extract_ssh_host(ssh);
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1"
        || host == "[::1]";
    if host.is_empty() || is_loopback {
        None
    } else {
        Some(ensure_endpoint_port(&host, wg_port))
    }
}

fn ensure_endpoint_port(raw: &str, wg_port: u16) -> String {
    if let Some(rest) = raw.strip_prefix('[') {
        if rest.contains("]:") {
            return raw.to_string();
        }
        return format!("{raw}:{wg_port}");
    }
    if raw.contains(':') {
        raw.to_string()
    } else {
        format!("{raw}:{wg_port}")
    }
}

pub async fn cmd_node_list(
    org: Option<&str>,
    endpoint: Option<String>,
    include_all: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let mut nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    if nodes.is_empty() {
        println!("No nodes registered.");
        return Ok(());
    }
    let hidden_revoked = if include_all {
        0
    } else {
        let before = nodes.len();
        nodes.retain(|n| n.state != ucloud_core::NodeState::Revoked);
        before - nodes.len()
    };
    nodes.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    let departures = load_departures(&client).await;
    let rows: Vec<Vec<String>> = nodes
        .into_iter()
        .map(|n| {
            let leaving = format_leaving(departures.get(&n.node_id));
            let maint = format_node_maintenance(&n, leaving);
            let ep = n
                .endpoint
                .as_deref()
                .map_or("-", crate::format::strip_endpoint_port)
                .to_string();
            let hw = format_node_hw_summary(&n.capabilities);
            let storage = format_node_storage_summary(&n.capabilities.disks);
            let state = format_node_state(&n);
            vec![
                n.hostname,
                format!("{:?}", n.role).to_lowercase(),
                n.site.clone(),
                state,
                n.wireguard_ip.to_string(),
                ep,
                hw,
                storage,
                maint,
                n.node_id.to_string(),
            ]
        })
        .collect();
    crate::format::print_table(
        &[
            "NODE",
            "ROLE",
            "SITE",
            "STATE",
            "WG IP",
            "ENDPOINT",
            "HARDWARE",
            "STORAGE",
            "MAINTENANCE",
            "ID",
        ],
        &rows,
    );
    if hidden_revoked > 0 {
        println!(
            "({hidden_revoked} revoked node(s) hidden; pass `--all` to show)"
        );
    }
    Ok(())
}

/// Resolves a node by explicit `node_id` or hostname.
///
/// Exact `node_id` matches always succeed (including revoked records). For
/// hostname lookups, non-revoked nodes are always preferred so a revoked
/// historical record with the same hostname can never shadow a live node
/// (#15). When only revoked record(s) match a hostname, returns an error
/// instructing the caller to pass the explicit `node_id`.
pub(crate) fn resolve_node_by_target<'a>(
    nodes: &'a [NodeRecord],
    target: &str,
) -> Result<&'a NodeRecord> {
    if let Some(exact_id) = nodes.iter().find(|n| n.node_id.as_str() == target)
    {
        return Ok(exact_id);
    }
    if let Some(active) = nodes.iter().find(|n| {
        n.hostname == target && n.state != ucloud_core::NodeState::Revoked
    }) {
        return Ok(active);
    }
    let revoked_ids: Vec<&str> = nodes
        .iter()
        .filter(|n| n.hostname == target)
        .map(|n| n.node_id.as_str())
        .collect();
    if !revoked_ids.is_empty() {
        bail!(
            "only revoked historical node record(s) match hostname `{target}` \
             ({}); pass the explicit node ID to target a revoked record",
            revoked_ids.join(", ")
        );
    }
    bail!("node `{target}` not found (run `clu node list` to view nodes)")
}

pub async fn cmd_node_show(
    org: Option<&str>,
    endpoint: Option<String>,
    target: Option<&str>,
    show_all: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let mut nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    if nodes.is_empty() {
        bail!("no nodes registered in cluster");
    }
    nodes.sort_by(|a, b| a.hostname.cmp(&b.hostname));

    let selected: Vec<NodeRecord> = if show_all {
        nodes
            .into_iter()
            .filter(|n| n.state != ucloud_core::NodeState::Revoked)
            .collect()
    } else if let Some(q) = target {
        vec![resolve_node_by_target(&nodes, q)?.clone()]
    } else {
        let active: Vec<NodeRecord> = nodes
            .into_iter()
            .filter(|n| n.state != ucloud_core::NodeState::Revoked)
            .collect();
        if active.len() == 1 {
            active
        } else {
            let names: Vec<String> =
                active.iter().map(|n| n.hostname.clone()).collect();
            bail!(
                "multiple active nodes exist ({}); run `clu node list` \
                 for a summary, `clu node show <hostname-or-id>` for \
                 one node, or `clu node show --all` for all nodes",
                names.join(", ")
            );
        }
    };

    let now = chrono::Utc::now();
    let departures = load_departures(&client).await;
    for (idx, node) in selected.iter().enumerate() {
        if idx > 0 {
            println!("\n------------------------------------------------------------");
        }
        let leaving = format_leaving(departures.get(&node.node_id));
        print_node_detail(node, leaving, now);
    }
    Ok(())
}

fn print_node_detail(
    node: &NodeRecord,
    leaving: Option<String>,
    now: chrono::DateTime<chrono::Utc>,
) {
    let caps = &node.capabilities;
    println!("Node:          {} ({})", node.hostname, node.node_id);
    println!(
        "Role:          {}",
        format!("{:?}", node.role).to_lowercase()
    );
    println!("Site:          {}", node.site);
    println!(
        "State:         {}",
        format!("{:?}", node.state).to_lowercase()
    );
    println!(
        "Endpoint:      {}",
        node.endpoint.as_deref().unwrap_or("none (overlay-only)")
    );
    println!("WireGuard IP:  {}", node.wireguard_ip);
    println!("WireGuard Key: {}", node.wireguard_pubkey);
    println!(
        "OS:            {}",
        if caps.os_pretty_name.is_empty() {
            "unknown"
        } else {
            &caps.os_pretty_name
        }
    );
    println!(
        "Kernel:        {}",
        if caps.kernel_version.is_empty() {
            "unknown"
        } else {
            &caps.kernel_version
        }
    );
    println!(
        "Kubernetes:    {}",
        caps.k3s_version.as_deref().unwrap_or("not reported")
    );
    println!("Hardware:      {}", format_node_hw_detail(caps));
    println!(
        "Boot ID:       {}",
        node.boot_id.as_deref().unwrap_or("unknown")
    );
    println!(
        "Enrolled:      {} ({})",
        crate::format::format_utc_ts(node.enrolled_at),
        crate::format::format_relative_age(node.enrolled_at, now)
    );
    println!(
        "Last Seen:     {} ({})",
        crate::format::format_utc_ts(node.last_seen),
        crate::format::format_relative_age(node.last_seen, now)
    );
    let maint = format_node_maintenance(node, leaving);
    if node.reboot_required_pkgs.is_empty() {
        println!("Maintenance:   {maint}");
    } else {
        println!(
            "Maintenance:   {maint} (packages: {})",
            node.reboot_required_pkgs.join(", ")
        );
    }
    if let Some(fs) = &caps.root_fs {
        let media =
            fs.media_type.map(|m| format!(", {m}")).unwrap_or_default();
        println!(
            "Root FS:       {} ({} used, {} avail, {} reserved{media})",
            crate::format::format_bytes_binary(fs.total_bytes),
            crate::format::format_bytes_binary(fs.used_bytes),
            crate::format::format_bytes_binary(fs.available_bytes),
            crate::format::format_bytes_binary(fs.reserved_bytes),
        );
    }
    print_node_disks(&caps.disks);
    print_node_contribution(caps);
    print_node_gpus(&caps.gpus);
}

fn print_node_disks(disks: &[ucloud_core::DiskDevice]) {
    if disks.is_empty() {
        println!("Disks:         none reported");
        return;
    }
    println!("\nDisks:");
    let disk_rows: Vec<Vec<String>> = disks
        .iter()
        .map(|d| {
            let role = if d.os_disk {
                "os"
            } else if d.mounted {
                "mounted"
            } else if d.media_type.is_none() {
                "unknown"
            } else if d.has_data {
                "in-use"
            } else {
                "free"
            };
            let mounts = if d.mountpoints.is_empty() {
                "-".to_string()
            } else {
                d.mountpoints.join(",")
            };
            vec![
                d.path.clone(),
                crate::format::format_bytes_binary(d.size_bytes),
                d.effective_media_type().to_string(),
                role.to_string(),
                mounts,
                d.model.as_deref().unwrap_or("-").to_string(),
            ]
        })
        .collect();
    crate::format::print_table(
        &["DEVICE", "SIZE", "TYPE", "ROLE", "MOUNTS", "MODEL"],
        &disk_rows,
    );
}

/// Shows which filesystems take volumes, and why other devices do not.
fn print_node_contribution(caps: &ucloud_core::NodeCapabilities) {
    let size = crate::format::format_bytes_binary;
    let mut rows: Vec<Vec<String>> = caps
        .filesystems_for(ucloud_core::StorageMediaFilter::Any)
        .map(|fs| {
            vec![
                fs.mountpoint.clone(),
                size(fs.total_bytes),
                size(fs.pool_available_bytes()),
                "in use".to_string(),
            ]
        })
        .collect();
    rows.extend(caps.unused_devices.iter().map(|device| {
        vec![
            device.path.clone(),
            size(device.size_bytes),
            "-".to_string(),
            format!("not used: {}", device.reason),
        ]
    }));
    if rows.is_empty() {
        return;
    }
    println!("\nStorage pool space:");
    crate::format::print_table(&["WHERE", "SIZE", "FREE", "STATUS"], &rows);
}

fn print_node_gpus(gpus: &[ucloud_core::GpuDevice]) {
    if gpus.is_empty() {
        return;
    }
    println!("\nGPUs:");
    let rows: Vec<Vec<String>> = gpus
        .iter()
        .map(|g| {
            let vram = g.vram_bytes.map_or_else(
                || "-".to_string(),
                crate::format::format_bytes_binary,
            );
            vec![
                g.pci_address.clone(),
                g.vendor.to_string(),
                g.model.clone(),
                vram,
                g.driver.as_deref().unwrap_or("-").to_string(),
                if g.compute_ready { "ready" } else { "unready" }.to_string(),
            ]
        })
        .collect();
    crate::format::print_table(
        &["PCI", "VENDOR", "MODEL", "VRAM", "DRIVER", "COMPUTE"],
        &rows,
    );
}

fn format_node_storage_summary(disks: &[ucloud_core::DiskDevice]) -> String {
    let mut by_media: std::collections::BTreeMap<&'static str, (usize, u64)> =
        std::collections::BTreeMap::new();
    for d in disks {
        if d.size_bytes == 0 {
            continue;
        }
        let label = match d.effective_media_type() {
            ucloud_core::DiskMediaType::Nvme => "NVMe",
            ucloud_core::DiskMediaType::Ssd => "SSD",
            ucloud_core::DiskMediaType::Hdd => "HDD",
        };
        let entry = by_media.entry(label).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(d.size_bytes);
    }
    if by_media.is_empty() {
        return "-".to_string();
    }
    let parts: Vec<String> = by_media
        .into_iter()
        .map(|(label, (cnt, total))| {
            let sz = crate::format::format_bytes_binary(total);
            if cnt > 1 {
                format!("{cnt}x ({sz}) {label}")
            } else {
                format!("{sz} {label}")
            }
        })
        .collect();
    parts.join(" + ")
}

fn format_node_maintenance(n: &NodeRecord, leaving: Option<String>) -> String {
    let reboot = if n.cordoned {
        Some("cordoned/rebooting")
    } else if n.reboot_requested_at.is_some() {
        Some("reboot-scheduled")
    } else if n.reboot_required {
        Some("reboot-required")
    } else {
        None
    };
    let notes: Vec<String> =
        reboot.map(Into::into).into_iter().chain(leaving).collect();
    if notes.is_empty() {
        "-".to_string()
    } else {
        notes.join(", ")
    }
}

fn format_node_hw_summary(caps: &ucloud_core::NodeCapabilities) -> String {
    if caps.cpu_cores == 0 && caps.memory_bytes == 0 {
        return "-".to_string();
    }
    let mem = crate::format::format_bytes_binary(caps.memory_bytes);
    let gpu_cnt = caps.effective_gpu_count();
    if gpu_cnt > 0 {
        let vendor = caps
            .gpus
            .first()
            .map_or(String::new(), |g| format!("{} ", g.vendor));
        format!("{}c / {mem} / {gpu_cnt} {vendor}GPU", caps.cpu_cores)
    } else {
        format!("{}c / {mem}", caps.cpu_cores)
    }
}

fn format_node_hw_detail(caps: &ucloud_core::NodeCapabilities) -> String {
    if caps.cpu_cores == 0 && caps.memory_bytes == 0 {
        return "not yet reported".to_string();
    }
    let mem = crate::format::format_bytes_binary(caps.memory_bytes);
    let gpu_cnt = caps.effective_gpu_count();
    if gpu_cnt > 0 {
        let vendor = caps
            .gpus
            .first()
            .map_or(String::new(), |g| format!("{} ", g.vendor));
        format!("{} vCPU, {mem} RAM, {gpu_cnt} {vendor}GPU", caps.cpu_cores)
    } else {
        format!("{} vCPU, {mem} RAM", caps.cpu_cores)
    }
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
    let node_id = if target.starts_with("node_") {
        target.to_string()
    } else {
        let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
        resolve_node_by_target(&nodes, target)?.node_id.to_string()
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
            lock.hostname,
            lock.role,
            lock.phase,
            crate::format::format_utc_ts(lock.acquired_at)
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
    node_ref: &str,
    kit_path: Option<&Path>,
    passphrase: Option<String>,
    shares: &[String],
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint.clone()).await?;
    let nodes: Vec<NodeRecord> = client.get_json("/v1/nodes").await?;
    let target = resolve_node_by_target(&nodes, node_ref)?;
    if target.role == NodeRole::Controller {
        return crate::ceremony::cmd_controller_revoke(
            org,
            endpoint,
            &target.node_id,
            kit_path,
            passphrase,
            shares,
        )
        .await;
    }
    let resp: RevokeResponse = client
        .post_empty(&format!("/v1/nodes/{}/revoke", target.node_id))
        .await?;
    println!("Revoked node `{}` (revoked={})", resp.target, resp.revoked);
    if resp.cleanup_pending {
        println!(
            "Some cleanup did not finish; the controller keeps trying. Run \
             this again to check."
        );
    }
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
    let common_name =
        dns_names.first().cloned().unwrap_or_else(|| name.clone());
    let (csr_pem, key_pem) =
        generate_p384_csr(&common_name, &dns_names, &ip_addrs)?;
    let cert: IssuedCertBundle = client
        .post_json(
            "/v1/certs/service",
            &IssueServiceCertRequest {
                common_name,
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
    let mut certs: Vec<IssuedCertRecord> =
        client.get_json("/v1/certs").await?;
    if certs.is_empty() {
        println!("No certificates issued.");
        return Ok(());
    }
    certs.sort_by_key(|a| std::cmp::Reverse(a.issued_at));
    let now = chrono::Utc::now();
    let rows: Vec<Vec<String>> = certs
        .into_iter()
        .map(|c| {
            let st = if c.revoked_at.is_some() {
                "REVOKED"
            } else if now >= c.expires_at {
                "EXPIRED"
            } else {
                "active"
            };
            vec![
                c.subject_cn,
                c.owner_username,
                st.to_string(),
                crate::format::format_remaining(c.expires_at, now),
                c.serial_hex,
            ]
        })
        .collect();
    crate::format::print_table(
        &["COMMON NAME", "OWNER", "STATE", "EXPIRES", "SERIAL"],
        &rows,
    );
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
    let (active, ctx_names) = list_contexts()?;
    let roots = list_local_org_roots()?;
    let root_map: BTreeMap<String, LocalOrgRoot> = roots
        .into_iter()
        .map(|r| (r.config.org_name.clone(), r))
        .collect();
    let ctx_set: BTreeSet<String> = ctx_names.into_iter().collect();
    let all_orgs: BTreeSet<String> = ctx_set
        .union(&root_map.keys().cloned().collect())
        .cloned()
        .collect();

    if all_orgs.is_empty() {
        println!(
            "No organizations configured. Run `clu init` or `clu enroll`."
        );
        return Ok(());
    }

    let active_ifaces: BTreeSet<String> = read_host_ipv4_routes()
        .into_iter()
        .map(|r| r.iface)
        .collect();

    println!(
        "  {:<14} {:<22} {:<16} {:<18} {:<10} NOTES",
        "ORG", "STATE", "NETWORK", "WIREGUARD", "CERT"
    );
    for org in all_orgs {
        let is_active = active.as_deref() == Some(org.as_str());
        let marker = if is_active { "*" } else { " " };
        let loaded_ctx = if ctx_set.contains(&org) {
            load_active_context(Some(&org)).ok()
        } else {
            None
        };
        let local_root = root_map.get(&org);

        let state_col = match &loaded_ctx {
            Some(c) => format!("enrolled ({})", c.meta.role),
            None => "init-only".to_string(),
        };
        let net_col =
            format_org_network(&org, local_root, loaded_ctx.as_ref());
        let wg_col = format_org_wg(loaded_ctx.as_ref(), &active_ifaces);
        let cert_col = format_org_cert(loaded_ctx.as_ref());

        let mut notes = Vec::new();
        if loaded_ctx.is_none() {
            notes.push(format!("run `clu bootstrap --org {org} --ssh ...`"));
        }
        if local_root.is_none() && loaded_ctx.is_some() {
            notes.push("root offline".to_string());
        }
        if !lingering_plaintext_backups(&org).is_empty() {
            notes.push(format!(
                "WARN: plaintext backup on disk (`clu recovery cleanup --org {org}`)"
            ));
        }
        let notes_col = if notes.is_empty() {
            "-".to_string()
        } else {
            notes.join("; ")
        };

        println!(
            "{marker} {org:<14} {state_col:<22} {net_col:<16} {wg_col:<18} \
             {cert_col:<10} {notes_col}"
        );
    }
    Ok(())
}

fn format_org_network(
    _org: &str,
    local_root: Option<&LocalOrgRoot>,
    ctx: Option<&crate::context::LoadedContext>,
) -> String {
    if let Some(root) = local_root {
        let net = &root.config.network;
        let wg = net.wireguard_cidr.network().octets();
        let svc = net.service_cidr.network().octets();
        let pod = net.pod_cidr.network().octets();
        if wg[0] == 10
            && svc[0] == 10
            && pod[0] == 10
            && wg[1] == svc[1]
            && wg[1] == pod[1]
        {
            return format!("10.{}.0.0/16", wg[1]);
        }
        return net.wireguard_cidr.to_string();
    }
    if let Some(c) = ctx {
        if let Some(wg) = crate::wg::load_local_wg_state(&c.dir) {
            if let Ok(conf) = std::fs::read_to_string(&wg.config_path) {
                if let Some(first) = parse_wg_allowed_ips(&conf).first() {
                    return first.to_string();
                }
            }
            return format!("{}/{}", wg.wireguard_ip, wg.wireguard_prefix_len);
        }
    }
    "-".to_string()
}

fn format_org_wg(
    ctx: Option<&crate::context::LoadedContext>,
    active_ifaces: &BTreeSet<String>,
) -> String {
    let Some(c) = ctx else {
        return "-".to_string();
    };
    let Some(wg) = crate::wg::load_local_wg_state(&c.dir) else {
        return "not configured".to_string();
    };
    let is_up = active_ifaces.contains(&wg.interface_name)
        || Path::new("/sys/class/net")
            .join(&wg.interface_name)
            .exists();
    if is_up {
        format!("up ({})", wg.interface_name)
    } else {
        format!("down ({})", wg.interface_name)
    }
}

fn format_org_cert(ctx: Option<&crate::context::LoadedContext>) -> String {
    let Some(c) = ctx else {
        return "-".to_string();
    };
    let rem = c.meta.cert_expires_at - chrono::Utc::now();
    let hours = rem.num_hours();
    if hours <= 0 {
        "EXPIRED".to_string()
    } else if hours >= 48 {
        format!("{}d {}h", hours / 24, hours % 24)
    } else {
        format!("{hours}h")
    }
}

pub fn cmd_context_use(org_name: &str) -> Result<()> {
    let is_enrolled = set_active_context(org_name)?;
    if is_enrolled {
        println!("Switched active context to `{org_name}`");
    } else {
        println!(
            "Switched active context to `{org_name}` (init-only; run \
             `clu bootstrap --ssh ubuntu@<server-ip> --connect` when your \
             server is ready)"
        );
    }
    Ok(())
}

/// Displays detailed offline information (IDs, CIDRs, policies, endpoints,
/// WireGuard/cert state, and local file paths) for a local organization.
pub fn cmd_context_show(
    org_arg: Option<&str>,
    global_org: Option<&str>,
) -> Result<()> {
    let org_name = resolve_cleanup_org(org_arg.or(global_org))?;
    let (active, _) = list_contexts()?;
    let is_active = active.as_deref() == Some(org_name.as_str());
    let local_root = load_local_org_root(Some(&org_name)).ok();
    let loaded_ctx = load_active_context(Some(&org_name)).ok();
    if local_root.is_none() && loaded_ctx.is_none() {
        bail!(
            "organization `{org_name}` not found locally; run `clu context list`"
        );
    }

    let domain = loaded_ctx
        .as_ref()
        .map(|c| c.manifest.authoritative.org_domain.as_str())
        .or_else(|| local_root.as_ref().map(|r| r.config.org_domain.as_str()))
        .unwrap_or("-");
    let state = match (&loaded_ctx, is_active) {
        (Some(c), true) => format!("enrolled ({}, active)", c.meta.role),
        (Some(c), false) => format!("enrolled ({})", c.meta.role),
        (None, true) => "init-only (active, not bootstrapped)".to_string(),
        (None, false) => "init-only (not bootstrapped)".to_string(),
    };
    println!("Organization:  {org_name} ({domain})");
    println!("State:         {state}");

    if let Some(c) = &loaded_ctx {
        let a = &c.manifest.authoritative;
        println!("Org ID:        {}", a.org_id);
        println!("Network ID:    {}", a.network_id);
        println!("Cluster 0 ID:  {}", a.cluster0_id);
        println!("Crypto suite:  {}", a.root_public_key.suite);
        println!("Root FP:       {}", a.root_public_key.fingerprint_sha384);
    } else if let Some(r) = &local_root {
        println!("Org ID:        {}", r.org_id);
        println!("Network ID:    {}", r.network_id);
        println!("Cluster 0 ID:  {}", r.cluster0_id);
        println!("Crypto suite:  {}", r.recovery_kit.root_public_key.suite);
        println!(
            "Root FP:       {}",
            r.recovery_kit.root_public_key.fingerprint_sha384
        );
    }

    if let Some(r) = &local_root {
        print_local_root_details(r);
    }
    if let Some(c) = &loaded_ctx {
        print_enrolled_context_details(c);
    }
    print_org_local_paths(
        &org_name,
        local_root.as_ref(),
        loaded_ctx.as_ref(),
    )?;
    warn_if_plaintext_backups_linger(&org_name);
    Ok(())
}

fn print_local_root_details(r: &LocalOrgRoot) {
    let rec = match (
        r.recovery_kit.shamir_threshold,
        r.recovery_kit.shamir_shares,
    ) {
        (Some(m), Some(n)) => format!("Shamir {m}-of-{n}"),
        _ => "Passphrase (Argon2id + ChaCha20Poly1305)".to_string(),
    };
    let n = &r.config.network;
    let ep = if r.config.node0.endpoint.is_empty() {
        "(decided at bootstrap)"
    } else {
        r.config.node0.endpoint.as_str()
    };
    println!("Recovery:      {rec}");
    println!("Admin user:    {}", r.config.admin_username);
    println!("Network:       {}", n.supernet_summary());
    println!(
        "  Ports:       wg=udp/{}, api=tcp/{} (external={}, public_ingress={})",
        n.wireguard_port,
        n.api_port,
        n.expose_external_api,
        n.expose_public_ingress
    );
    println!(
        "Maintenance:   window={} UTC, upgrades={}, auto_reboot={}, max_concurrent={}",
        r.config.maintenance.window_utc,
        r.config.maintenance.unattended_upgrades,
        r.config.maintenance.auto_reboot,
        r.config.maintenance.max_concurrent_nodes
    );
    println!(
        "Node 0 config: hostname={}, endpoint={ep}, ssh_user={}",
        r.config.node0.hostname, r.config.node0.ssh_user
    );
}

fn print_enrolled_context_details(c: &crate::context::LoadedContext) {
    let active_ifaces: BTreeSet<String> = read_host_ipv4_routes()
        .into_iter()
        .map(|r| r.iface)
        .collect();
    println!(
        "Principal:     {} (role: {}, namespace: {})",
        c.meta.username, c.meta.role, c.meta.k8s_namespace
    );
    println!(
        "Client cert:   expires {} ({})",
        c.meta.cert_expires_at,
        format_org_cert(Some(c))
    );
    println!(
        "Manifest:      auth rev {}, cache rev {}, endpoints: {}",
        c.manifest.authoritative.revision,
        c.manifest.bootstrap_cache.revision,
        c.manifest.bootstrap_cache.cluster0_endpoints.join(", ")
    );
    println!("WireGuard:     {}", format_org_wg(Some(c), &active_ifaces));
    let kc_path = c.dir.join("kubeconfig");
    println!(
        "Kubeconfig:    {}",
        if kc_path.exists() {
            kc_path.display().to_string()
        } else {
            "not fetched (run `clu kubeconfig`)".to_string()
        }
    );
}

fn print_org_local_paths(
    org_name: &str,
    local_root: Option<&LocalOrgRoot>,
    loaded_ctx: Option<&crate::context::LoadedContext>,
) -> Result<()> {
    let root_path = org_root_path(org_name)?;
    println!("Local files:");
    println!(
        "  Root record: {}",
        if local_root.is_some() {
            root_path.display().to_string()
        } else {
            "offline / not stored locally".to_string()
        }
    );
    let existing_init_dirs: Vec<PathBuf> = init_search_dirs(org_name, None)
        .into_iter()
        .filter(|d| d.exists())
        .collect();
    let init_dir_strs: Vec<String> = existing_init_dirs
        .iter()
        .map(|d| d.display().to_string())
        .collect();
    println!(
        "  Init dir(s): {}",
        if init_dir_strs.is_empty() {
            "-".to_string()
        } else {
            init_dir_strs.join(", ")
        }
    );
    for dir in &existing_init_dirs {
        let ci = dir.join("cloud-init.yaml");
        if ci.is_file() {
            println!("  Cloud-init:  {}", ci.display());
        }
        let pi = dir.join("post-install.sh");
        if pi.is_file() {
            println!("  Post-install: {}", pi.display());
        }
    }
    println!(
        "  Context dir: {}",
        loaded_ctx
            .map_or_else(|| "-".to_string(), |c| c.dir.display().to_string())
    );
    if loaded_ctx.is_none() {
        println!(
            "Next:          provision Ubuntu 24.04 LTS with your SSH pubkey, then run:\n  \
             clu bootstrap --org {org_name} --ssh ubuntu@<server-ip> --connect"
        );
    }
    Ok(())
}

/// Deletes local workstation state for an organization.
///
/// For `init-only` orgs, removes the local Org Root and init artifacts.
/// For `enrolled` orgs, removes the local context directory (refusing if its
/// WireGuard tunnel is currently UP) and only deletes the local Org Root /
/// init artifacts when `--purge-root` is passed.
pub fn cmd_context_delete(
    org_name: &str,
    purge_root: bool,
    yes: bool,
) -> Result<()> {
    ucloud_core::validate_dns_label(org_name, "org_name")?;
    let root = config_root()?;
    let ctx_dir = root.join("contexts").join(org_name);
    let root_file = org_root_path(org_name)?;
    let init_dirs = init_search_dirs(org_name, None);

    let has_ctx = ctx_dir.exists();
    let has_root = root_file.exists();
    let init_files = collect_known_init_files(&init_dirs);
    if !has_ctx && !has_root && init_files.is_empty() {
        bail!(
            "organization `{org_name}` not found locally; run `clu context list`"
        );
    }

    ensure_wg_tunnel_down_for_delete(org_name, &ctx_dir)?;

    let delete_root = !has_ctx || purge_root;
    println!(
        "Local files scheduled for deletion for `{org_name}` \
         (remote servers are NOT affected):"
    );
    if has_ctx {
        println!("  - {} (context directory)", ctx_dir.display());
    }
    if delete_root {
        if has_root {
            println!("  - {} (local sealed Org Root)", root_file.display());
        }
        for (path, _) in &init_files {
            println!("  - {}", path.display());
        }
    } else if has_root {
        println!(
            "  (keeping local Org Root {}; pass `--purge-root` to also remove it)",
            root_file.display()
        );
    }

    if !yes {
        let confirmed = Confirm::new()
            .with_prompt(format!(
                "Permanently delete these local files for `{org_name}`?"
            ))
            .default(false)
            .interact()?;
        if !confirmed {
            bail!("aborted by operator");
        }
    }

    if has_ctx {
        secure_remove_context_dir(&ctx_dir)?;
    }
    if delete_root {
        if has_root {
            secure_delete_file(&root_file)?;
        }
        for (path, sensitive) in &init_files {
            if *sensitive {
                secure_delete_file(path)?;
            } else if path.exists() {
                std::fs::remove_file(path)?;
            }
        }
        for dir in &init_dirs {
            if dir.is_dir() {
                // Only removes empty directories — never deletes unrelated
                // files in a custom `--output-dir`.
                let _ = std::fs::remove_dir(dir);
            }
        }
    }

    let active_file = root.join("active-context");
    if std::fs::read_to_string(&active_file)
        .is_ok_and(|s| s.trim() == org_name)
    {
        let _ = std::fs::remove_file(&active_file);
        // If exactly one other organization remains, automatically promote it
        // to active so commands continue working without `--org`.
        let (_, remaining_ctxs) = list_contexts()?;
        let remaining_roots: Vec<String> = list_local_org_roots()?
            .into_iter()
            .map(|r| r.config.org_name)
            .collect();
        let all_remaining: BTreeSet<String> = remaining_ctxs
            .into_iter()
            .chain(remaining_roots)
            .filter(|n| n != org_name)
            .collect();
        if all_remaining.len() == 1 {
            if let Some(sole) = all_remaining.into_iter().next() {
                if set_active_context(&sole).is_ok() {
                    println!("Active context switched to `{sole}`.");
                }
            }
        }
    }

    println!("Deleted local state for `{org_name}`.");
    Ok(())
}

fn ensure_wg_tunnel_down_for_delete(
    org_name: &str,
    ctx_dir: &Path,
) -> Result<()> {
    let iface = crate::wg::load_local_wg_state(ctx_dir).map_or_else(
        || crate::wg::wg_iface_name(org_name),
        |s| s.interface_name.clone(),
    );
    let active_ifaces: BTreeSet<String> = read_host_ipv4_routes()
        .into_iter()
        .map(|r| r.iface)
        .collect();
    let is_up = active_ifaces.contains(&iface)
        || Path::new("/sys/class/net").join(&iface).exists();
    if is_up {
        bail!(
            "WireGuard tunnel `{iface}` for `{org_name}` is currently UP; \
             run `clu --org {org_name} wg down` before deleting"
        );
    }
    Ok(())
}

fn secure_remove_context_dir(ctx_dir: &Path) -> Result<()> {
    if let Ok(entries) = std::fs::read_dir(ctx_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let sensitive = name == "client.key"
                || name == "wg.json"
                || name == "kubeconfig"
                || p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"));
            if sensitive {
                secure_delete_file(&p)?;
            }
        }
    }
    std::fs::remove_dir_all(ctx_dir)
        .with_context(|| format!("removing {}", ctx_dir.display()))?;
    Ok(())
}

/// Lists only known Ulti-cloud init artifacts across `dirs`, returning
/// `(path, is_sensitive)` so custom `--output-dir` folders never lose
/// unrelated user files.
fn collect_known_init_files(dirs: &[PathBuf]) -> Vec<(PathBuf, bool)> {
    const PUBLIC_FILES: &[&str] = &[
        "ucloud.toml",
        "cloud-init.yaml",
        "post-install.sh",
        "autoinstall.yaml",
    ];
    const SENSITIVE_FILES: &[&str] =
        &["recovery-kit.ucloud-recovery.json", "paper-backup.txt"];

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() || !seen.insert(p.clone()) {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let is_shamir = name.starts_with("shamir-share-")
                && p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
            if SENSITIVE_FILES.contains(&name) || is_shamir {
                out.push((p, true));
            } else if PUBLIC_FILES.contains(&name) {
                out.push((p, false));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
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
        .with_prompt("Offline Root CA recovery passphrase (min 12 chars)")
        .with_confirmation("Confirm passphrase", "Passphrases differ")
        .interact()?;
    Ok(Some(pass))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preseed_partial_network_auto_allocates_or_rejects_partial_cidrs() {
        let non_cidr_net = "org_name = \"home\"\nadmin_username = \"alice\"\n\
            [network]\nexpose_public_ingress = true\nwireguard_port = 51821\n";
        let mut cfg = ClusterConfig::from_toml(non_cidr_net).unwrap();
        apply_preseed_network_policy(non_cidr_net, &mut cfg).unwrap();
        assert!(cfg.network.expose_public_ingress);
        assert_eq!(cfg.network.wireguard_port, 51821);
        assert_eq!(cfg.network.wireguard_cidr.prefix_len(), 20);
        assert_eq!(cfg.network.service_cidr.prefix_len(), 20);
        assert_eq!(cfg.network.pod_cidr.prefix_len(), 17);

        let partial = "org_name = \"home\"\nadmin_username = \"alice\"\n\
            [network]\nwireguard_cidr = \"10.80.0.0/20\"\n";
        let mut cfg_partial = ClusterConfig::from_toml(partial).unwrap();
        let err = apply_preseed_network_policy(partial, &mut cfg_partial)
            .unwrap_err();
        assert!(err.to_string().contains("partial CIDR configuration"));
    }

    #[test]
    fn worker_add_infers_hostname_and_endpoint_from_ssh() {
        assert_eq!(
            resolve_worker_endpoint(None, Some("ubuntu@203.0.113.20"), 51820),
            Some("203.0.113.20:51820".to_string())
        );
        assert_eq!(
            resolve_worker_endpoint(None, Some("ubuntu@127.0.0.1"), 51820),
            None
        );
        assert_eq!(
            resolve_worker_endpoint(
                Some("203.0.113.21"),
                Some("ubuntu@127.0.0.1"),
                51821
            ),
            Some("203.0.113.21:51821".to_string())
        );
        assert_eq!(
            resolve_worker_endpoint(
                Some("none"),
                Some("ubuntu@203.0.113.20"),
                51820
            ),
            None
        );
        assert_eq!(resolve_worker_endpoint(None, None, 51820), None);

        let now = chrono::Utc::now();
        let make = |name: &str, role: NodeRole| NodeRecord {
            node_id: ucloud_core::NodeId::new(),
            cluster_id: ucloud_core::ClusterId::new(),
            hostname: name.to_string(),
            role,
            state: ucloud_core::NodeState::Ready,
            site: ucloud_core::default_node_site(),
            site_settled: false,
            wireguard_ip: std::net::Ipv4Addr::new(10, 90, 0, 1),
            wireguard_pubkey: String::new(),
            endpoint: None,
            capabilities: ucloud_core::NodeCapabilities::default(),
            enrolled_at: now,
            last_seen: now,
            boot_id: None,
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            cordoned: false,
            reboot_requested_at: None,
            reboot_force: false,
        };
        let nodes = vec![
            make("node1", NodeRole::Controller),
            make("worker-1", NodeRole::Worker),
        ];
        assert_eq!(
            resolve_next_node_hostname(NodeRole::Worker, &nodes),
            "worker-2"
        );
        assert_eq!(
            resolve_next_node_hostname(NodeRole::Controller, &nodes),
            "node2"
        );
    }

    #[test]
    fn resolve_node_by_target_prefers_live_node_over_revoked_same_hostname() {
        let now = chrono::Utc::now();
        let make = |name: &str, state: ucloud_core::NodeState| NodeRecord {
            node_id: ucloud_core::NodeId::new(),
            cluster_id: ucloud_core::ClusterId::new(),
            hostname: name.to_string(),
            role: NodeRole::Worker,
            state,
            site: ucloud_core::default_node_site(),
            site_settled: false,
            wireguard_ip: std::net::Ipv4Addr::new(10, 90, 0, 2),
            wireguard_pubkey: String::new(),
            endpoint: None,
            capabilities: ucloud_core::NodeCapabilities::default(),
            enrolled_at: now,
            last_seen: now,
            boot_id: None,
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            cordoned: false,
            reboot_requested_at: None,
            reboot_force: false,
        };
        let old_revoked = make("worker-1", ucloud_core::NodeState::Revoked);
        let live_rejoined = make("worker-1", ucloud_core::NodeState::Ready);
        let old_id = old_revoked.node_id.clone();
        let live_id = live_rejoined.node_id.clone();

        // Older revoked record sits first in the list (UUIDv7 order); hostname
        // lookup MUST resolve the live node, never the stale revoked record (#15).
        let nodes = vec![old_revoked.clone(), live_rejoined];
        assert_eq!(
            resolve_node_by_target(&nodes, "worker-1").unwrap().node_id,
            live_id
        );
        // Explicit node ID still resolves the historical revoked record.
        assert_eq!(
            resolve_node_by_target(&nodes, old_id.as_str())
                .unwrap()
                .node_id,
            old_id
        );
        // When only revoked record(s) match a hostname, require explicit node ID.
        let revoked_only = vec![old_revoked];
        assert!(resolve_node_by_target(&revoked_only, "worker-1").is_err());
    }
}
