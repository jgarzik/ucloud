use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use ucloud_api::{
    build_mtls_client, build_mtls_client_with_timeout, CertRenewRequest,
    HeartbeatPromotionDirective, NodeDelay, NodeHeartbeatRequest,
    NodeHeartbeatResponse, ReportPromotionResultRequest,
    SubmitPromotionCsrsRequest,
};
use ucloud_core::{MaintenancePolicy, NodeId, NodeRole};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::{cert_needs_renewal, generate_p384_csr, IssuedCertBundle};

use crate::ceremony::{
    generate_promotion_csrs, run_apply_promoted_controller,
};
use crate::claim::claim_unused_disks;
use crate::delay::measure_delays;
use crate::disks::Occasion;
use crate::distro_driver::{
    apply_distro_directive, flush_pending_distro_reboot,
    has_pending_distro_reboot, post_distro_phase_result,
};
use crate::os::{
    firewall_peer_sets, foreign_bridges, run_cmd, write_file_mode,
    FirewallSpec, OsDriver, UbuntuLtsDriver,
};
use crate::upgrade::{
    clear_pending_upgrade, clear_rollback_report, execute_upgrade_directive,
    load_pending_upgrade, load_rollback_report, post_upgrade_result,
    record_pending_upgrade_hb_failure, verify_sha256_bytes,
    UpgradeApplyOutcome,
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
    /// Last break-glass SSH state successfully reconciled into `nftables`
    /// (used to detect cluster seal/unseal transitions and local unseal expiry).
    #[serde(default)]
    pub applied_allow_breakglass_ssh: Option<bool>,
    /// Whether `--storage` was given: the node may erase its unused disks and
    /// store volumes on everything it has.
    #[serde(default)]
    pub claim_storage: bool,
}

/// Why the firewall is being rendered from the locally persisted manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirewallTrigger {
    /// `clud` just started, possibly as a new version with stricter rules.
    Startup,
    /// Periodic check that a time-boxed SSH unseal window is still honored.
    Tick,
}

#[derive(Default)]
struct HostStartupTasks {
    k3s_reservations_done: bool,
    storage_prereqs_done: bool,
    last_prereqs_attempt: Option<Instant>,
    storage_prereqs_task: Option<JoinHandle<Result<()>>>,
}

/// Polls or spawns Longhorn OS prerequisites (`open-iscsi`, `nfs-common`,
/// `iscsid`, `multipathd` blacklist) completely off the heartbeat loop so slow
/// `apt-get` runs never stall heartbeats, SSH seal enforcement, or upgrade
/// watchdogs.
async fn poll_background_storage_prereqs(
    tasks: &mut HostStartupTasks,
    retry_cooldown: Duration,
    spawn_fn: impl FnOnce() -> JoinHandle<Result<()>>,
) {
    if let Some(handle) = tasks.storage_prereqs_task.as_ref() {
        if !handle.is_finished() {
            return;
        }
    }
    if let Some(handle) = tasks.storage_prereqs_task.take() {
        match handle.await {
            Ok(Ok(())) => tasks.storage_prereqs_done = true,
            Ok(Err(err)) => warn!(
                error = %err,
                "failed to reconcile Longhorn host storage prerequisites; \
                 will retry"
            ),
            Err(err) => warn!(
                error = %err,
                "storage prerequisites worker panicked; will retry"
            ),
        }
    }
    let retry_due = tasks
        .last_prereqs_attempt
        .is_none_or(|t| t.elapsed() >= retry_cooldown);
    if !tasks.storage_prereqs_done && retry_due {
        tasks.last_prereqs_attempt = Some(Instant::now());
        tasks.storage_prereqs_task = Some(spawn_fn());
    }
}

/// Claims blank disks that were added to this node while it is at work.
#[derive(Default)]
struct DiskKeeper {
    last_look: Option<Instant>,
    task: Option<JoinHandle<()>>,
}

impl DiskKeeper {
    const INTERVAL: Duration = Duration::from_secs(60);

    /// Looks for new disks in the background, because formatting one may take
    /// longer than the controllers wait for a heartbeat.
    fn poll(&mut self) {
        let is_busy = self.task.as_ref().is_some_and(|t| !t.is_finished());
        let is_due = self
            .last_look
            .is_none_or(|last| last.elapsed() >= Self::INTERVAL);
        if is_busy || !is_due {
            return;
        }
        self.last_look = Some(Instant::now());
        self.task = Some(tokio::task::spawn_blocking(|| {
            claim_unused_disks(Occasion::Running);
        }));
    }
}

/// Reconciles k3s reservations drop-in BEFORE upgrade commit (preserving
/// serial HA controller ordering) and waits briefly for k3s to become active
/// again when a restart occurred.
async fn reconcile_k3s_reservations_before_commit(
    driver: &dyn OsDriver,
    role: NodeRole,
    done: &mut bool,
) -> bool {
    if *done {
        return true;
    }
    match driver.reconcile_k3s_reservations(role) {
        Ok(restarted) => {
            if restarted {
                for _ in 0..30 {
                    if driver.is_k3s_active(role) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            if driver.is_k3s_active(role) {
                *done = true;
                true
            } else {
                warn!(
                    "k3s not yet active after reservations restart; deferring \
                     upgrade commit until next heartbeat"
                );
                false
            }
        }
        Err(err) => {
            warn!(
                error = %err,
                "failed to reconcile k3s reservations drop-in; will retry"
            );
            false
        }
    }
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

    warn_about_foreign_bridges(Path::new("/sys/class/net"));

    let mut firewall_trigger = FirewallTrigger::Startup;
    let mut needs_startup_reconcile = true;
    let mut startup_tasks = HostStartupTasks::default();
    let mut delays = Vec::new();
    let mut disk_keeper = DiskKeeper::default();
    loop {
        match reconcile_local_firewall(
            &driver,
            state_dir,
            &state_path,
            &mut state,
            firewall_trigger,
        ) {
            Ok(()) => firewall_trigger = FirewallTrigger::Tick,
            Err(err) => warn!(error = %err, "local firewall reconcile failed"),
        }
        match heartbeat_once(
            &driver,
            state_dir,
            &state_path,
            &mut state,
            needs_startup_reconcile,
            &mut startup_tasks.k3s_reservations_done,
            &mut delays,
        )
        .await
        {
            Ok(reconciled) => {
                if reconciled {
                    needs_startup_reconcile = false;
                    if state.claim_storage {
                        disk_keeper.poll();
                    }
                    poll_background_storage_prereqs(
                        &mut startup_tasks,
                        Duration::from_secs(60),
                        || {
                            tokio::task::spawn_blocking(|| {
                                UbuntuLtsDriver.ensure_storage_host_prereqs()
                            })
                        },
                    )
                    .await;
                } else {
                    record_pending_upgrade_hb_failure(
                        state_dir,
                        "no controller endpoint reachable",
                    );
                }
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "heartbeat reconciliation failed; will retry"
                );
                record_pending_upgrade_hb_failure(state_dir, &err.to_string());
            }
        }
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }
}

/// Logs bridges that `clud` does not manage, such as Docker's or libvirt's.
///
/// The firewall forwards only cluster interfaces, so guests behind any other
/// bridge lose their network. The log line makes that cause easy to find.
fn warn_about_foreign_bridges(sys_class_net: &Path) {
    let bridges = foreign_bridges(sys_class_net);
    if !bridges.is_empty() {
        warn!(
            bridges = bridges.join(", "),
            "this node has bridges outside the cluster; the firewall blocks \
             their forwarded traffic"
        );
    }
}

/// Enforces the firewall from the persisted signed Global Manifest, without
/// needing a reachable controller.
///
/// At startup this replaces rules left by an older `clud`. Afterwards it only
/// acts when the SSH policy changes, so a time-boxed unseal window reseals on
/// time.
fn reconcile_local_firewall(
    driver: &dyn OsDriver,
    state_dir: &Path,
    state_path: &Path,
    state: &mut NodeStateFile,
    trigger: FirewallTrigger,
) -> Result<()> {
    let manifest_path = state_dir.join("manifest.json");
    let raw = std::fs::read_to_string(&manifest_path)?;
    let manifest = GlobalManifest::from_json(&raw)?;
    let desired_ssh = manifest
        .bootstrap_cache
        .allow_breakglass_ssh_at(state.allow_breakglass_ssh, Utc::now());
    let ssh_changed = state.applied_allow_breakglass_ssh != Some(desired_ssh);
    if trigger == FirewallTrigger::Tick && !ssh_changed {
        return Ok(());
    }
    let (controller_wg_ips, cluster_node_wg_ips) =
        firewall_peer_sets(&manifest.bootstrap_cache.wireguard_peers);
    driver.apply_firewall(&FirewallSpec {
        wireguard_port: state.wireguard_port,
        api_port: state.api_port,
        expose_api_port: state.expose_api_port,
        expose_public_ingress: state.expose_public_ingress,
        allow_breakglass_ssh: desired_ssh,
        controller_wg_ips,
        cluster_node_wg_ips,
    })?;
    if ssh_changed {
        state.applied_allow_breakglass_ssh = Some(desired_ssh);
        write_file_mode(
            state_path,
            &serde_json::to_string_pretty(state)?,
            0o600,
        )?;
    }
    info!(
        ?trigger,
        allow_breakglass_ssh = desired_ssh,
        "reconciled firewall from persisted manifest"
    );
    Ok(())
}

fn build_heartbeat_request(
    driver: &dyn OsDriver,
    state: &NodeStateFile,
    delays: Vec<NodeDelay>,
) -> NodeHeartbeatRequest {
    let mut capabilities = driver.collect_capabilities();
    if state.claim_storage {
        let found = driver.prepare_contribution(&capabilities.disks);
        capabilities.data_filesystems = found.filesystems;
        capabilities.unused_devices = found.unused;
    }
    let k3s_ready =
        capabilities.k3s_version.is_some() && driver.is_k3s_active(state.role);
    let boot_id = driver.read_boot_id();
    let (reboot_required, reboot_required_pkgs) =
        driver.detect_reboot_required();
    NodeHeartbeatRequest {
        capabilities,
        k3s_ready,
        boot_id,
        reboot_required,
        reboot_required_pkgs,
        delays,
    }
}

async fn heartbeat_once(
    driver: &dyn OsDriver,
    state_dir: &Path,
    state_path: &Path,
    state: &mut NodeStateFile,
    force_reconcile: bool,
    k3s_reservations_done: &mut bool,
    delays: &mut Vec<NodeDelay>,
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

    let req = build_heartbeat_request(driver, state, std::mem::take(delays));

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
        let mut body: NodeHeartbeatResponse = resp.json().await?;
        current_manifest.verify_update(&body.manifest)?;
        let promotion = body.promotion.take();
        let upgrade = body.upgrade.take();
        let distro_phase = body.distro_phase.take();
        let measure_delay_to = std::mem::take(&mut body.measure_delay_to);
        let updated_manifest = body.manifest.clone();
        apply_heartbeat_response(
            driver,
            &manifest_path,
            state_path,
            &current_manifest,
            state,
            body,
            force_reconcile,
        )?;
        *delays = measure_delays(measure_delay_to).await;
        // Reconcile k3s reservations drop-in (and any k3s restart) BEFORE
        // committing a pending rolling upgrade so HA controllers never restart
        // k3s concurrently across the quorum gate.
        let k3s_ready_for_commit = reconcile_k3s_reservations_before_commit(
            driver,
            state.role,
            k3s_reservations_done,
        )
        .await;
        // Deliver any pending post-restart upgrade commit or rollback report
        // before processing new directives so we never re-apply the same plan.
        let committed_plan_id = if k3s_ready_for_commit {
            let from_upgrade = flush_upgrade_watchdog_state(
                driver,
                &client,
                ep,
                &updated_manifest,
                state_dir,
                &state.node_id,
            )
            .await;
            let from_reboot = flush_pending_distro_reboot(
                driver,
                &client,
                ep,
                &updated_manifest,
                state_dir,
                state,
                distro_phase.as_ref().map(|d| d.phase_token.as_str()),
            )
            .await;
            from_upgrade.or(from_reboot)
        } else {
            None
        };
        if dispatch_heartbeat_directives(
            driver,
            &client,
            ep,
            &updated_manifest,
            state_dir,
            state,
            committed_plan_id.as_deref(),
            promotion,
            upgrade,
            distro_phase,
        )
        .await
        {
            return Ok(true);
        }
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

#[allow(clippy::too_many_arguments)]
async fn dispatch_heartbeat_directives(
    driver: &dyn OsDriver,
    client: &reqwest::Client,
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &mut NodeStateFile,
    committed_id: Option<&str>,
    promotion: Option<HeartbeatPromotionDirective>,
    upgrade: Option<ucloud_api::HeartbeatUpgradeDirective>,
    distro_phase: Option<ucloud_api::HeartbeatDistroDirective>,
) -> bool {
    if let Some(directive) = promotion {
        Box::pin(handle_promotion_directive(
            driver, client, ep, state_dir, state, directive,
        ))
        .await;
        return true;
    }
    // Never re-dispatch host upgrade/reboot directives while a post-restart
    // commit, rollback report, or coordinated reboot marker is still pending
    // (protects rollback backups and prevents premature reboot completion).
    if load_pending_upgrade(state_dir).is_some()
        || load_rollback_report(state_dir).is_some()
        || has_pending_distro_reboot(state_dir)
    {
        return false;
    }
    if let Some(directive) = upgrade {
        if committed_id != Some(directive.plan_id.as_str()) {
            Box::pin(handle_upgrade_directive(
                driver, client, ep, manifest, state_dir, state, directive,
            ))
            .await;
            return true;
        }
    }
    if let Some(directive) = distro_phase {
        if committed_id != Some(directive.phase_token.as_str()) {
            Box::pin(handle_distro_directive(
                driver, client, ep, manifest, state_dir, state, directive,
            ))
            .await;
            return true;
        }
    }
    false
}

async fn handle_promotion_directive(
    driver: &dyn OsDriver,
    client: &reqwest::Client,
    endpoint: &str,
    state_dir: &Path,
    state: &mut NodeStateFile,
    directive: HeartbeatPromotionDirective,
) {
    let ep = endpoint.trim_end_matches('/');
    match directive {
        HeartbeatPromotionDirective::GenerateCsrs { org_id, hostname } => {
            match generate_promotion_csrs(
                &org_id,
                &hostname,
                &state.wireguard_private_key,
            ) {
                Ok(csr_report) => {
                    let url = format!(
                        "{ep}/v1/nodes/{}/promote/csrs",
                        state.node_id
                    );
                    match client
                        .post(&url)
                        .json(&SubmitPromotionCsrsRequest { csr_report })
                        .send()
                        .await
                    {
                        Ok(r) if r.status().is_success() => {
                            info!(
                                node = %state.hostname,
                                "uploaded promotion CA CSRs to Cluster 0"
                            );
                        }
                        Ok(r) => {
                            let status = r.status();
                            let txt = r.text().await.unwrap_or_default();
                            warn!(
                                status = %status,
                                body = %txt,
                                "failed submitting promotion CSRs"
                            );
                        }
                        Err(err) => {
                            warn!(error = %err, "failed posting promotion CSRs");
                        }
                    }
                }
                Err(err) => {
                    warn!(error = %err, "promotion CSR generation failed");
                    report_promotion_outcome(
                        client,
                        ep,
                        &state.node_id,
                        false,
                        Some(format!("CSR generation failed: {err}")),
                    )
                    .await;
                }
            }
        }
        HeartbeatPromotionDirective::ApplyController {
            payload,
            ctl_binary_sha256,
        } => {
            let apply_res = download_and_apply_controller(
                driver,
                ep,
                state_dir,
                state,
                &payload,
                &ctl_binary_sha256,
            )
            .await;
            match apply_res {
                Ok(()) => {
                    // Rebuild mTLS client using the newly issued controller
                    // node.crt/node.key + updated manifest.json.
                    let report_client = build_client_from_state_dir(state_dir)
                        .unwrap_or_else(|_| client.clone());
                    report_promotion_outcome(
                        &report_client,
                        ep,
                        &state.node_id,
                        true,
                        None,
                    )
                    .await;
                }
                Err(err) => {
                    warn!(
                        node = %state.hostname,
                        error = %err,
                        "zero-SSH worker -> controller promotion failed"
                    );
                    report_promotion_outcome(
                        client,
                        ep,
                        &state.node_id,
                        false,
                        Some(err.to_string()),
                    )
                    .await;
                }
            }
        }
    }
}

async fn download_and_apply_controller(
    driver: &dyn OsDriver,
    ep: &str,
    state_dir: &Path,
    state: &mut NodeStateFile,
    payload: &ucloud_bundle::ControllerApplyPayload,
    ctl_binary_sha256: &str,
) -> Result<()> {
    let manifest_raw =
        std::fs::read_to_string(state_dir.join("manifest.json"))?;
    let manifest = GlobalManifest::from_json(&manifest_raw)?;
    let cert_pem = std::fs::read_to_string(state_dir.join("node.crt"))?;
    let key_pem = std::fs::read_to_string(state_dir.join("node.key"))?;
    // Fast path: if ucloud-node.deb already installed the matching ucloud-ctl
    // binary locally, reuse it directly without streaming 18 MB over mTLS.
    let ctl_bytes = if let Ok(local) =
        std::fs::read("/usr/local/bin/ucloud-ctl")
            .or_else(|_| std::fs::read("/usr/bin/ucloud-ctl"))
    {
        if verify_sha256_bytes(&local, ctl_binary_sha256).is_ok() {
            info!(
                node = %state.hostname,
                "reusing pre-installed matching ucloud-ctl binary for HA promotion"
            );
            local
        } else {
            fetch_promotion_ctl_binary(
                ep,
                &manifest,
                &cert_pem,
                &key_pem,
                &state.node_id,
                &state.hostname,
            )
            .await?
        }
    } else {
        fetch_promotion_ctl_binary(
            ep,
            &manifest,
            &cert_pem,
            &key_pem,
            &state.node_id,
            &state.hostname,
        )
        .await?
    };

    run_apply_promoted_controller(
        driver,
        payload,
        &ctl_bytes,
        ctl_binary_sha256,
        state,
        state_dir,
    )
    .await
}

async fn fetch_promotion_ctl_binary(
    ep: &str,
    manifest: &GlobalManifest,
    cert_pem: &str,
    key_pem: &str,
    node_id: &NodeId,
    hostname: &str,
) -> Result<Vec<u8>> {
    let dl_client = build_mtls_client_with_timeout(
        &manifest.ca_bundle_pem(),
        cert_pem,
        key_pem,
        Duration::from_secs(180),
    )?;
    let url = format!("{ep}/v1/nodes/{node_id}/promote/binary/ucloud-ctl");
    info!(
        node = %hostname,
        url = %url,
        "downloading ucloud-ctl binary over mTLS for HA promotion"
    );
    let resp = dl_client
        .get(&url)
        .send()
        .await
        .context("downloading ucloud-ctl binary over mTLS")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!(
            "ucloud-ctl binary download failed with {status}: {body}"
        );
    }
    Ok(resp
        .bytes()
        .await
        .context("reading ucloud-ctl binary stream")?
        .to_vec())
}

async fn flush_upgrade_watchdog_state(
    driver: &dyn OsDriver,
    client: &reqwest::Client,
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    node_id: &NodeId,
) -> Option<String> {
    let (reboot_required, _) = driver.detect_reboot_required();
    if let Some(rb) = load_rollback_report(state_dir) {
        let delivered = if rb.is_distro_tx {
            let req = ucloud_api::ReportDistroPhaseResultRequest {
                phase_token: rb.plan_id.clone(),
                succeeded: false,
                rolled_back: true,
                error: Some(rb.error),
                applied_versions: BTreeMap::new(),
                reboot_required,
            };
            post_distro_phase_result(client, ep, manifest, node_id, &req).await
        } else {
            let req = ucloud_api::ReportUpgradeResultRequest {
                plan_id: rb.plan_id.clone(),
                succeeded: false,
                rolled_back: true,
                error: Some(rb.error),
                applied_versions: BTreeMap::new(),
            };
            post_upgrade_result(client, ep, manifest, node_id, &req).await
        };
        if delivered {
            clear_rollback_report(state_dir);
        }
        return Some(rb.plan_id);
    }
    if let Some(pending) = load_pending_upgrade(state_dir) {
        info!(
            plan_id = %pending.plan_id,
            "new clud binary completed healthy heartbeat; committing upgrade"
        );
        let delivered = if pending.is_distro_tx {
            let req = ucloud_api::ReportDistroPhaseResultRequest {
                phase_token: pending.plan_id.clone(),
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: pending.applied_versions,
                reboot_required,
            };
            post_distro_phase_result(client, ep, manifest, node_id, &req).await
        } else {
            let req = ucloud_api::ReportUpgradeResultRequest {
                plan_id: pending.plan_id.clone(),
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: pending.applied_versions,
            };
            post_upgrade_result(client, ep, manifest, node_id, &req).await
        };
        if delivered {
            clear_pending_upgrade(state_dir);
        }
        return Some(pending.plan_id);
    }
    None
}

async fn handle_distro_directive(
    driver: &dyn OsDriver,
    client: &reqwest::Client,
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &NodeStateFile,
    directive: ucloud_api::HeartbeatDistroDirective,
) {
    info!(
        phase = %directive.phase_token,
        package = %directive.package,
        driver = ?directive.driver,
        "applying Cluster Distribution host phase"
    );
    let (reboot_required, _) = driver.detect_reboot_required();
    match apply_distro_directive(
        driver, ep, manifest, state_dir, state, &directive,
    )
    .await
    {
        Ok(UpgradeApplyOutcome::Completed(applied_versions)) => {
            let (post_reboot, _) = driver.detect_reboot_required();
            let req = ucloud_api::ReportDistroPhaseResultRequest {
                phase_token: directive.phase_token,
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions,
                reboot_required: post_reboot,
            };
            let _ = post_distro_phase_result(
                client,
                ep,
                manifest,
                &state.node_id,
                &req,
            )
            .await;
        }
        Ok(UpgradeApplyOutcome::RestartCludForCommit) => {
            if directive.driver == ucloud_distro::PackageDriver::HostDeb {
                info!(
                    phase = %directive.phase_token,
                    "restarting clud to commit newly installed ucloud-node .deb"
                );
                let _ =
                    run_cmd("systemctl", &["restart", "--no-block", "clud"]);
            }
        }
        Err(failure) => {
            warn!(
                phase = %directive.phase_token,
                rolled_back = failure.rolled_back,
                error = %failure.message,
                "Cluster Distribution host phase failed"
            );
            let req = ucloud_api::ReportDistroPhaseResultRequest {
                phase_token: directive.phase_token,
                succeeded: false,
                rolled_back: failure.rolled_back,
                error: Some(failure.message),
                applied_versions: BTreeMap::new(),
                reboot_required,
            };
            let _ = post_distro_phase_result(
                client,
                ep,
                manifest,
                &state.node_id,
                &req,
            )
            .await;
        }
    }
}

async fn handle_upgrade_directive(
    driver: &dyn OsDriver,
    client: &reqwest::Client,
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &NodeStateFile,
    directive: ucloud_api::HeartbeatUpgradeDirective,
) {
    match execute_upgrade_directive(
        driver, ep, manifest, state_dir, state, &directive,
    )
    .await
    {
        Ok(UpgradeApplyOutcome::Completed(applied_versions)) => {
            let req = ucloud_api::ReportUpgradeResultRequest {
                plan_id: directive.plan_id,
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions,
            };
            let _ = post_upgrade_result(
                client,
                ep,
                manifest,
                &state.node_id,
                &req,
            )
            .await;
        }
        Ok(UpgradeApplyOutcome::RestartCludForCommit) => {
            info!(
                plan_id = %directive.plan_id,
                "ucloud-node.deb installed; restarting clud to commit upgrade"
            );
            let _ = run_cmd("systemctl", &["restart", "--no-block", "clud"]);
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        Err(failure) => {
            warn!(
                plan_id = %directive.plan_id,
                rolled_back = failure.rolled_back,
                error = %failure.message,
                "zero-SSH node upgrade failed"
            );
            let req = ucloud_api::ReportUpgradeResultRequest {
                plan_id: directive.plan_id,
                succeeded: false,
                rolled_back: failure.rolled_back,
                error: Some(failure.message),
                applied_versions: BTreeMap::new(),
            };
            let _ = post_upgrade_result(
                client,
                ep,
                manifest,
                &state.node_id,
                &req,
            )
            .await;
        }
    }
}

fn build_client_from_state_dir(state_dir: &Path) -> Result<reqwest::Client> {
    let manifest = GlobalManifest::from_json(&std::fs::read_to_string(
        state_dir.join("manifest.json"),
    )?)?;
    let cert_pem = std::fs::read_to_string(state_dir.join("node.crt"))?;
    let key_pem = std::fs::read_to_string(state_dir.join("node.key"))?;
    Ok(build_mtls_client(
        &manifest.ca_bundle_pem(),
        &cert_pem,
        &key_pem,
    )?)
}

async fn report_promotion_outcome(
    client: &reqwest::Client,
    ep: &str,
    node_id: &NodeId,
    succeeded: bool,
    error: Option<String>,
) {
    let url = format!("{ep}/v1/nodes/{node_id}/promote/result");
    let req = ReportPromotionResultRequest { succeeded, error };
    match client.post(&url).json(&req).send().await {
        Ok(r) if r.status().is_success() => {}
        Ok(r) => {
            warn!(
                status = %r.status(),
                "Cluster 0 rejected promotion result report"
            );
        }
        Err(err) => {
            warn!(error = %err, "failed posting promotion result report");
        }
    }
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

fn reconcile_heartbeat_firewall(
    driver: &dyn OsDriver,
    state: &mut NodeStateFile,
    body: &NodeHeartbeatResponse,
    force_reconcile: bool,
    manifest_advanced: bool,
    errors: &mut Vec<String>,
) -> bool {
    let desired_ssh = body
        .manifest
        .bootstrap_cache
        .allow_breakglass_ssh_at(state.allow_breakglass_ssh, Utc::now());
    let ssh_changed = state.applied_allow_breakglass_ssh != Some(desired_ssh);
    if !(force_reconcile || manifest_advanced || ssh_changed) {
        return false;
    }
    let (controller_wg_ips, cluster_node_wg_ips) =
        firewall_peer_sets(&body.wireguard_peers);
    match driver.apply_firewall(&FirewallSpec {
        wireguard_port: state.wireguard_port,
        api_port: state.api_port,
        expose_api_port: state.expose_api_port,
        expose_public_ingress: state.expose_public_ingress,
        allow_breakglass_ssh: desired_ssh,
        controller_wg_ips,
        cluster_node_wg_ips,
    }) {
        Ok(()) => {
            if ssh_changed {
                state.applied_allow_breakglass_ssh = Some(desired_ssh);
                return true;
            }
        }
        Err(err) => {
            errors.push(format!("firewall reconcile failed: {err}"));
        }
    }
    false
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

    // Apply firewall/SSH policy FIRST and independently of WireGuard and
    // unattended-upgrades so an unrelated `wg syncconf` or apt failure can
    // NEVER block an emergency `clu cluster unseal` (or `clu cluster seal`).
    let mut errors: Vec<String> = Vec::new();
    let mut state_dirty = reconcile_heartbeat_firewall(
        driver,
        state,
        &body,
        force_reconcile,
        manifest_advanced,
        &mut errors,
    );

    let policy_changed = body
        .maintenance_policy
        .as_ref()
        .is_some_and(|p| state.applied_maintenance_policy.as_ref() != Some(p));
    if policy_changed {
        if let Some(policy) = &body.maintenance_policy {
            match driver.configure_unattended_upgrades(policy) {
                Ok(()) => {
                    state.applied_maintenance_policy = body.maintenance_policy;
                    state_dirty = true;
                }
                Err(err) => {
                    errors.push(format!(
                        "unattended-upgrades reconcile failed: {err}"
                    ));
                }
            }
        }
    }

    if force_reconcile || manifest_advanced || psks_changed {
        match driver.configure_wireguard(
            state.wireguard_ip,
            state.wireguard_prefix_len,
            state.wireguard_port,
            &state.wireguard_private_key,
            &body.wireguard_peers,
            &body.peer_psks,
        ) {
            Ok(()) => {
                if psks_changed {
                    state.peer_psks = body.peer_psks;
                    state_dirty = true;
                }
            }
            Err(err) => {
                errors.push(format!("wireguard reconcile failed: {err}"));
            }
        }
    }

    // Persist any successfully applied state fields immediately, and advance
    // manifest.json only once ALL OS reconciliation steps succeed so any
    // failed step is automatically retried on the next heartbeat.
    if state_dirty {
        write_file_mode(
            state_path,
            &serde_json::to_string_pretty(state)?,
            0o600,
        )?;
    }
    if !errors.is_empty() {
        anyhow::bail!("{}", errors.join("; "));
    }
    if manifest_advanced {
        write_file_mode(
            manifest_path,
            &body.manifest.to_pretty_json()?,
            0o644,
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
    use ucloud_core::{
        ClusterConfig, DiskDevice, NodeCapabilities, WireGuardPeer,
    };

    use super::*;
    use crate::sharing::Contribution;

    struct CountingDriver {
        wg_calls: AtomicUsize,
        fail_wg_calls: AtomicUsize,
        fw_calls: AtomicUsize,
        k3s_res_calls: AtomicUsize,
        storage_prereq_calls: AtomicUsize,
        fail_storage_prereq_calls: AtomicUsize,
        last_ssh_allowed: std::sync::Mutex<Option<bool>>,
    }

    impl CountingDriver {
        fn new(fail_wg_calls: usize) -> Self {
            Self {
                wg_calls: AtomicUsize::new(0),
                fail_wg_calls: AtomicUsize::new(fail_wg_calls),
                fw_calls: AtomicUsize::new(0),
                k3s_res_calls: AtomicUsize::new(0),
                storage_prereq_calls: AtomicUsize::new(0),
                fail_storage_prereq_calls: AtomicUsize::new(0),
                last_ssh_allowed: std::sync::Mutex::new(None),
            }
        }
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
        fn apply_firewall(&self, spec: &FirewallSpec) -> Result<()> {
            self.fw_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_ssh_allowed.lock().unwrap() =
                Some(spec.allow_breakglass_ssh);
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
        fn reconcile_k3s_reservations(&self, _: NodeRole) -> Result<bool> {
            self.k3s_res_calls.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }
        fn ensure_storage_host_prereqs(&self) -> Result<()> {
            self.storage_prereq_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_storage_prereq_calls.load(Ordering::SeqCst) > 0 {
                self.fail_storage_prereq_calls
                    .fetch_sub(1, Ordering::SeqCst);
                anyhow::bail!("simulated apt lock contention");
            }
            Ok(())
        }
        fn collect_capabilities(&self) -> NodeCapabilities {
            NodeCapabilities::default()
        }
        fn prepare_contribution(&self, _: &[DiskDevice]) -> Contribution {
            Contribution {
                filesystems: Vec::new(),
                unused: vec![ucloud_core::UnusedDevice {
                    path: "/dev/sdb".into(),
                    size_bytes: 1,
                    reason: "test".into(),
                }],
            }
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
    fn storage_is_touched_only_if_the_admin_allowed_it() {
        // A state file from a release that did not know the choice.
        let old = serde_json::json!({
            "node_id": NodeId::new(),
            "hostname": "worker-1",
            "role": NodeRole::Worker,
            "wireguard_ip": "10.90.0.2",
            "wireguard_prefix_len": 16,
            "wireguard_port": 51820,
            "wireguard_private_key": "PRIV",
        });
        let mut state: NodeStateFile = serde_json::from_value(old).unwrap();
        let driver = CountingDriver::new(0);
        let reported = |state: &NodeStateFile| {
            let req = build_heartbeat_request(&driver, state, Vec::new());
            req.capabilities.unused_devices.len()
        };
        assert_eq!(reported(&state), 0);
        state.claim_storage = true;
        assert_eq!(reported(&state), 1);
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
            applied_allow_breakglass_ssh: Some(false),
            claim_storage: false,
        };
        let driver = CountingDriver::new(0);
        let empty_hb = || NodeHeartbeatResponse {
            manifest: init.manifest.clone(),
            wireguard_peers: Vec::new(),
            peer_psks: BTreeMap::new(),
            reboot_lease_granted: false,
            reboot_lock_id: None,
            maintenance_policy: None,
            promotion: None,
            upgrade: None,
            distro_phase: None,
            measure_delay_to: Vec::new(),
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
            applied_allow_breakglass_ssh: Some(false),
            claim_storage: false,
        };
        let driver = CountingDriver::new(1);
        let hb = || NodeHeartbeatResponse {
            manifest: init.manifest.clone(),
            wireguard_peers: Vec::new(),
            peer_psks: next_psks.clone(),
            reboot_lease_granted: false,
            reboot_lock_id: None,
            maintenance_policy: None,
            promotion: None,
            upgrade: None,
            distro_phase: None,
            measure_delay_to: Vec::new(),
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ssh_seal_closes_port_22_and_expired_unseal_auto_reseals_locally() {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let tmp = std::env::temp_dir()
            .join(format!("clud-ssh-seal-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let manifest_path = tmp.join("manifest.json");
        let state_path = tmp.join("state.json");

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
            allow_breakglass_ssh: true,
            applied_allow_breakglass_ssh: Some(true),
            claim_storage: false,
        };
        let driver = CountingDriver::new(0);

        // 1. Sealed manifest without unseal window closes SSH immediately.
        let mut sealed_manifest = init.manifest.clone();
        sealed_manifest.bootstrap_cache.revision += 1;
        sealed_manifest.bootstrap_cache.ssh_sealed = true;
        sealed_manifest.bootstrap_cache.ssh_unsealed_until = None;
        apply_heartbeat_response(
            &driver,
            &manifest_path,
            &state_path,
            &init.manifest,
            &mut state,
            NodeHeartbeatResponse {
                manifest: sealed_manifest.clone(),
                wireguard_peers: Vec::new(),
                peer_psks: BTreeMap::new(),
                reboot_lease_granted: false,
                reboot_lock_id: None,
                maintenance_policy: None,
                promotion: None,
                upgrade: None,
                distro_phase: None,
                measure_delay_to: Vec::new(),
            },
            false,
        )
        .unwrap();
        assert_eq!(*driver.last_ssh_allowed.lock().unwrap(), Some(false));
        assert_eq!(state.applied_allow_breakglass_ssh, Some(false));

        // 2. Temporary unseal opens SSH while in the future.
        let mut unsealed_manifest = sealed_manifest.clone();
        unsealed_manifest.bootstrap_cache.revision += 1;
        unsealed_manifest.bootstrap_cache.ssh_unsealed_until =
            Some(Utc::now() + chrono::Duration::minutes(30));
        apply_heartbeat_response(
            &driver,
            &manifest_path,
            &state_path,
            &sealed_manifest,
            &mut state,
            NodeHeartbeatResponse {
                manifest: unsealed_manifest,
                wireguard_peers: Vec::new(),
                peer_psks: BTreeMap::new(),
                reboot_lease_granted: false,
                reboot_lock_id: None,
                maintenance_policy: None,
                promotion: None,
                upgrade: None,
                distro_phase: None,
                measure_delay_to: Vec::new(),
            },
            false,
        )
        .unwrap();
        assert_eq!(*driver.last_ssh_allowed.lock().unwrap(), Some(true));
        assert_eq!(state.applied_allow_breakglass_ssh, Some(true));

        // 3. Persist an expired unseal manifest and verify local tick auto-reseals
        //    without needing any controller heartbeat!
        let mut expired_cache = init.manifest.bootstrap_cache.clone();
        expired_cache.revision += 3;
        expired_cache.ssh_sealed = true;
        expired_cache.ssh_unsealed_until =
            Some(Utc::now() - chrono::Duration::seconds(5));
        let expired_manifest = init
            .manifest
            .refresh_bootstrap_cache(
                expired_cache,
                init.bootstrap_bundle
                    .controller_cert
                    .key_pem
                    .as_deref()
                    .unwrap(),
                &init.bootstrap_bundle.controller_cert.cert_pem,
            )
            .unwrap();
        std::fs::write(
            &manifest_path,
            expired_manifest.to_pretty_json().unwrap(),
        )
        .unwrap();

        reconcile_local_firewall(
            &driver,
            &tmp,
            &state_path,
            &mut state,
            FirewallTrigger::Tick,
        )
        .unwrap();
        assert_eq!(*driver.last_ssh_allowed.lock().unwrap(), Some(false));
        assert_eq!(state.applied_allow_breakglass_ssh, Some(false));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn startup_applies_firewall_without_controller_or_ssh_change() {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let tmp = std::env::temp_dir()
            .join(format!("clud-fw-startup-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("manifest.json"),
            init.manifest.to_pretty_json().unwrap(),
        )
        .unwrap();

        // An upgraded `clud` finds the SSH policy already applied, so that
        // alone must not make it keep the old version's rules.
        let mut state = NodeStateFile {
            node_id: init.bootstrap_bundle.node0_id.clone(),
            hostname: "node1".into(),
            role: NodeRole::Controller,
            wireguard_ip: Ipv4Addr::new(10, 90, 0, 1),
            wireguard_prefix_len: 16,
            wireguard_port: 51820,
            wireguard_private_key: "PRIV".into(),
            peer_psks: BTreeMap::new(),
            applied_maintenance_policy: None,
            api_port: 8443,
            expose_api_port: None,
            expose_public_ingress: false,
            allow_breakglass_ssh: true,
            applied_allow_breakglass_ssh: Some(true),
            claim_storage: false,
        };
        let driver = CountingDriver::new(0);
        let mut reconcile = |trigger| {
            let state_path = tmp.join("state.json");
            reconcile_local_firewall(
                &driver,
                &tmp,
                &state_path,
                &mut state,
                trigger,
            )
            .unwrap();
            driver.fw_calls.load(Ordering::SeqCst)
        };
        assert_eq!(reconcile(FirewallTrigger::Startup), 1);
        assert_eq!(reconcile(FirewallTrigger::Tick), 1, "nothing changed");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn firewall_ssh_policy_applies_even_when_wireguard_reconcile_fails() {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let tmp = std::env::temp_dir()
            .join(format!("clud-fw-indep-test-{}", std::process::id()));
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
            allow_breakglass_ssh: true,
            applied_allow_breakglass_ssh: Some(false),
            claim_storage: false,
        };

        // Emergency temporary unseal arrives alongside a PSK update while
        // WireGuard reconciliation fails on the 1st heartbeat.
        let mut unsealed_manifest = init.manifest.clone();
        unsealed_manifest.bootstrap_cache.revision += 1;
        unsealed_manifest.bootstrap_cache.ssh_sealed = true;
        unsealed_manifest.bootstrap_cache.ssh_unsealed_until =
            Some(Utc::now() + chrono::Duration::minutes(30));

        let driver = CountingDriver::new(1);
        let hb = || NodeHeartbeatResponse {
            manifest: unsealed_manifest.clone(),
            wireguard_peers: Vec::new(),
            peer_psks: next_psks.clone(),
            reboot_lease_granted: false,
            reboot_lock_id: None,
            maintenance_policy: None,
            promotion: None,
            upgrade: None,
            distro_phase: None,
            measure_delay_to: Vec::new(),
        };

        let res1 = apply_heartbeat_response(
            &driver,
            &manifest_path,
            &state_path,
            &init.manifest,
            &mut state,
            hb(),
            false,
        );
        assert!(res1.is_err(), "wg failure must still surface for retry");
        assert_eq!(
            *driver.last_ssh_allowed.lock().unwrap(),
            Some(true),
            "emergency SSH unseal must apply even when wg syncconf fails"
        );
        assert_eq!(state.applied_allow_breakglass_ssh, Some(true));
        assert!(
            state.peer_psks.is_empty(),
            "failed wg PSK delta must remain pending for retry"
        );

        // Next heartbeat retries WireGuard cleanly and commits the manifest.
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

    #[tokio::test]
    async fn startup_reconcile_applies_and_retries_host_tasks_on_upgraded_node(
    ) {
        let driver = CountingDriver::new(0);
        let mut tasks = HostStartupTasks::default();

        // 1. k3s reservations run synchronously before upgrade commit.
        assert!(
            reconcile_k3s_reservations_before_commit(
                &driver,
                NodeRole::Worker,
                &mut tasks.k3s_reservations_done,
            )
            .await
        );
        assert_eq!(driver.k3s_res_calls.load(Ordering::SeqCst), 1);
        assert!(tasks.k3s_reservations_done);

        // 2. Background storage prereqs spawn non-blockingly, retry after a
        // transient failure, and stop retrying once completed.
        let attempts = std::sync::Arc::new(AtomicUsize::new(0));
        let a1 = attempts.clone();
        poll_background_storage_prereqs(
            &mut tasks,
            Duration::ZERO,
            move || {
                tokio::spawn(async move {
                    a1.fetch_add(1, Ordering::SeqCst);
                    anyhow::bail!("simulated apt lock contention")
                })
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let a2 = attempts.clone();
        poll_background_storage_prereqs(
            &mut tasks,
            Duration::ZERO,
            move || {
                tokio::spawn(async move {
                    a2.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        poll_background_storage_prereqs(&mut tasks, Duration::ZERO, || {
            tokio::spawn(async { Ok(()) })
        })
        .await;
        assert!(tasks.storage_prereqs_done);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}
