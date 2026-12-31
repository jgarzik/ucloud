//! Durable HA-CAS Cluster Distribution transaction engine and Kubernetes
//! package drivers (`K8sManifestDriver`, `HelmChartDriver`).

use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;

use axum::extract::{Path as AxumPath, State};
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;
use tracing::{info, warn};
use ucloud_api::{
    DistroTransaction, DistroTransactionState,
    DistroTransactionStatusResponse, HeartbeatDistroDirective,
    NodeUpgradePhase, NodeUpgradeProgress, ReportDistroPhaseResultRequest,
};
use ucloud_core::{
    authorize, Action, HaMode, NodeId, NodeRecord, NodeRole, NodeState, Role,
};
use ucloud_distro::{
    solve_plan, DrainPolicy, PackageDriver, PhasedPolicy, PlannedPhase,
    SolveMode, TargetScope,
};
use uuid::Uuid;

use crate::distro::{
    ensure_cached_artifact, gc_distro_cache, hydrate_cluster_package_state,
    load_active_catalog, load_package_record, save_package_record,
};
use crate::k8s::{
    apply_cert_manager_org_ca, cordon_k8s_node, drain_k8s_node,
    uncordon_k8s_node, wait_cert_manager_rollout,
};
use crate::server::{
    authenticate_caller, effective_node_state, PeerClientCert,
};
use crate::state::AppState;
use crate::storage::{
    probe_longhorn_manager_version, LONGHORN_DATA_PATH, LONGHORN_NAMESPACE,
};
use crate::store::{
    compare_and_put_json, create_json_if_absent, get_json, get_json_with_rev,
    list_json, put_json,
};
use crate::upgrade::ACTIVE_UPGRADE_KEY;
use crate::CtlError;

/// Active `DistroTransaction` etcd key.
pub const ACTIVE_DISTRO_TX_KEY: &str = "/ucloud/distro/transactions/active";
/// Archived last completed/aborted `DistroTransaction` etcd key.
pub const LAST_DISTRO_TX_KEY: &str = "/ucloud/distro/transactions/last";
const K8S_PHASE_LOCK_KEY: &str = "/ucloud/distro/transactions/k8s-lock";
const DISTRO_NODE_TIMEOUT_SECS: i64 = 600;

/// Returns `true` when an active `DistroTransaction` owns add-on upgrades and
/// legacy background add-on reconcilers must stand down.
pub async fn distro_tx_blocks_legacy_reconcilers(state: &AppState) -> bool {
    matches!(
        get_json::<DistroTransaction>(state.store(), ACTIVE_DISTRO_TX_KEY)
            .await
            .ok()
            .flatten(),
        Some(tx)
            if matches!(
                tx.state,
                DistroTransactionState::Running
                    | DistroTransactionState::Paused
            )
    )
}

/// Spawns the 5-second HA-CAS orchestrator loop driving `DistroTransaction`s.
pub fn spawn_distro_tx_orchestrator_task(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            tick_distro_transaction(&state).await;
        }
    });
}

/// Solves and persists a new durable [`DistroTransaction`] in `ucloud-etcd`.
pub async fn create_distro_transaction(
    state: &AppState,
    created_by: &str,
    mode: SolveMode,
    include_os: bool,
    force_phased: bool,
    drain_override: Option<bool>,
) -> Result<DistroTransaction, CtlError> {
    ensure_no_active_upgrade_or_tx(state).await?;

    let (release_opt, merged, _, _) = load_active_catalog(state).await?;
    let release = release_opt.ok_or_else(|| {
        CtlError::BadRequest(
            "no verified Cluster Distribution index cached; run \
             `clu sudo clu update` first"
                .into(),
        )
    })?;
    let pkg_state = hydrate_cluster_package_state(state).await?;
    let phased = if force_phased {
        PhasedPolicy::ForceOptIn
    } else {
        PhasedPolicy::Enforce
    };
    let plan = solve_plan(&release, &merged, &pkg_state, &mode, phased)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;

    if plan.deferred_by_phased_rollout {
        return Err(CtlError::Conflict(format!(
            "release '{}' is rolling out gradually ({}% phased; this cluster \
             is in bucket {}). Wait for full rollout or pass --force-phased.",
            plan.release_id, plan.phased_percent, plan.phased_bucket
        )));
    }

    let now = Utc::now();
    let tx_id = format!("tx_{}", Uuid::now_v7());
    if plan.phases.is_empty() {
        let done = DistroTransaction {
            tx_id,
            release_id: plan.release_id,
            state: DistroTransactionState::Completed,
            created_by: created_by.to_string(),
            created_at: now,
            updated_at: now,
            current_phase_index: 0,
            phases: Vec::new(),
            current_nodes: Vec::new(),
            pause_reason: None,
            drain_override,
            include_os,
            force_phased,
            requires_self_upgrade_first: false,
        };
        put_json(state.store(), LAST_DISTRO_TX_KEY, &done).await?;
        return Ok(done);
    }

    prewarm_phase_artifacts(state, &plan.phases[0]).await?;
    let current_nodes = build_phase_nodes(state, &plan.phases[0]).await?;
    let tx = DistroTransaction {
        tx_id,
        release_id: plan.release_id,
        state: DistroTransactionState::Running,
        created_by: created_by.to_string(),
        created_at: now,
        updated_at: now,
        current_phase_index: 0,
        phases: plan.phases,
        current_nodes,
        pause_reason: None,
        drain_override,
        include_os,
        force_phased,
        requires_self_upgrade_first: plan.requires_self_upgrade_first,
    };

    if !create_json_if_absent(state.store(), ACTIVE_DISTRO_TX_KEY, &tx).await?
    {
        return Err(CtlError::Conflict(
            "concurrent Cluster Distribution transaction started".into(),
        ));
    }
    info!(
        tx_id = %tx.tx_id,
        phases = tx.phases.len(),
        by = created_by,
        "started Cluster Distribution transaction"
    );
    Ok(tx)
}

async fn ensure_no_active_upgrade_or_tx(
    state: &AppState,
) -> Result<(), CtlError> {
    if get_json::<ucloud_api::ClusterUpgradePlan>(
        state.store(),
        ACTIVE_UPGRADE_KEY,
    )
    .await?
    .is_some()
    {
        return Err(CtlError::Conflict(
            "a legacy cluster upgrade plan is currently active".into(),
        ));
    }
    if get_json::<DistroTransaction>(state.store(), ACTIVE_DISTRO_TX_KEY)
        .await?
        .is_some()
    {
        return Err(CtlError::Conflict(
            "a Cluster Distribution transaction is already active; check \
             `clu upgrade status` or abort it first"
                .into(),
        ));
    }
    Ok(())
}

/// `GET /v1/distro/transactions/status` — standing read-only transaction view.
pub async fn get_distro_transaction_status(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<DistroTransactionStatusResponse>, CtlError> {
    let _caller = authenticate_caller(&state, &peer).await?;
    let active =
        get_json::<DistroTransaction>(state.store(), ACTIVE_DISTRO_TX_KEY)
            .await?;
    let last =
        get_json::<DistroTransaction>(state.store(), LAST_DISTRO_TX_KEY)
            .await?;
    Ok(Json(DistroTransactionStatusResponse { active, last }))
}

/// `POST /v1/distro/transactions/retry` — resumes a `Paused` transaction.
pub async fn retry_distro_transaction(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<DistroTransaction>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;

    let Some((mut tx, rev)) = get_json_with_rev::<DistroTransaction>(
        state.store(),
        ACTIVE_DISTRO_TX_KEY,
    )
    .await?
    else {
        return Err(CtlError::NotFound(
            "active Cluster Distribution transaction".into(),
        ));
    };
    if tx.state != DistroTransactionState::Paused {
        return Err(CtlError::Conflict(format!(
            "transaction `{}` is `{}` (only `paused` can be retried)",
            tx.tx_id, tx.state
        )));
    }

    for node in &mut tx.current_nodes {
        if matches!(
            node.phase,
            NodeUpgradePhase::Failed | NodeUpgradePhase::RolledBack
        ) {
            node.phase = NodeUpgradePhase::Pending;
            node.started_at = None;
            node.finished_at = None;
            node.error = None;
            node.rolled_back = false;
        }
    }
    tx.state = DistroTransactionState::Running;
    tx.pause_reason = None;
    tx.updated_at = Utc::now();

    if !compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
        .await?
    {
        return Err(CtlError::Conflict(
            "concurrent update while retrying transaction".into(),
        ));
    }
    Ok(Json(tx))
}

/// `POST /v1/distro/transactions/abort` — aborts an active/paused transaction.
pub async fn abort_distro_transaction(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<DistroTransaction>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;

    let Some(mut tx) =
        get_json::<DistroTransaction>(state.store(), ACTIVE_DISTRO_TX_KEY)
            .await?
    else {
        return Err(CtlError::NotFound(
            "active Cluster Distribution transaction".into(),
        ));
    };

    for node in &tx.current_nodes {
        if matches!(
            node.phase,
            NodeUpgradePhase::Draining
                | NodeUpgradePhase::Applying
                | NodeUpgradePhase::Failed
                | NodeUpgradePhase::RolledBack
        ) {
            let _ =
                uncordon_k8s_node(state.kubeconfig(), &node.hostname).await;
        }
    }

    tx.state = DistroTransactionState::Aborted;
    tx.updated_at = Utc::now();
    put_json(state.store(), LAST_DISTRO_TX_KEY, &tx).await?;
    let _ = state.store().delete(ACTIVE_DISTRO_TX_KEY).await;
    let _ = state.store().delete(K8S_PHASE_LOCK_KEY).await;
    gc_distro_cache(&state, &BTreeSet::new()).await;
    Ok(Json(tx))
}

/// Evaluates whether `node_id` should receive a [`HeartbeatDistroDirective`]
/// on this heartbeat tick.
pub async fn evaluate_distro_tx_for_heartbeat(
    state: &AppState,
    node_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<HeartbeatDistroDirective>, CtlError> {
    let Some((mut tx, rev)) = get_json_with_rev::<DistroTransaction>(
        state.store(),
        ACTIVE_DISTRO_TX_KEY,
    )
    .await?
    else {
        return Ok(None);
    };
    if tx.state != DistroTransactionState::Running {
        return Ok(None);
    }
    let Some(phase) = tx.phases.get(tx.current_phase_index).cloned() else {
        return Ok(None);
    };
    if phase.target_scope == TargetScope::ClusterSingleton {
        return Ok(None);
    }

    let Some(idx) = tx
        .current_nodes
        .iter()
        .position(|n| n.node_id.to_string() == node_id)
    else {
        return Ok(None);
    };
    let phase_token = format!("{}:p{}", tx.tx_id, tx.current_phase_index);
    let directive = HeartbeatDistroDirective {
        phase_token,
        package: phase.package.clone(),
        target_version: phase.to_version.clone(),
        driver: phase.driver,
        upgrade_os_packages: tx.include_os,
        artifacts: phase.artifacts.clone(),
        os_spec: phase.os_spec.clone(),
    };

    match tx.current_nodes[idx].phase {
        NodeUpgradePhase::Applying => return Ok(Some(directive)),
        NodeUpgradePhase::Pending => {}
        _ => return Ok(None),
    }

    if !can_dispatch_node(state, &tx, &phase, idx, now).await? {
        return Ok(None);
    }

    let should_drain = match tx.drain_override {
        Some(v) => v,
        None => matches!(
            phase.drain_policy,
            DrainPolicy::Always | DrainPolicy::OnChange
        ),
    } && state.kubeconfig().is_some();

    if should_drain {
        let hostname = tx.current_nodes[idx].hostname.clone();
        let target_node_id = tx.current_nodes[idx].node_id.clone();
        tx.current_nodes[idx].phase = NodeUpgradePhase::Draining;
        tx.current_nodes[idx].started_at = Some(now);
        tx.updated_at = now;
        if !compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
            .await?
        {
            return Ok(None);
        }
        spawn_distro_node_drain(
            state.clone(),
            tx.tx_id.clone(),
            tx.current_phase_index,
            target_node_id,
            hostname,
        );
        return Ok(None);
    }

    tx.current_nodes[idx].phase = NodeUpgradePhase::Applying;
    tx.current_nodes[idx].started_at = Some(now);
    tx.updated_at = now;
    if !compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
        .await?
    {
        return Ok(None);
    }
    Ok(Some(directive))
}

/// `POST /v1/nodes/{node_id}/distro/result` — records a host driver result.
pub async fn report_distro_phase_result(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(node_id): AxumPath<NodeId>,
    Json(req): Json<ReportDistroPhaseResultRequest>,
) -> Result<Json<DistroTransaction>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    if caller.role != Role::Node {
        return Err(CtlError::Forbidden(
            "only cluster nodes may report distro phase results".into(),
        ));
    }
    if caller.username != node_id.to_string() {
        return Err(CtlError::Forbidden(
            "node identity mismatch reporting distro phase result".into(),
        ));
    }

    let now = Utc::now();
    for _ in 0..8 {
        let Some((mut tx, rev)) = get_json_with_rev::<DistroTransaction>(
            state.store(),
            ACTIVE_DISTRO_TX_KEY,
        )
        .await?
        else {
            return Err(CtlError::NotFound(
                "active Cluster Distribution transaction".into(),
            ));
        };
        let expected_token =
            format!("{}:p{}", tx.tx_id, tx.current_phase_index);
        if req.phase_token != expected_token {
            return Err(CtlError::Conflict(format!(
                "stale phase_token '{}' (active '{expected_token}')",
                req.phase_token
            )));
        }
        let Some(idx) =
            tx.current_nodes.iter().position(|n| n.node_id == node_id)
        else {
            return Err(CtlError::NotFound(format!(
                "node `{node_id}` not in active phase"
            )));
        };

        let hostname = tx.current_nodes[idx].hostname.clone();
        tx.current_nodes[idx].finished_at = Some(now);
        tx.current_nodes[idx].rolled_back = req.rolled_back;
        tx.current_nodes[idx].error.clone_from(&req.error);

        if req.succeeded {
            tx.current_nodes[idx].phase = NodeUpgradePhase::Completed;
        } else {
            tx.current_nodes[idx].phase = if req.rolled_back {
                NodeUpgradePhase::RolledBack
            } else {
                NodeUpgradePhase::Failed
            };
            tx.state = DistroTransactionState::Paused;
            tx.pause_reason = Some(format!(
                "phase {} failed on {hostname}: {}",
                tx.phases
                    .get(tx.current_phase_index)
                    .map_or("unknown", |p| p.package.as_str()),
                req.error.as_deref().unwrap_or("unknown error")
            ));
        }
        tx.updated_at = now;

        if compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
            .await?
        {
            if req.succeeded && !req.applied_versions.is_empty() {
                persist_node_applied_versions(
                    &state,
                    &node_id,
                    &req.applied_versions,
                    req.reboot_required,
                )
                .await;
            }
            let _ = uncordon_k8s_node(state.kubeconfig(), &hostname).await;
            return Ok(Json(tx));
        }
    }

    Err(CtlError::Conflict(
        "etcd CAS contention recording distro phase result".into(),
    ))
}

async fn persist_node_applied_versions(
    state: &AppState,
    node_id: &NodeId,
    applied: &BTreeMap<String, String>,
    reboot_required: bool,
) {
    let node_key = format!("/ucloud/nodes/{node_id}");
    if let Ok(Some(mut rec)) =
        get_json::<NodeRecord>(state.store(), &node_key).await
    {
        if let Some(v) = applied.get("ucloud-node") {
            rec.capabilities.ucloud_version = Some(v.clone());
        }
        if let Some(v) = applied.get("ucloud-etcd") {
            rec.capabilities.etcd_version = Some(v.clone());
        }
        if let Some(v) = applied.get("k3s") {
            rec.capabilities.k3s_version = Some(v.clone());
        }
        let _ = put_json(state.store(), &node_key, &rec).await;
    }
    let st_key = format!("/ucloud/node-status/{node_id}");
    if let Ok(Some(mut st)) =
        get_json::<ucloud_core::NodeStatusRecord>(state.store(), &st_key).await
    {
        st.reboot_required = reboot_required;
        let _ = put_json(state.store(), &st_key, &st).await;
    }
}

/// Periodic HA-CAS tick advancing K8s singleton phases, checking host timeouts,
/// and advancing or completing finished phases.
pub async fn tick_distro_transaction(state: &AppState) {
    let Ok(Some((mut tx, rev))) = get_json_with_rev::<DistroTransaction>(
        state.store(),
        ACTIVE_DISTRO_TX_KEY,
    )
    .await
    else {
        return;
    };
    if tx.state != DistroTransactionState::Running {
        return;
    }
    let Some(phase) = tx.phases.get(tx.current_phase_index).cloned() else {
        let _ = finish_transaction_cas(state, tx, rev).await;
        return;
    };

    if phase.target_scope == TargetScope::ClusterSingleton {
        tick_k8s_singleton_phase(state, tx, rev, &phase).await;
        return;
    }

    // Host phase: check for node timeouts first.
    let now = Utc::now();
    for node in &mut tx.current_nodes {
        if matches!(
            node.phase,
            NodeUpgradePhase::Draining | NodeUpgradePhase::Applying
        ) {
            if let Some(started) = node.started_at {
                if (now - started).num_seconds() > DISTRO_NODE_TIMEOUT_SECS {
                    let timed_out_host = node.hostname.clone();
                    node.phase = NodeUpgradePhase::Failed;
                    node.finished_at = Some(now);
                    node.error = Some(format!(
                        "timed out after {DISTRO_NODE_TIMEOUT_SECS}s"
                    ));
                    tx.state = DistroTransactionState::Paused;
                    tx.pause_reason = Some(format!(
                        "node {timed_out_host} timed out applying {}",
                        phase.package
                    ));
                    tx.updated_at = now;
                    let _ = compare_and_put_json(
                        state.store(),
                        ACTIVE_DISTRO_TX_KEY,
                        rev,
                        &tx,
                    )
                    .await;
                    let _ =
                        uncordon_k8s_node(state.kubeconfig(), &timed_out_host)
                            .await;
                    return;
                }
            }
        }
    }

    let all_done = tx
        .current_nodes
        .iter()
        .all(|n| n.phase == NodeUpgradePhase::Completed);
    if !all_done {
        return;
    }

    if let Err(err) = advance_after_phase_done_cas(
        state,
        &tx.tx_id,
        tx.current_phase_index,
        &phase,
    )
    .await
    {
        warn!(
            tx_id = %tx.tx_id,
            error = %err,
            "failed advancing transaction after host phase completed"
        );
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct K8sPhaseLock {
    tx_id: String,
    phase: usize,
    holder: String,
    expires_at: DateTime<Utc>,
}

async fn try_acquire_k8s_phase_lock(
    state: &AppState,
    tx_id: &str,
    phase_index: usize,
) -> bool {
    let now = Utc::now();
    let existing =
        get_json_with_rev::<K8sPhaseLock>(state.store(), K8S_PHASE_LOCK_KEY)
            .await
            .ok()
            .flatten();
    let expected_rev = match existing {
        Some((lock, _)) if lock.expires_at > now => return false,
        Some((_, rev)) => rev,
        None => 0,
    };
    let next = K8sPhaseLock {
        tx_id: tx_id.to_string(),
        phase: phase_index,
        holder: state.local_wg_ip().to_string(),
        expires_at: now + chrono::Duration::seconds(600),
    };
    compare_and_put_json(
        state.store(),
        K8S_PHASE_LOCK_KEY,
        expected_rev,
        &next,
    )
    .await
    .unwrap_or(false)
}

async fn tick_k8s_singleton_phase(
    state: &AppState,
    tx: DistroTransaction,
    _rev: i64,
    phase: &PlannedPhase,
) {
    if !try_acquire_k8s_phase_lock(state, &tx.tx_id, tx.current_phase_index)
        .await
    {
        return;
    }

    let res = execute_k8s_singleton_driver(state, phase).await;
    let _ = state.store().delete(K8S_PHASE_LOCK_KEY).await;

    match res {
        Ok(()) => {
            if let Err(err) = advance_after_phase_done_cas(
                state,
                &tx.tx_id,
                tx.current_phase_index,
                phase,
            )
            .await
            {
                warn!(
                    tx_id = %tx.tx_id,
                    error = %err,
                    "failed advancing transaction after K8s phase completed"
                );
            }
        }
        Err(err) => {
            warn!(
                tx_id = %tx.tx_id,
                package = %phase.package,
                error = %err,
                "K8s package driver failed; pausing transaction (no blind CRD \
                 downgrade)"
            );
            let reason = format!(
                "K8s phase {} ({}) failed: {err}",
                phase.package,
                phase.to_version.as_deref().unwrap_or("remove")
            );
            let _ = pause_transaction_cas(
                state,
                &tx.tx_id,
                tx.current_phase_index,
                reason,
            )
            .await;
        }
    }
}

async fn pause_transaction_cas(
    state: &AppState,
    tx_id: &str,
    phase_index: usize,
    reason: String,
) -> Result<(), CtlError> {
    for _ in 0..8 {
        let Some((mut tx, rev)) = get_json_with_rev::<DistroTransaction>(
            state.store(),
            ACTIVE_DISTRO_TX_KEY,
        )
        .await?
        else {
            return Ok(());
        };
        if tx.tx_id != tx_id || tx.current_phase_index != phase_index {
            return Ok(());
        }
        tx.state = DistroTransactionState::Paused;
        tx.pause_reason = Some(reason.clone());
        tx.updated_at = Utc::now();
        if compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
            .await?
        {
            return Ok(());
        }
    }
    Ok(())
}

async fn execute_k8s_singleton_driver(
    state: &AppState,
    phase: &PlannedPhase,
) -> Result<(), String> {
    let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) else {
        // Test/controller-only mode without k3s attached succeeds immediately.
        return Ok(());
    };

    if phase.is_removal {
        return execute_k8s_removal(kc_path, phase).await;
    }

    match phase.driver {
        PackageDriver::K8sManifest => {
            let art = select_noarch_artifact(phase)?;
            let yaml_bytes = ensure_cached_artifact(state, art, false)
                .await
                .map_err(|e| e.to_string())?;
            kubectl_apply_stdin(kc_path, &yaml_bytes).await?;
            if phase.package == "cert-manager" {
                let manifest = state
                    .current_manifest()
                    .await
                    .map_err(|e| e.to_string())?;
                apply_cert_manager_org_ca(kc_path, &manifest.ca_bundle_pem())
                    .await?;
                wait_cert_manager_rollout(kc_path).await?;
            }
            Ok(())
        }
        PackageDriver::HelmChart => {
            let art = select_noarch_artifact(phase)?;
            let tgz_bytes = ensure_cached_artifact(state, art, false)
                .await
                .map_err(|e| e.to_string())?;
            let rec = load_package_record(state, &phase.package)
                .await
                .map_err(|e| e.to_string())?;
            let chart_yaml =
                render_inline_helmchart_yaml(phase, &tgz_bytes, &rec.config)?;
            kubectl_apply_stdin(kc_path, chart_yaml.as_bytes()).await?;
            if phase.package == "longhorn" {
                wait_longhorn_target_version(
                    kc_path,
                    phase.to_version.as_deref().unwrap_or(""),
                )
                .await?;
            }
            Ok(())
        }
        other => Err(format!(
            "unsupported cluster-singleton driver '{other:?}' for {}",
            phase.package
        )),
    }
}

async fn execute_k8s_removal(
    kc_path: &std::path::Path,
    phase: &PlannedPhase,
) -> Result<(), String> {
    let chart = phase.chart_name.as_deref().unwrap_or(&phase.package);
    if phase.driver == PackageDriver::HelmChart {
        let out = Command::new("kubectl")
            .args([
                "--kubeconfig",
                &kc_path.display().to_string(),
                "-n",
                "kube-system",
                "delete",
                "helmchart.helm.cattle.io",
                chart,
                "--ignore-not-found=true",
            ])
            .output()
            .await
            .map_err(|e| format!("kubectl delete helmchart: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
    }
    Ok(())
}

/// Renders a k3s `helm.cattle.io/v1` `HelmChart` CRD embedding the exact
/// SHA-256-verified chart `.tgz` via `chartContent` (zero live upstream repo
/// pull and 100% air-gap safe).
pub fn render_inline_helmchart_yaml(
    phase: &PlannedPhase,
    tgz_bytes: &[u8],
    config_overrides: &BTreeMap<String, serde_json::Value>,
) -> Result<String, String> {
    let chart_name = phase.chart_name.as_deref().unwrap_or(&phase.package);
    let target_ns = phase.k8s_namespace.as_deref().unwrap_or(chart_name);
    let version = phase.to_version.as_deref().unwrap_or("0.0.0");
    validate_k8s_label(chart_name, "chart_name")?;
    validate_k8s_label(target_ns, "targetNamespace")?;
    validate_safe_version_token(version)?;
    let chart_b64 = B64.encode(tgz_bytes);

    let values_yaml = if phase.package == "longhorn" {
        render_longhorn_values(config_overrides)?
    } else if config_overrides.is_empty() {
        String::new()
    } else {
        serde_json::to_string_pretty(config_overrides)
            .map_err(|e| format!("serializing chart config: {e}"))?
    };

    let mut out = format!(
        "apiVersion: helm.cattle.io/v1\n\
         kind: HelmChart\n\
         metadata:\n\
         \x20 name: {chart_name}\n\
         \x20 namespace: kube-system\n\
         spec:\n\
         \x20 chartContent: \"{chart_b64}\"\n\
         \x20 targetNamespace: {target_ns}\n\
         \x20 createNamespace: true\n\
         \x20 version: \"{version}\"\n\
         \x20 failurePolicy: abort\n"
    );
    if !values_yaml.is_empty() {
        out.push_str("  valuesContent: |-\n");
        for line in values_yaml.lines() {
            out.push_str("    ");
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

fn validate_k8s_label(val: &str, field: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 63
        || !val
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!("invalid Kubernetes {field} '{val}'"));
    }
    Ok(())
}

fn validate_safe_version_token(val: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 64
        || !val.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_')
        })
    {
        return Err(format!("invalid chart version '{val}'"));
    }
    Ok(())
}

fn render_longhorn_values(
    overrides: &BTreeMap<String, serde_json::Value>,
) -> Result<String, String> {
    let mut root = serde_json::json!({
        "persistence": {
            "defaultClass": false
        },
        "defaultSettings": {
            "defaultDataPath": LONGHORN_DATA_PATH,
            "deletingConfirmationFlag": false,
            "nodeDrainPolicy": "allow-if-replica-is-stopped"
        },
        "csi": {
            "kubeletRootDir": "/var/lib/kubelet"
        }
    });
    if let Some(map) = root.as_object_mut() {
        for (k, v) in overrides {
            map.insert(k.clone(), v.clone());
        }
    }
    let _ = LONGHORN_NAMESPACE;
    serde_json::to_string_pretty(&root)
        .map_err(|e| format!("serializing Longhorn Helm values: {e}"))
}

async fn wait_longhorn_target_version(
    kc_path: &std::path::Path,
    target_version: &str,
) -> Result<(), String> {
    let wanted = ucloud_distro::parse_version(target_version);
    for _ in 0..90 {
        if let Ok(Some((maj, min, pat))) =
            probe_longhorn_manager_version(kc_path).await
        {
            if wanted
                .as_ref()
                .is_none_or(|w| (maj, min, pat) >= (w.major, w.minor, w.patch))
            {
                return Ok(());
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
    Err(format!(
        "timed out waiting for Longhorn manager to converge to \
         {target_version}"
    ))
}

async fn kubectl_apply_stdin(
    kc_path: &std::path::Path,
    yaml_bytes: &[u8],
) -> Result<(), String> {
    let mut child = Command::new("kubectl")
        .args([
            "--kubeconfig",
            &kc_path.display().to_string(),
            "apply",
            "-f",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawning kubectl apply: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(yaml_bytes)
            .await
            .map_err(|e| format!("writing YAML to kubectl stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("waiting for kubectl apply: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

fn select_noarch_artifact(
    phase: &PlannedPhase,
) -> Result<&ucloud_distro::ArtifactRef, String> {
    phase
        .artifacts
        .get("noarch")
        .or_else(|| phase.artifacts.values().next())
        .ok_or_else(|| {
            format!(
                "phase '{}' missing verified artifact entry",
                phase.package
            )
        })
}

async fn advance_after_phase_done_cas(
    state: &AppState,
    tx_id: &str,
    completed_phase_index: usize,
    finished_phase: &PlannedPhase,
) -> Result<(), CtlError> {
    let mut rec = load_package_record(state, &finished_phase.package).await?;
    if finished_phase.is_removal {
        rec.installed_version = None;
    } else if let Some(ver) = &finished_phase.to_version {
        rec.installed_version = Some(ver.clone());
    }
    save_package_record(state, &rec).await?;

    for _ in 0..8 {
        let Some((mut tx, rev)) = get_json_with_rev::<DistroTransaction>(
            state.store(),
            ACTIVE_DISTRO_TX_KEY,
        )
        .await?
        else {
            return Ok(());
        };
        if tx.tx_id != tx_id
            || tx.current_phase_index != completed_phase_index
            || tx.state != DistroTransactionState::Running
        {
            return Ok(());
        }

        if tx.requires_self_upgrade_first && tx.current_phase_index == 0 {
            if let Err(reason) = resolve_post_self_upgrade_phases(
                state,
                &mut tx,
                finished_phase,
            )
            .await
            {
                tx.state = DistroTransactionState::Paused;
                tx.pause_reason = Some(reason);
                tx.updated_at = Utc::now();
                let _ = compare_and_put_json(
                    state.store(),
                    ACTIVE_DISTRO_TX_KEY,
                    rev,
                    &tx,
                )
                .await?;
                return Ok(());
            }
        }

        let next_idx = tx.current_phase_index + 1;
        if next_idx >= tx.phases.len() {
            return finish_transaction_cas(state, tx, rev).await;
        }

        let next_phase = tx.phases[next_idx].clone();
        if let Err(err) = prewarm_phase_artifacts(state, &next_phase).await {
            tx.state = DistroTransactionState::Paused;
            tx.pause_reason = Some(format!(
                "failed caching artifacts for next phase {}: {err}",
                next_phase.package
            ));
            tx.updated_at = Utc::now();
            let _ = compare_and_put_json(
                state.store(),
                ACTIVE_DISTRO_TX_KEY,
                rev,
                &tx,
            )
            .await?;
            return Ok(());
        }

        tx.current_phase_index = next_idx;
        tx.current_nodes = build_phase_nodes(state, &next_phase).await?;
        tx.updated_at = Utc::now();
        if compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
            .await?
        {
            return Ok(());
        }
    }
    Err(CtlError::Conflict(
        "etcd CAS contention advancing distro transaction".into(),
    ))
}

async fn resolve_post_self_upgrade_phases(
    state: &AppState,
    tx: &mut DistroTransaction,
    finished_phase: &PlannedPhase,
) -> Result<(), String> {
    let (release_opt, merged, _, _) =
        load_active_catalog(state).await.map_err(|e| {
            format!("re-loading distro catalog after self-upgrade: {e}")
        })?;
    let release = release_opt.ok_or_else(|| {
        "distro catalog missing after Phase 0 self-upgrade".to_string()
    })?;
    let mut pkg_state =
        hydrate_cluster_package_state(state).await.map_err(|e| {
            format!("hydrating package state after self-upgrade: {e}")
        })?;
    if let Some(ver) = &finished_phase.to_version {
        pkg_state.installed.insert(
            finished_phase.package.clone(),
            ucloud_distro::InstalledPackageInfo {
                version: ver.clone(),
                held: false,
                source_name: None,
            },
        );
    }
    let mode = if tx.include_os {
        SolveMode::UpgradeIncludeOs
    } else {
        SolveMode::UpgradeAll
    };
    let phased = if tx.force_phased {
        PhasedPolicy::ForceOptIn
    } else {
        PhasedPolicy::Enforce
    };
    let next_plan = solve_plan(&release, &merged, &pkg_state, &mode, phased)
        .map_err(|e| {
        format!("re-solving graph after self-upgrade: {e}")
    })?;
    if next_plan.requires_self_upgrade_first {
        return Err("self-upgrade loop detected: ucloud-node still below \
             min_ucloud_version after Phase 0"
            .into());
    }
    tx.requires_self_upgrade_first = false;
    let base = tx.phases.len();
    for (offset, mut p) in next_plan.phases.into_iter().enumerate() {
        p.phase_index = base + offset;
        tx.phases.push(p);
    }
    Ok(())
}

async fn finish_transaction_cas(
    state: &AppState,
    mut tx: DistroTransaction,
    rev: i64,
) -> Result<(), CtlError> {
    tx.state = DistroTransactionState::Completed;
    tx.updated_at = Utc::now();
    if !compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
        .await?
    {
        return Ok(());
    }
    put_json(state.store(), LAST_DISTRO_TX_KEY, &tx).await?;
    let _ = state.store().delete(ACTIVE_DISTRO_TX_KEY).await;

    let mut keep = BTreeSet::new();
    for phase in &tx.phases {
        if phase.package == "ucloud-node" {
            for art in phase.artifacts.values() {
                keep.insert(art.sha256.clone());
            }
        }
    }
    gc_distro_cache(state, &keep).await;
    info!(tx_id = %tx.tx_id, "Cluster Distribution transaction completed");
    Ok(())
}

async fn prewarm_phase_artifacts(
    state: &AppState,
    phase: &PlannedPhase,
) -> Result<(), CtlError> {
    if phase.is_removal || phase.artifacts.is_empty() {
        return Ok(());
    }
    // Pre-cache artifacts needed for the cluster's active node architectures
    // (or `noarch` for K8s add-ons).
    let nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    let mut needed_arches: BTreeSet<String> = BTreeSet::new();
    if phase.target_scope == TargetScope::ClusterSingleton {
        needed_arches.insert("noarch".into());
    } else {
        for n in &nodes {
            if n.state != NodeState::Revoked {
                let arch = n
                    .capabilities
                    .arch
                    .as_deref()
                    .unwrap_or("amd64")
                    .to_string();
                needed_arches.insert(arch);
            }
        }
        if needed_arches.is_empty() {
            needed_arches.insert("amd64".into());
        }
    }

    for arch in needed_arches {
        if let Some(art) = phase.artifacts.get(&arch) {
            ensure_cached_artifact(state, art, false).await?;
        }
    }
    Ok(())
}

async fn build_phase_nodes(
    state: &AppState,
    phase: &PlannedPhase,
) -> Result<Vec<NodeUpgradeProgress>, CtlError> {
    if phase.target_scope == TargetScope::ClusterSingleton
        || phase.target_scope == TargetScope::Workstation
    {
        return Ok(Vec::new());
    }
    let nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    let now = Utc::now();
    let local_id = state.local_node_id();

    let mut peer_ctrls = Vec::new();
    let mut local_ctrl = Vec::new();
    let mut workers = Vec::new();

    for n in nodes {
        if effective_node_state(&n, now, local_id) == NodeState::Revoked {
            continue;
        }
        match n.role {
            NodeRole::Controller => {
                if local_id == Some(&n.node_id) {
                    local_ctrl.push(n);
                } else {
                    peer_ctrls.push(n);
                }
            }
            NodeRole::Worker => {
                if phase.target_scope != TargetScope::ControllersOnly {
                    workers.push(n);
                }
            }
        }
    }

    peer_ctrls.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    workers.sort_by(|a, b| a.hostname.cmp(&b.hostname));

    let ordered = peer_ctrls
        .into_iter()
        .chain(local_ctrl)
        .chain(workers)
        .map(|n| NodeUpgradeProgress {
            node_id: n.node_id,
            hostname: n.hostname,
            role: n.role,
            phase: NodeUpgradePhase::Pending,
            started_at: None,
            finished_at: None,
            error: None,
            rolled_back: false,
        })
        .collect();
    Ok(ordered)
}

async fn can_dispatch_node(
    state: &AppState,
    tx: &DistroTransaction,
    phase: &PlannedPhase,
    idx: usize,
    now: DateTime<Utc>,
) -> Result<bool, CtlError> {
    let target = &tx.current_nodes[idx];
    let in_flight: usize = tx
        .current_nodes
        .iter()
        .filter(|n| {
            matches!(
                n.phase,
                NodeUpgradePhase::Draining | NodeUpgradePhase::Applying
            )
        })
        .count();

    if target.role == NodeRole::Controller {
        // Strict serial controllers-first + HA quorum gate.
        if in_flight > 0 {
            return Ok(false);
        }
        let prior_ctrl_pending = tx.current_nodes[..idx].iter().any(|n| {
            n.role == NodeRole::Controller
                && n.phase != NodeUpgradePhase::Completed
        });
        if prior_ctrl_pending {
            return Ok(false);
        }
        if phase.quorum_gate {
            let manifest = state.current_manifest().await?;
            if manifest.authoritative.governance.ha_mode == HaMode::Ha {
                let local_id = state.local_node_id();
                let nodes: Vec<NodeRecord> =
                    list_json(state.store(), "/ucloud/nodes/").await?;
                let active_ctrls: Vec<&NodeRecord> = nodes
                    .iter()
                    .filter(|n| {
                        n.role == NodeRole::Controller
                            && effective_node_state(n, now, local_id)
                                != NodeState::Revoked
                    })
                    .collect();
                let ready_ctrls = active_ctrls
                    .iter()
                    .filter(|n| {
                        effective_node_state(n, now, local_id)
                            == NodeState::Ready
                    })
                    .count();
                let quorum = (active_ctrls.len() / 2) + 1;
                if ready_ctrls < active_ctrls.len()
                    || ready_ctrls.saturating_sub(1) < quorum
                {
                    return Ok(false);
                }
            }
        }
        return Ok(true);
    }

    // Workers wait until every controller has completed this phase.
    let any_ctrl_incomplete = tx.current_nodes.iter().any(|n| {
        n.role == NodeRole::Controller
            && n.phase != NodeUpgradePhase::Completed
    });
    if any_ctrl_incomplete {
        return Ok(false);
    }
    let max_conc =
        usize::from(state.config().maintenance.max_concurrent_nodes.max(1));
    Ok(in_flight < max_conc)
}

fn spawn_distro_node_drain(
    state: AppState,
    tx_id: String,
    phase_index: usize,
    node_id: NodeId,
    hostname: String,
) {
    tokio::spawn(async move {
        let drain_res = match cordon_k8s_node(state.kubeconfig(), &hostname)
            .await
        {
            Ok(()) => {
                drain_k8s_node(state.kubeconfig(), &hostname, false, 120).await
            }
            Err(err) => Err(format!("kubectl cordon failed: {err}")),
        };

        for _ in 0..8 {
            let Ok(Some((mut tx, rev))) =
                get_json_with_rev::<DistroTransaction>(
                    state.store(),
                    ACTIVE_DISTRO_TX_KEY,
                )
                .await
            else {
                return;
            };
            if tx.tx_id != tx_id || tx.current_phase_index != phase_index {
                return;
            }
            let Some(idx) =
                tx.current_nodes.iter().position(|n| n.node_id == node_id)
            else {
                return;
            };
            if tx.current_nodes[idx].phase != NodeUpgradePhase::Draining {
                return;
            }

            let now = Utc::now();
            match &drain_res {
                Ok(()) => {
                    tx.current_nodes[idx].phase = NodeUpgradePhase::Applying;
                }
                Err(err) => {
                    let _ =
                        uncordon_k8s_node(state.kubeconfig(), &hostname).await;
                    tx.current_nodes[idx].phase = NodeUpgradePhase::Failed;
                    tx.current_nodes[idx].finished_at = Some(now);
                    tx.current_nodes[idx].error = Some(err.clone());
                    tx.state = DistroTransactionState::Paused;
                    tx.pause_reason =
                        Some(format!("drain failed on {hostname}: {err}"));
                }
            }
            tx.updated_at = now;
            if compare_and_put_json(
                state.store(),
                ACTIVE_DISTRO_TX_KEY,
                rev,
                &tx,
            )
            .await
            .unwrap_or(false)
            {
                return;
            }
        }
    });
}
