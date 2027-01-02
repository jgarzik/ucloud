//! Durable HA-CAS Cluster Distribution transaction engine and Kubernetes
//! package drivers (`K8sManifestDriver`, `HelmChartDriver`).

use std::cmp::Ordering;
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
    SkippedNode,
};
use ucloud_core::{
    authorize, Action, HaMode, NodeId, NodeRecord, NodeRole, NodeState, Role,
};
use ucloud_distro::{
    compare_versions, DrainPolicy, PackageDriver, PhasedPolicy, PlannedPhase,
    SolveMode, TargetScope,
};
use uuid::Uuid;

use crate::catch_up::{
    awaiting_catch_up, catch_up_artifact_digests, forget_catch_up,
    record_catch_ups, start_next_catch_up,
};
use crate::distro::{
    deep_merge_json, ensure_cached_artifact, gc_distro_cache,
    load_active_catalog, load_package_record, reported_host_version,
    save_package_record,
};
use crate::k8s::{
    apply_cert_manager_org_ca, cordon_k8s_node, drain_k8s_node,
    uncordon_k8s_node, wait_cert_manager_rollout,
};
use crate::liveness::silent_node_ids;
use crate::maintenance::list_reboot_locks;
use crate::planning::{plan_for_fleet, PlanRequest};
use crate::server::{
    authenticate_caller, effective_node_state, PeerClientCert,
};
use crate::state::AppState;
use crate::storage::{
    is_longhorn_enabled_for_fleet, longhorn_default_values_json,
    longhorn_helm_job_active, longhorn_manager_rollout_converged,
    probe_longhorn_manager_version, probe_longhorn_ready,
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
const UNFINISHED_INSTALLS_PREFIX: &str = "/ucloud/distro/unfinished-installs/";
const DISTRO_NODE_TIMEOUT_SECS: i64 = 600;

/// An install that a node was told to start and has not reported finishing.
///
/// Nodes report the version in their package database. A rollback that
/// restores only the old binaries leaves that version wrong, so an unfinished
/// install must run again whatever the node reports.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct UnfinishedInstall {
    node_id: String,
    package: String,
}

impl UnfinishedInstall {
    fn key(node_id: &str, package: &str) -> String {
        format!("{UNFINISHED_INSTALLS_PREFIX}{node_id}/{package}")
    }

    async fn record(
        state: &AppState,
        node_id: &str,
        phase: &PlannedPhase,
    ) -> Result<(), CtlError> {
        // A reboot installs nothing, so there is no version to distrust.
        if phase.to_version.is_none() {
            return Ok(());
        }
        let install = Self {
            node_id: node_id.to_string(),
            package: phase.package.clone(),
        };
        let key = Self::key(node_id, &phase.package);
        put_json(state.store(), &key, &install).await
    }
}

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
    let now = Utc::now();
    if now >= release.valid_until {
        return Err(CtlError::BadRequest(format!(
            "cached Cluster Distribution release '{}' expired at {}; run \
             `clu sudo clu update` to refresh before upgrading",
            release.release_id,
            release.valid_until.to_rfc3339()
        )));
    }
    let phased = if force_phased {
        PhasedPolicy::ForceOptIn
    } else {
        PhasedPolicy::Enforce
    };
    let request = PlanRequest {
        release: &release,
        packages: &merged,
        mode: &mode,
        phased,
        just_finished: None,
    };
    let planned = plan_for_fleet(state, &request).await?;
    let skipped_nodes: Vec<SkippedNode> = planned.skips(0).collect();
    let plan = planned.plan;

    if plan.deferred_by_phased_rollout {
        return Err(CtlError::Conflict(format!(
            "release '{}' is rolling out gradually ({}% phased; this cluster \
             is in bucket {}). Wait for full rollout or pass --force-phased.",
            plan.release_id, plan.phased_percent, plan.phased_bucket
        )));
    }

    let mut tx = DistroTransaction {
        tx_id: format!("tx_{}", Uuid::now_v7()),
        release_id: plan.release_id,
        state: DistroTransactionState::Running,
        created_by: created_by.to_string(),
        created_at: now,
        updated_at: now,
        current_phase_index: 0,
        phases: plan.phases,
        current_nodes: Vec::new(),
        skipped_nodes,
        catch_up_node: None,
        pause_reason: None,
        drain_override,
        include_os,
        force_phased,
        requires_self_upgrade_first: plan.requires_self_upgrade_first,
        solve_mode: Some(mode),
    };
    let Some(first_phase) = tx.phases.first().cloned() else {
        tx.state = DistroTransactionState::Completed;
        tx.skipped_nodes.clear();
        put_json(state.store(), LAST_DISTRO_TX_KEY, &tx).await?;
        return Ok(tx);
    };
    tx.current_nodes = phase_nodes_for_tx(state, &tx, &first_phase).await?;

    if !create_json_if_absent(state.store(), ACTIVE_DISTRO_TX_KEY, &tx).await?
    {
        return Err(CtlError::Conflict(
            "concurrent Cluster Distribution transaction started".into(),
        ));
    }
    spawn_background_prewarm(state.clone(), first_phase);
    info!(
        tx_id = %tx.tx_id,
        phases = tx.phases.len(),
        by = created_by,
        "started Cluster Distribution transaction"
    );
    Ok(tx)
}

pub(crate) fn spawn_background_prewarm(state: AppState, phase: PlannedPhase) {
    // Pre-warm phase 0 artifacts asynchronously so POST /v1/distro/upgrade
    // never exceeds the CLI's 30s request timeout on slow links.
    tokio::spawn(async move {
        if let Err(err) = prewarm_phase_artifacts(&state, &phase).await {
            warn!(
                package = %phase.package,
                error = %err,
                "background prewarm of phase 0 artifacts failed; nodes will \
                 retry on-demand"
            );
        }
    });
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
    let waiting_for = match &active {
        Some(tx) => reason_for_waiting(&state, tx).await?,
        None => None,
    };
    Ok(Json(DistroTransactionStatusResponse {
        active,
        waiting_for,
        last,
        awaiting_catch_up: awaiting_catch_up(&state).await?,
    }))
}

/// Explains why no node is upgrading, when that is down to storage.
async fn reason_for_waiting(
    state: &AppState,
    tx: &DistroTransaction,
) -> Result<Option<String>, CtlError> {
    let phase = tx.phases.get(tx.current_phase_index);
    let idle = tx.current_nodes.iter().all(|n| {
        matches!(
            n.phase,
            NodeUpgradePhase::Pending | NodeUpgradePhase::Completed
        )
    });
    if tx.state != DistroTransactionState::Running
        || !idle
        || phase.is_none_or(|p| p.package != "k3s")
    {
        return Ok(None);
    }
    let fleet = state.load_merged_nodes().await?;
    let problem = storage_not_ready_for_drain(state, &fleet).await;
    Ok(problem.map(|why| {
        format!(
            "{why}; upgrading now could take volumes offline. Check `sudo \
             k3s kubectl -n longhorn-system get pods` on a controller"
        )
    }))
}

/// Draining a node while Longhorn managers roll or volumes are degraded could
/// take volumes offline. Returns what is not ready yet, if anything.
async fn storage_not_ready_for_drain(
    state: &AppState,
    fleet: &[NodeRecord],
) -> Option<&'static str> {
    let kc_path = state.kubeconfig().filter(|p| p.exists())?;
    if !is_longhorn_enabled_for_fleet(state, fleet) {
        return None;
    }
    if longhorn_helm_job_active(kc_path).await {
        return Some("Longhorn is still being installed");
    }
    if !longhorn_manager_rollout_converged(state, kc_path).await {
        return Some("Longhorn is not running on every online node");
    }
    if !probe_longhorn_ready(Some(kc_path)).await {
        return Some("the Longhorn storage driver is not ready");
    }
    None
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
            NodeUpgradePhase::Failed
                | NodeUpgradePhase::RolledBack
                | NodeUpgradePhase::Draining
                | NodeUpgradePhase::Applying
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
        if abort_tx(&state, tx.clone(), rev).await? {
            tx.state = DistroTransactionState::Aborted;
            return Ok(Json(tx));
        }
    }
    Err(CtlError::Conflict(
        "the upgrade kept changing while aborting; try again".into(),
    ))
}

/// Ends `tx` without finishing it. Returns `false` if it changed meanwhile.
async fn abort_tx(
    state: &AppState,
    mut tx: DistroTransaction,
    rev: i64,
) -> Result<bool, CtlError> {
    tx.state = DistroTransactionState::Aborted;
    tx.updated_at = Utc::now();
    if !compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
        .await?
    {
        return Ok(false);
    }
    archive_and_clear_aborted_tx(state, &tx).await?;
    Ok(true)
}

/// Cleans up after an abort. An aborted catch-up is not tried again, so a
/// worker that cannot upgrade never blocks the cluster in a loop.
async fn archive_and_clear_aborted_tx(
    state: &AppState,
    tx: &DistroTransaction,
) -> Result<(), CtlError> {
    if let Some(node_id) = &tx.catch_up_node {
        forget_catch_up(state, node_id).await?;
    }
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
    put_json(state.store(), LAST_DISTRO_TX_KEY, tx).await?;
    release_k8s_phase_lock(state, &tx.tx_id).await?;
    clear_active_tx(state, &tx.tx_id).await?;
    gc_distro_cache(state, &catch_up_artifact_digests(state).await?).await;
    Ok(())
}

/// Removes the active transaction only while it is still `tx_id`. Every
/// controller runs this cleanup, and a slow one must not delete an upgrade
/// that started after another controller had already cleaned up.
async fn clear_active_tx(
    state: &AppState,
    tx_id: &str,
) -> Result<(), CtlError> {
    if let Some((active, rev)) = get_json_with_rev::<DistroTransaction>(
        state.store(),
        ACTIVE_DISTRO_TX_KEY,
    )
    .await?
    {
        if active.tx_id == tx_id {
            state
                .store()
                .compare_and_delete(ACTIVE_DISTRO_TX_KEY, rev)
                .await?;
        }
    }
    Ok(())
}

async fn release_k8s_phase_lock(
    state: &AppState,
    tx_id: &str,
) -> Result<(), CtlError> {
    if let Some((lock, rev)) =
        get_json_with_rev::<K8sPhaseLock>(state.store(), K8S_PHASE_LOCK_KEY)
            .await?
    {
        if lock.tx_id == tx_id {
            state
                .store()
                .compare_and_delete(K8S_PHASE_LOCK_KEY, rev)
                .await?;
        }
    }
    Ok(())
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
        NodeUpgradePhase::Applying => {
            UnfinishedInstall::record(state, node_id, &phase).await?;
            return Ok(Some(directive));
        }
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
    UnfinishedInstall::record(state, node_id, &phase).await?;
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
    for package in applied.keys() {
        let key = UnfinishedInstall::key(node_id.as_str(), package);
        if let Err(err) = state.store().delete(&key).await {
            warn!(error = %err, "failed clearing a finished install");
        }
    }

    let node_key = format!("/ucloud/nodes/{node_id}");
    for _ in 0..8 {
        let Ok(Some((mut rec, rev))) =
            get_json_with_rev::<NodeRecord>(state.store(), &node_key).await
        else {
            break;
        };
        if rec.state == NodeState::Revoked {
            break;
        }
        if let Some(v) = applied.get("ucloud-node") {
            rec.capabilities.ucloud_version = Some(v.clone());
        }
        if let Some(v) = applied.get("ucloud-etcd") {
            rec.capabilities.etcd_version = Some(v.clone());
        }
        if let Some(v) = applied.get("k3s") {
            rec.capabilities.k3s_version = Some(v.clone());
        }
        if compare_and_put_json(state.store(), &node_key, rev, &rec)
            .await
            .unwrap_or(false)
        {
            break;
        }
    }

    let st_key = format!("/ucloud/node-status/{node_id}");
    for _ in 0..8 {
        let Ok(Some((mut st, rev))) = get_json_with_rev::<
            ucloud_core::NodeStatusRecord,
        >(state.store(), &st_key)
        .await
        else {
            break;
        };
        if let Some(v) = applied.get("ucloud-node") {
            st.capabilities.ucloud_version = Some(v.clone());
        }
        if let Some(v) = applied.get("ucloud-etcd") {
            st.capabilities.etcd_version = Some(v.clone());
        }
        if let Some(v) = applied.get("k3s") {
            st.capabilities.k3s_version = Some(v.clone());
        }
        st.reboot_required = reboot_required;
        if compare_and_put_json(state.store(), &st_key, rev, &st)
            .await
            .unwrap_or(false)
        {
            break;
        }
    }
}

/// Periodic HA-CAS tick advancing K8s singleton phases, checking host timeouts,
/// and advancing or completing finished phases.
pub async fn tick_distro_transaction(state: &AppState) {
    tick_distro_transaction_at(state, Utc::now()).await;
}

async fn tick_distro_transaction_at(state: &AppState, now: DateTime<Utc>) {
    let Ok(active) = get_json_with_rev::<DistroTransaction>(
        state.store(),
        ACTIVE_DISTRO_TX_KEY,
    )
    .await
    else {
        return;
    };
    let Some((mut tx, rev)) = active else {
        if let Err(err) = start_next_catch_up(state, now).await {
            warn!(error = %err, "failed checking for returning workers");
        }
        return;
    };
    if tx.state != DistroTransactionState::Running {
        if let Err(err) = tidy_stopped_tx(state, tx, rev).await {
            warn!(error = %err, "failed cleaning up a stopped upgrade");
        }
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
        if let Err(err) = settle_silent_nodes(state, tx, rev, now).await {
            warn!(error = %err, "failed checking for offline nodes");
        }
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

/// Clears away a transaction that is no longer running, unless an admin has to
/// decide what happens to it.
async fn tidy_stopped_tx(
    state: &AppState,
    tx: DistroTransaction,
    rev: i64,
) -> Result<(), CtlError> {
    match tx.state {
        DistroTransactionState::Completed => {
            archive_and_clear_completed_tx(state, &tx).await
        }
        DistroTransactionState::Aborted => {
            archive_and_clear_aborted_tx(state, &tx).await
        }
        // No admin is watching a catch-up, so a failed one must not sit there
        // blocking upgrades and maintenance for the whole cluster.
        DistroTransactionState::Paused if tx.catch_up_node.is_some() => {
            warn!(
                tx_id = %tx.tx_id,
                reason = tx.pause_reason.as_deref().unwrap_or("unknown"),
                "upgrade of a returning worker failed; giving up"
            );
            abort_tx(state, tx, rev).await.map(|_| ())
        }
        DistroTransactionState::Paused | DistroTransactionState::Running => {
            Ok(())
        }
    }
}

/// Stops an upgrade from waiting forever on nodes that are offline or have
/// been revoked. Revoked nodes simply drop out.
///
/// Workers are skipped once they are all that is left. Controllers are not:
/// every controller must run the same version before workers move, so a missing
/// one pauses the upgrade and tells the admin why.
async fn settle_silent_nodes(
    state: &AppState,
    mut tx: DistroTransaction,
    rev: i64,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let fleet = state.load_merged_nodes().await?;
    let nodes_before = tx.current_nodes.len();
    tx.current_nodes.retain(|n| {
        fleet
            .iter()
            .any(|f| f.node_id == n.node_id && f.state != NodeState::Revoked)
    });
    if tx.current_nodes.len() < nodes_before {
        tx.updated_at = now;
        compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
            .await?;
        return Ok(());
    }

    let silent = silent_node_ids(state, &fleet, now);
    let (waiting, settled): (Vec<_>, Vec<_>) = tx
        .current_nodes
        .iter()
        .cloned()
        .partition(|n| n.phase != NodeUpgradePhase::Completed);
    if silent.is_empty()
        || waiting.iter().any(|n| n.phase != NodeUpgradePhase::Pending)
    {
        return Ok(());
    }

    if waiting.iter().any(|n| n.role == NodeRole::Controller) {
        let Some(missing) = fleet.iter().find(|n| {
            n.role == NodeRole::Controller && silent.contains(&n.node_id)
        }) else {
            return Ok(());
        };
        tx.state = DistroTransactionState::Paused;
        tx.pause_reason = Some(format!(
            "controller `{}` is offline; bring it back and run `clu sudo clu \
             upgrade retry`, or stop with `clu sudo clu upgrade abort`",
            missing.hostname
        ));
    } else if waiting.iter().all(|n| silent.contains(&n.node_id)) {
        let from_phase_index = tx.current_phase_index;
        tx.current_nodes = settled;
        for node in waiting {
            warn!(
                tx_id = %tx.tx_id,
                node = %node.hostname,
                "upgrade is skipping an offline worker"
            );
            tx.skipped_nodes.push(SkippedNode {
                node_id: node.node_id,
                hostname: node.hostname,
                from_phase_index,
            });
        }
    } else {
        return Ok(());
    }

    tx.updated_at = now;
    compare_and_put_json(state.store(), ACTIVE_DISTRO_TX_KEY, rev, &tx)
        .await?;
    Ok(())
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
        return execute_k8s_removal(state, kc_path, phase).await;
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
                    state,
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
    state: &AppState,
    kc_path: &std::path::Path,
    phase: &PlannedPhase,
) -> Result<(), String> {
    if phase.package == "longhorn" {
        let rec = load_package_record(state, "longhorn")
            .await
            .map_err(|e| e.to_string())?;
        let confirmed = rec
            .config
            .get("defaultSettings")
            .and_then(|v| v.get("deletingConfirmationFlag"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if !confirmed {
            return Err("refusing to uninstall Longhorn while \
                 defaultSettings.deletingConfirmationFlag is false (removing \
                 Longhorn deletes cluster volumes); set \
                 `clu pkg config longhorn --set \
                 defaultSettings.deletingConfirmationFlag=true` first"
                .into());
        }
    }
    let chart = phase.chart_name.as_deref().unwrap_or(&phase.package);
    if phase.driver == PackageDriver::HelmChart {
        let mut cmd = Command::new("kubectl");
        cmd.kill_on_drop(true).args([
            "--kubeconfig",
            &kc_path.display().to_string(),
            "--request-timeout=30s",
            "-n",
            "kube-system",
            "delete",
            "helmchart.helm.cattle.io",
            chart,
            "--ignore-not-found=true",
            "--timeout=60s",
        ]);
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(90),
            cmd.output(),
        )
        .await
        .map_err(|_| {
            format!("timed out deleting HelmChart '{chart}' after 90s")
        })?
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
    let mut root = longhorn_default_values_json();
    let overlay = serde_json::to_value(overrides)
        .map_err(|e| format!("serializing Longhorn overrides: {e}"))?;
    deep_merge_json(&mut root, &overlay);
    serde_json::to_string_pretty(&root)
        .map_err(|e| format!("serializing Longhorn Helm values: {e}"))
}

async fn wait_longhorn_target_version(
    state: &AppState,
    kc_path: &std::path::Path,
    target_version: &str,
) -> Result<(), String> {
    let wanted = ucloud_distro::parse_version(target_version);
    for _ in 0..90 {
        if let Ok(Some((maj, min, pat))) =
            probe_longhorn_manager_version(kc_path).await
        {
            let version_ok = wanted.as_ref().is_none_or(|w| {
                (maj, min, pat) >= (w.major, w.minor, w.patch)
            });
            if version_ok
                && !longhorn_helm_job_active(kc_path).await
                && longhorn_manager_rollout_converged(state, kc_path).await
                && probe_longhorn_ready(Some(kc_path)).await
            {
                return Ok(());
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
    Err(format!(
        "timed out waiting for Longhorn manager, rollout, and storage pods \
         to converge to {target_version}"
    ))
}

async fn kubectl_apply_stdin(
    kc_path: &std::path::Path,
    yaml_bytes: &[u8],
) -> Result<(), String> {
    let mut cmd = Command::new("kubectl");
    cmd.kill_on_drop(true)
        .args([
            "--kubeconfig",
            &kc_path.display().to_string(),
            "--request-timeout=30s",
            "apply",
            "-f",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawning kubectl apply: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(yaml_bytes)
            .await
            .map_err(|e| format!("writing YAML to kubectl stdin: {e}"))?;
    }
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| "timed out waiting for kubectl apply after 60s".to_string())?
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
        tx.current_nodes = phase_nodes_for_tx(state, &tx, &next_phase).await?;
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
    if Utc::now() >= release.valid_until {
        return Err(format!(
            "cached Cluster Distribution release '{}' expired at {}; run \
             `clu sudo clu update` and then `clu upgrade retry`",
            release.release_id,
            release.valid_until.to_rfc3339()
        ));
    }
    let mode = tx.solve_mode.clone().unwrap_or(if tx.include_os {
        SolveMode::UpgradeIncludeOs
    } else {
        SolveMode::UpgradeAll
    });
    let phased = if tx.force_phased {
        PhasedPolicy::ForceOptIn
    } else {
        PhasedPolicy::Enforce
    };
    let request = PlanRequest {
        release: &release,
        packages: &merged,
        mode: &mode,
        phased,
        just_finished: Some(finished_phase),
    };
    let planned = plan_for_fleet(state, &request)
        .await
        .map_err(|e| format!("re-solving graph after self-upgrade: {e}"))?;
    if planned.plan.requires_self_upgrade_first {
        return Err("self-upgrade loop detected: ucloud-node still below \
             min_ucloud_version after Phase 0"
            .into());
    }
    tx.requires_self_upgrade_first = false;
    let base = tx.phases.len();
    for skip in planned.skips(base) {
        if !tx.skipped_nodes.iter().any(|s| s.node_id == skip.node_id) {
            tx.skipped_nodes.push(skip);
        }
    }
    for (offset, mut p) in planned.plan.phases.into_iter().enumerate() {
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
    archive_and_clear_completed_tx(state, &tx).await
}

async fn archive_and_clear_completed_tx(
    state: &AppState,
    tx: &DistroTransaction,
) -> Result<(), CtlError> {
    record_catch_ups(state, tx).await?;
    put_json(state.store(), LAST_DISTRO_TX_KEY, tx).await?;
    clear_active_tx(state, &tx.tx_id).await?;

    let mut keep = catch_up_artifact_digests(state).await?;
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
    let nodes = state.load_merged_nodes().await?;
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

/// Nodes that take part in `phase` of `tx`.
pub(crate) async fn phase_nodes_for_tx(
    state: &AppState,
    tx: &DistroTransaction,
    phase: &PlannedPhase,
) -> Result<Vec<NodeUpgradeProgress>, CtlError> {
    let mut nodes = build_phase_nodes(state, phase).await?;
    nodes.retain(|n| {
        let skipped = tx.skipped_nodes.iter().any(|s| s.node_id == n.node_id);
        let in_scope =
            tx.catch_up_node.as_ref().is_none_or(|id| id == &n.node_id);
        in_scope && !skipped
    });
    Ok(nodes)
}

/// Nodes already running the target version have nothing to do, so a repeated
/// upgrade never reinstalls packages on, or drains, a healthy node.
fn initial_node_phase(
    node: &NodeRecord,
    phase: &PlannedPhase,
    unfinished: &[UnfinishedInstall],
) -> NodeUpgradePhase {
    let must_repeat = unfinished.iter().any(|i| {
        i.node_id == node.node_id.as_str() && i.package == phase.package
    });
    let up_to_date = reported_host_version(node, &phase.package)
        .zip(phase.to_version.as_deref())
        .is_some_and(|(running, target)| {
            compare_versions(running, target) != Ordering::Less
        });
    if up_to_date && !must_repeat {
        NodeUpgradePhase::Completed
    } else {
        NodeUpgradePhase::Pending
    }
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
    let nodes = state.load_merged_nodes().await?;
    let now = Utc::now();
    let local_id = state.local_node_id();
    let unfinished: Vec<UnfinishedInstall> =
        list_json(state.store(), UNFINISHED_INSTALLS_PREFIX).await?;
    let reboot_only = phase.driver == PackageDriver::NodeReboot;

    let mut peer_ctrls = Vec::new();
    let mut local_ctrl = Vec::new();
    let mut workers = Vec::new();

    for n in nodes {
        if effective_node_state(&n, now, local_id) == NodeState::Revoked {
            continue;
        }
        let never_joined = n.wireguard_pubkey.is_empty();
        if never_joined || (reboot_only && !n.reboot_required) {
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
            phase: initial_node_phase(&n, phase, &unfinished),
            node_id: n.node_id,
            hostname: n.hostname,
            role: n.role,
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
    let tx_in_flight: usize = tx
        .current_nodes
        .iter()
        .filter(|n| {
            matches!(
                n.phase,
                NodeUpgradePhase::Draining | NodeUpgradePhase::Applying
            )
        })
        .count();
    let reboot_locks = list_reboot_locks(state).await?;
    let total_in_flight = tx_in_flight.saturating_add(reboot_locks.len());
    let merged_nodes = state.load_merged_nodes().await?;

    if phase.package == "k3s"
        && storage_not_ready_for_drain(state, &merged_nodes)
            .await
            .is_some()
    {
        return Ok(false);
    }

    if target.role == NodeRole::Controller {
        // Strict serial controllers-first + HA quorum gate (including any
        // active maintenance reboot locks).
        if total_in_flight > 0 {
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
                let active_ctrls: Vec<&NodeRecord> = merged_nodes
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
    Ok(total_in_flight < max_conc)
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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use ucloud_bundle::init_organization;
    use ucloud_core::{
        ClusterConfig, NodeCapabilities, NodeStatusRecord, RebootLockRecord,
        RebootPhase,
    };

    use crate::maintenance::{evaluate_reboot_for_heartbeat, lock_key};
    use crate::store::MemoryStore;

    use super::*;

    async fn seeded_ha_state() -> (AppState, NodeRecord, NodeRecord, NodeRecord)
    {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let mut init =
            init_organization(&cfg, Some("test-passphrase")).unwrap();
        let root_kp = init
            .recovery_kit
            .unseal_with_passphrase("test-passphrase")
            .unwrap();
        let root_ca = init
            .bootstrap_bundle
            .manifest
            .authoritative
            .root_ca_cert_pem
            .clone();
        let mut next_auth =
            init.bootstrap_bundle.manifest.authoritative.clone();
        next_auth.revision += 1;
        next_auth.governance.ha_mode = HaMode::Ha;
        init.bootstrap_bundle.manifest = init
            .bootstrap_bundle
            .manifest
            .update_authoritative(next_auth, &[(&root_kp, root_ca.as_str())])
            .unwrap();

        let store = Arc::new(MemoryStore::default());
        let state =
            AppState::seed_from_bundle(store, &init.bootstrap_bundle, None)
                .await
                .unwrap();
        let node0: NodeRecord = get_json(
            state.store(),
            &format!("/ucloud/nodes/{}", init.bootstrap_bundle.node0_id),
        )
        .await
        .unwrap()
        .unwrap();

        let now = Utc::now();
        let stale_join = now - chrono::Duration::hours(2);
        let mut peers = Vec::new();
        for (i, host) in [(2u8, "ctrl-2"), (3u8, "ctrl-3")] {
            let mut rec = NodeRecord {
                node_id: NodeId::new(),
                cluster_id: state.cluster0_id().clone(),
                hostname: host.into(),
                role: NodeRole::Controller,
                state: NodeState::Ready,
                site: ucloud_core::default_node_site(),
                site_settled: false,
                wireguard_ip: Ipv4Addr::new(10, 90, 0, i),
                wireguard_pubkey: format!("pk-{host}"),
                endpoint: None,
                capabilities: NodeCapabilities::default(),
                enrolled_at: stale_join,
                // Aged join-time last_seen in /ucloud/nodes/ (> 25s old).
                last_seen: stale_join,
                boot_id: Some(format!("boot-{host}")),
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
                cordoned: false,
                reboot_requested_at: None,
                reboot_force: false,
            };
            put_json(
                state.store(),
                &format!("/ucloud/nodes/{}", rec.node_id),
                &rec,
            )
            .await
            .unwrap();
            // Fresh heartbeat telemetry lives only in /ucloud/node-status/.
            let st = NodeStatusRecord {
                node_id: rec.node_id.clone(),
                capabilities: NodeCapabilities {
                    ucloud_version: Some("0.2.2".into()),
                    etcd_version: Some("v3.5.37".into()),
                    k3s_version: Some("v1.37.4+k3s1".into()),
                    ..Default::default()
                },
                k3s_ready: true,
                last_seen: now,
                boot_id: rec.boot_id.clone(),
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            };
            put_json(
                state.store(),
                &format!("/ucloud/node-status/{}", rec.node_id),
                &st,
            )
            .await
            .unwrap();
            rec.last_seen = now;
            peers.push(rec);
        }
        (state, node0, peers.remove(0), peers.remove(0))
    }

    fn dummy_phase(
        pkg: &str,
        driver: PackageDriver,
        quorum_gate: bool,
    ) -> PlannedPhase {
        PlannedPhase {
            phase_index: 0,
            package: pkg.into(),
            from_version: Some("0.2.2".into()),
            to_version: Some("0.3.0".into()),
            is_removal: false,
            driver,
            target_scope: TargetScope::ControllersFirstThenWorkers,
            drain_policy: DrainPolicy::Never,
            quorum_gate,
            triggers_reboot: false,
            artifacts: BTreeMap::new(),
            os_spec: None,
            chart_name: None,
            k8s_namespace: None,
            reason: "test".into(),
        }
    }

    fn running_tx(
        tx_id: &str,
        phases: Vec<PlannedPhase>,
        current_nodes: Vec<NodeUpgradeProgress>,
    ) -> DistroTransaction {
        let now = Utc::now();
        DistroTransaction {
            tx_id: tx_id.into(),
            release_id: "2026.12.31-1".into(),
            state: DistroTransactionState::Running,
            created_by: "alice".into(),
            created_at: now,
            updated_at: now,
            current_phase_index: 0,
            phases,
            current_nodes,
            skipped_nodes: Vec::new(),
            catch_up_node: None,
            pause_reason: None,
            drain_override: None,
            include_os: false,
            force_phased: true,
            requires_self_upgrade_first: false,
            solve_mode: Some(SolveMode::UpgradeAll),
        }
    }

    /// Adds an enrolled worker last heard from at `last_seen`.
    async fn add_worker(
        state: &AppState,
        hostname: &str,
        ip: u8,
        last_seen: DateTime<Utc>,
    ) -> NodeId {
        let node_id = NodeId::new();
        let rec = NodeRecord {
            node_id: node_id.clone(),
            cluster_id: state.cluster0_id().clone(),
            hostname: hostname.into(),
            role: NodeRole::Worker,
            state: NodeState::Ready,
            site: ucloud_core::default_node_site(),
            site_settled: false,
            wireguard_ip: Ipv4Addr::new(10, 90, 0, ip),
            wireguard_pubkey: format!("pk-{hostname}"),
            endpoint: None,
            capabilities: NodeCapabilities::default(),
            enrolled_at: last_seen,
            last_seen,
            boot_id: Some(format!("boot-{hostname}")),
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            cordoned: false,
            reboot_requested_at: None,
            reboot_force: false,
        };
        put_json(state.store(), &format!("/ucloud/nodes/{node_id}"), &rec)
            .await
            .unwrap();
        set_heartbeat(state, &node_id, "0.2.2", last_seen).await;
        node_id
    }

    async fn set_heartbeat(
        state: &AppState,
        node_id: &NodeId,
        ucloud_version: &str,
        last_seen: DateTime<Utc>,
    ) {
        let status = NodeStatusRecord {
            node_id: node_id.clone(),
            capabilities: NodeCapabilities {
                ucloud_version: Some(ucloud_version.into()),
                k3s_version: Some("v1.37.4+k3s1".into()),
                ..Default::default()
            },
            k3s_ready: true,
            last_seen,
            boot_id: Some("boot".into()),
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
        };
        put_json(
            state.store(),
            &format!("/ucloud/node-status/{node_id}"),
            &status,
        )
        .await
        .unwrap();
    }

    async fn start_tx(state: &AppState, tx: &DistroTransaction) {
        put_json(state.store(), ACTIVE_DISTRO_TX_KEY, tx)
            .await
            .unwrap();
    }

    async fn active_tx(state: &AppState) -> Option<DistroTransaction> {
        get_json(state.store(), ACTIVE_DISTRO_TX_KEY).await.unwrap()
    }

    async fn last_tx(state: &AppState) -> Option<DistroTransaction> {
        get_json(state.store(), LAST_DISTRO_TX_KEY).await.unwrap()
    }

    /// Ticks past every internal state change a finished phase goes through.
    async fn tick_until_settled(state: &AppState, now: DateTime<Utc>) {
        for _ in 0..4 {
            tick_distro_transaction_at(state, now).await;
        }
    }

    #[tokio::test]
    async fn offline_worker_does_not_hold_up_the_upgrade() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let offline_since = now - chrono::Duration::hours(4);
        add_worker(&state, "worker-1", 11, now).await;
        add_worker(&state, "worker-2", 12, offline_since).await;

        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let mut nodes = build_phase_nodes(&state, &phase).await.unwrap();
        for node in &mut nodes {
            if node.hostname != "worker-2" {
                node.phase = NodeUpgradePhase::Completed;
            }
        }
        start_tx(&state, &running_tx("tx_offline", vec![phase], nodes)).await;

        tick_until_settled(&state, now).await;

        assert!(
            active_tx(&state).await.is_none(),
            "an upgrade must not wait forever for a worker that is offline"
        );
        let last = last_tx(&state).await.expect("archived transaction");
        assert_eq!(last.state, DistroTransactionState::Completed);
        let skipped: Vec<&str> = last
            .skipped_nodes
            .iter()
            .map(|n| n.hostname.as_str())
            .collect();
        assert_eq!(skipped, ["worker-2"]);
    }

    #[tokio::test]
    async fn revoking_a_worker_lets_a_waiting_upgrade_finish() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let worker = add_worker(&state, "worker-1", 11, now).await;
        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let mut nodes = build_phase_nodes(&state, &phase).await.unwrap();
        nodes.retain(|n| n.node_id == worker);
        start_tx(&state, &running_tx("tx_revoke", vec![phase], nodes)).await;

        let key = format!("/ucloud/nodes/{worker}");
        let mut rec: NodeRecord =
            get_json(state.store(), &key).await.unwrap().unwrap();
        rec.state = NodeState::Revoked;
        put_json(state.store(), &key, &rec).await.unwrap();
        tick_until_settled(&state, now).await;

        assert!(active_tx(&state).await.is_none());
        let last = last_tx(&state).await.expect("archived transaction");
        assert_eq!(last.state, DistroTransactionState::Completed);
        assert!(last.skipped_nodes.is_empty(), "nothing to catch up on");
    }

    #[tokio::test]
    async fn nodes_already_at_the_target_version_are_left_alone() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now();
        let done = add_worker(&state, "worker-1", 11, now).await;
        let behind = add_worker(&state, "worker-2", 12, now).await;
        set_heartbeat(&state, &done, "0.3.0", now).await;

        // Targets 0.3.0.
        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let nodes = build_phase_nodes(&state, &phase).await.unwrap();

        let phase_of = |id: &NodeId| {
            nodes.iter().find(|n| &n.node_id == id).unwrap().phase
        };
        assert_eq!(phase_of(&done), NodeUpgradePhase::Completed);
        assert_eq!(phase_of(&behind), NodeUpgradePhase::Pending);
    }

    #[tokio::test]
    async fn unfinished_install_is_repeated_whatever_version_is_reported() {
        let (state, controller, ..) = seeded_ha_state().await;
        let now = Utc::now();
        let worker = add_worker(&state, "worker-1", 11, now).await;
        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let mut nodes = build_phase_nodes(&state, &phase).await.unwrap();
        for node in &mut nodes {
            if node.node_id != worker {
                node.phase = NodeUpgradePhase::Completed;
            }
        }
        let tx = running_tx("tx_rollback", vec![phase.clone()], nodes);
        start_tx(&state, &tx).await;
        evaluate_distro_tx_for_heartbeat(&state, worker.as_str(), now)
            .await
            .unwrap()
            .expect("worker starts installing");

        // The node restored its old binaries, but its package database still
        // names the new version.
        let tx = active_tx(&state).await.unwrap();
        archive_and_clear_aborted_tx(&state, &tx).await.unwrap();
        set_heartbeat(&state, &worker, "0.3.0", now).await;
        set_heartbeat(&state, &controller.node_id, "0.3.0", now).await;

        let nodes = build_phase_nodes(&state, &phase).await.unwrap();
        let phase_of = |id: &NodeId| {
            nodes.iter().find(|n| &n.node_id == id).unwrap().phase
        };
        assert_eq!(phase_of(&worker), NodeUpgradePhase::Pending);
        assert_eq!(phase_of(&controller.node_id), NodeUpgradePhase::Completed);

        let applied = BTreeMap::from([("ucloud-node".into(), "0.3.0".into())]);
        persist_node_applied_versions(&state, &worker, &applied, false).await;
        let nodes = build_phase_nodes(&state, &phase).await.unwrap();
        let done = nodes.iter().find(|n| n.node_id == worker).unwrap();
        assert_eq!(done.phase, NodeUpgradePhase::Completed);
    }

    #[tokio::test]
    async fn skipped_worker_sits_out_later_phases() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let worker = add_worker(&state, "worker-1", 11, Utc::now()).await;

        let first = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let second = dummy_phase("k3s", PackageDriver::HostBinary, true);
        let mut nodes = build_phase_nodes(&state, &first).await.unwrap();
        nodes.retain(|n| n.node_id == worker);
        start_tx(&state, &running_tx("tx_order", vec![first, second], nodes))
            .await;
        tick_until_settled(&state, now).await;

        let tx = active_tx(&state).await.expect("second phase is running");
        assert_eq!(tx.current_phase_index, 1);
        assert!(
            tx.current_nodes.iter().all(|n| n.node_id != worker),
            "a worker that missed phase 1 must not start phase 2"
        );
    }

    /// Runs a finished upgrade that skipped `worker`, which then returns.
    async fn upgrade_without(
        state: &AppState,
        worker: &NodeId,
        phases: Vec<PlannedPhase>,
        now: DateTime<Utc>,
    ) {
        let mut nodes = build_phase_nodes(state, &phases[0]).await.unwrap();
        nodes.retain(|n| &n.node_id == worker);
        seed_catalog(state, &["ucloud-node", "k3s"], &[]).await;
        start_tx(state, &running_tx("tx_first", phases, nodes)).await;
        for _ in 0..8 {
            tick_distro_transaction_at(state, now).await;
            finish_online_nodes(state).await;
        }
        assert!(active_tx(state).await.is_none(), "upgrade should finish");
    }

    /// Stands in for `clud` on every node that is not being skipped.
    async fn finish_online_nodes(state: &AppState) {
        let Some(mut tx) = active_tx(state).await else {
            return;
        };
        let fleet = state.load_merged_nodes().await.unwrap();
        for node in &mut tx.current_nodes {
            let role_is_controller = fleet.iter().any(|n| {
                n.node_id == node.node_id && n.role == NodeRole::Controller
            });
            if role_is_controller {
                node.phase = NodeUpgradePhase::Completed;
            }
        }
        start_tx(state, &tx).await;
    }

    fn two_host_phases() -> Vec<PlannedPhase> {
        let mut k3s = dummy_phase("k3s", PackageDriver::HostBinary, true);
        k3s.phase_index = 1;
        k3s.to_version = Some("v1.38.1+k3s1".into());
        vec![
            dummy_phase("ucloud-node", PackageDriver::HostDeb, true),
            k3s,
        ]
    }

    #[tokio::test]
    async fn returning_worker_gets_exactly_the_phases_it_missed() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let worker = add_worker(&state, "worker-1", 11, Utc::now()).await;
        upgrade_without(&state, &worker, two_host_phases(), now).await;

        // Still offline: nothing starts.
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_none());

        set_heartbeat(&state, &worker, "0.2.2", now).await;
        tick_distro_transaction_at(&state, now).await;

        let tx = active_tx(&state).await.expect("catch-up starts by itself");
        assert_eq!(tx.catch_up_node.as_ref(), Some(&worker));
        let packages: Vec<&str> =
            tx.phases.iter().map(|p| p.package.as_str()).collect();
        assert_eq!(packages, ["ucloud-node", "k3s"]);
        assert_eq!(tx.current_nodes.len(), 1, "only the returning worker");
        assert_eq!(tx.current_nodes[0].node_id, worker);

        let directive =
            evaluate_distro_tx_for_heartbeat(&state, worker.as_str(), now)
                .await
                .unwrap()
                .expect("returning worker is told to upgrade");
        assert_eq!(directive.package, "ucloud-node");
    }

    #[tokio::test]
    async fn finished_catch_up_does_not_run_again() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let worker = add_worker(&state, "worker-1", 11, Utc::now()).await;
        let phases =
            vec![dummy_phase("ucloud-node", PackageDriver::HostDeb, true)];
        upgrade_without(&state, &worker, phases, now).await;
        set_heartbeat(&state, &worker, "0.2.2", now).await;
        tick_distro_transaction_at(&state, now).await;

        let mut tx = active_tx(&state).await.expect("catch-up running");
        tx.current_nodes[0].phase = NodeUpgradePhase::Completed;
        start_tx(&state, &tx).await;
        tick_until_settled(&state, now).await;

        assert!(active_tx(&state).await.is_none());
        let last = last_tx(&state).await.unwrap();
        assert_eq!(last.state, DistroTransactionState::Completed);
        assert_eq!(last.tx_id, tx.tx_id);
    }

    #[tokio::test]
    async fn failed_catch_up_ends_instead_of_blocking_the_cluster() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let worker = add_worker(&state, "worker-1", 11, Utc::now()).await;
        let phases =
            vec![dummy_phase("ucloud-node", PackageDriver::HostDeb, true)];
        upgrade_without(&state, &worker, phases, now).await;
        set_heartbeat(&state, &worker, "0.2.2", now).await;
        tick_distro_transaction_at(&state, now).await;

        let mut tx = active_tx(&state).await.expect("catch-up running");
        tx.state = DistroTransactionState::Paused;
        tx.pause_reason = Some("dpkg failed".into());
        start_tx(&state, &tx).await;
        tick_until_settled(&state, now).await;

        assert!(active_tx(&state).await.is_none(), "one attempt only");
        let last = last_tx(&state).await.unwrap();
        assert_eq!(last.state, DistroTransactionState::Aborted);
        assert_eq!(last.pause_reason.as_deref(), Some("dpkg failed"));
    }

    #[tokio::test]
    async fn paused_maintenance_holds_back_catch_up() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let worker = add_worker(&state, "worker-1", 11, Utc::now()).await;
        let phases =
            vec![dummy_phase("ucloud-node", PackageDriver::HostDeb, true)];
        upgrade_without(&state, &worker, phases, now).await;
        set_heartbeat(&state, &worker, "0.2.2", now).await;

        let mut maintenance =
            crate::maintenance::load_maintenance_state(&state)
                .await
                .unwrap();
        maintenance.paused = true;
        put_json(
            state.store(),
            crate::maintenance::MAINTENANCE_STATE_KEY,
            &maintenance,
        )
        .await
        .unwrap();
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_none());

        maintenance.paused = false;
        put_json(
            state.store(),
            crate::maintenance::MAINTENANCE_STATE_KEY,
            &maintenance,
        )
        .await
        .unwrap();
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_some());
    }

    #[tokio::test]
    async fn newer_upgrade_replaces_an_older_catch_up() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let worker = add_worker(&state, "worker-1", 11, Utc::now()).await;
        upgrade_without(&state, &worker, two_host_phases(), now).await;

        let mut newer =
            dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        newer.to_version = Some("0.4.0".into());
        upgrade_without(&state, &worker, vec![newer], now).await;

        set_heartbeat(&state, &worker, "0.2.2", now).await;
        tick_distro_transaction_at(&state, now).await;
        let tx = active_tx(&state).await.expect("catch-up starts");
        let targets: Vec<_> = tx
            .phases
            .iter()
            .map(|p| (p.package.as_str(), p.to_version.as_deref().unwrap()))
            .collect();
        assert_eq!(
            targets,
            [("k3s", "v1.38.1+k3s1"), ("ucloud-node", "0.4.0")]
        );
    }

    /// Caches a package index that offers `packages` with `yanked` recalled.
    async fn seed_catalog(
        state: &AppState,
        packages: &[&str],
        yanked: &[(&str, &str)],
    ) {
        let now = Utc::now();
        let spec = |name: &&str| ucloud_distro::PackageSpec {
            name: (*name).into(),
            version: "9.9.9".into(),
            summary: String::new(),
            priority: ucloud_distro::PackagePriority::Essential,
            driver: PackageDriver::HostDeb,
            target_scope: TargetScope::ControllersFirstThenWorkers,
            drain_policy: DrainPolicy::Never,
            quorum_gate: true,
            triggers_reboot: false,
            pre_depends: Vec::new(),
            depends: Vec::new(),
            breaks: Vec::new(),
            step_policy: ucloud_distro::StepPolicy::Direct,
            phased_percent: None,
            catalog: Vec::new(),
            os_spec: None,
            chart_name: None,
            k8s_namespace: None,
        };
        let recall =
            |(package, version): &(&str, &str)| ucloud_distro::YankedVersion {
                package: (*package).into(),
                version: (*version).into(),
                reason: "broken".into(),
            };
        let cached = crate::distro::CachedSourceArchive {
            release: ucloud_distro::DistroRelease {
                schema_version: ucloud_distro::SCHEMA_VERSION,
                repo: "jgarzik/dist-ucloud".into(),
                channel: ucloud_distro::Channel::Stable,
                release_id: "2026.12.31-1".into(),
                serial: 1,
                published_at: now,
                valid_until: now + chrono::Duration::days(14),
                min_ucloud_version: "0.2.2".into(),
                phased_percent: 100,
                packages_index_path: "packages.json".into(),
                packages_index_sha256: "0".repeat(64),
                packages_index_size: 2,
                yanked: yanked.iter().map(recall).collect(),
                advisories: Vec::new(),
            },
            index: ucloud_distro::PackageIndex {
                schema_version: ucloud_distro::SCHEMA_VERSION,
                packages: packages.iter().map(spec).collect(),
            },
            fetched_at: now,
        };
        put_json(
            state.store(),
            "/ucloud/distro/cached-archives/official",
            &cached,
        )
        .await
        .unwrap();
    }

    /// A worker that missed `ucloud-node` 0.3.0 and is now back.
    async fn returned_worker(state: &AppState, now: DateTime<Utc>) -> NodeId {
        let worker = add_worker(state, "worker-1", 11, Utc::now()).await;
        let phases =
            vec![dummy_phase("ucloud-node", PackageDriver::HostDeb, true)];
        upgrade_without(state, &worker, phases, now).await;
        set_heartbeat(state, &worker, "0.2.2", now).await;
        worker
    }

    #[tokio::test]
    async fn recalled_version_is_not_installed_on_a_returning_worker() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        returned_worker(&state, now).await;

        seed_catalog(&state, &["ucloud-node"], &[("ucloud-node", "0.3.0")])
            .await;
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_none(), "0.3.0 was recalled");

        seed_catalog(&state, &["k3s"], &[]).await;
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_none(), "source dropped it");

        seed_catalog(&state, &["ucloud-node"], &[]).await;
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_some());
    }

    #[tokio::test]
    async fn held_package_is_not_upgraded_on_a_returning_worker() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        seed_catalog(&state, &["ucloud-node"], &[]).await;
        returned_worker(&state, now).await;

        let mut rec =
            load_package_record(&state, "ucloud-node").await.unwrap();
        rec.held = true;
        save_package_record(&state, &rec).await.unwrap();
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_none());

        rec.held = false;
        save_package_record(&state, &rec).await.unwrap();
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_some());
    }

    #[tokio::test]
    async fn late_cleanup_never_removes_a_newer_transaction() {
        let (state, ..) = seeded_ha_state().await;
        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let old = running_tx("tx_old", vec![phase.clone()], Vec::new());
        start_tx(&state, &old).await;
        let (_, old_rev) = get_json_with_rev::<DistroTransaction>(
            state.store(),
            ACTIVE_DISTRO_TX_KEY,
        )
        .await
        .unwrap()
        .unwrap();

        // Another controller already ended `tx_old`, and an admin moved on.
        start_tx(&state, &running_tx("tx_new", vec![phase], Vec::new())).await;
        assert!(!abort_tx(&state, old.clone(), old_rev).await.unwrap());
        archive_and_clear_completed_tx(&state, &old).await.unwrap();

        let active = active_tx(&state).await.expect("newer one survives");
        assert_eq!(active.tx_id, "tx_new");
    }

    #[tokio::test]
    async fn silence_shorter_than_the_grace_period_is_not_a_skip() {
        let (state, ..) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        let blip = now - chrono::Duration::seconds(60);
        let worker = add_worker(&state, "worker-1", 11, blip).await;

        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let mut nodes = build_phase_nodes(&state, &phase).await.unwrap();
        nodes.retain(|n| n.node_id == worker);
        start_tx(&state, &running_tx("tx_blip", vec![phase], nodes)).await;
        tick_until_settled(&state, now).await;

        let tx = active_tx(&state).await.expect("still waiting");
        assert_eq!(tx.skipped_nodes, Vec::new());
    }

    #[tokio::test]
    async fn restarted_controller_gives_nodes_time_to_check_in() {
        let (state, ..) = seeded_ha_state().await;
        // Every heartbeat is old because the controller itself was down.
        let now = state.started_at() + chrono::Duration::seconds(5);
        let before = now - chrono::Duration::hours(1);
        let worker = add_worker(&state, "worker-1", 11, before).await;

        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let mut nodes = build_phase_nodes(&state, &phase).await.unwrap();
        nodes.retain(|n| n.node_id == worker);
        start_tx(&state, &running_tx("tx_boot", vec![phase], nodes)).await;
        tick_until_settled(&state, now).await;

        let tx = active_tx(&state).await.expect("still waiting");
        assert_eq!(tx.skipped_nodes, Vec::new());
    }

    #[tokio::test]
    async fn offline_controller_pauses_the_upgrade_with_a_reason() {
        let (state, _node0, ctrl2, ctrl3) = seeded_ha_state().await;
        let now = Utc::now() + chrono::Duration::minutes(10);
        set_heartbeat(&state, &ctrl3.node_id, "0.2.2", now).await;

        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let nodes = build_phase_nodes(&state, &phase).await.unwrap();
        start_tx(&state, &running_tx("tx_ctrl", vec![phase], nodes)).await;
        tick_until_settled(&state, now).await;

        let tx = active_tx(&state).await.expect("paused, not finished");
        assert_eq!(tx.state, DistroTransactionState::Paused);
        let reason = tx.pause_reason.expect("reason for the admin");
        assert!(reason.contains(&ctrl2.hostname), "got: {reason}");
    }

    #[tokio::test]
    async fn ha_quorum_gate_uses_merged_node_status_liveness() {
        let (state, node0, ctrl2, ctrl3) = seeded_ha_state().await;
        let phase = dummy_phase("ucloud-node", PackageDriver::HostDeb, true);
        let phase_nodes = build_phase_nodes(&state, &phase).await.unwrap();
        assert_eq!(phase_nodes.len(), 3);
        let now = Utc::now();
        let tx = DistroTransaction {
            tx_id: "tx_ha_quorum".into(),
            release_id: "2026.12.31-1".into(),
            state: DistroTransactionState::Running,
            created_by: "alice".into(),
            created_at: now,
            updated_at: now,
            current_phase_index: 0,
            phases: vec![phase.clone()],
            current_nodes: phase_nodes,
            skipped_nodes: Vec::new(),
            catch_up_node: None,
            pause_reason: None,
            drain_override: None,
            include_os: false,
            force_phased: true,
            requires_self_upgrade_first: false,
            solve_mode: Some(SolveMode::UpgradeAll),
        };
        assert!(
            can_dispatch_node(&state, &tx, &phase, 0, now)
                .await
                .unwrap(),
            "3-controller HA quorum gate must read fresh liveness from \
             /ucloud/node-status/ even when raw /ucloud/nodes/ last_seen is \
             aged ({}, {}, {})",
            node0.hostname,
            ctrl2.hostname,
            ctrl3.hostname
        );
    }

    #[test]
    fn render_longhorn_values_preserves_cluster_defaults_and_deep_merges() {
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "defaultSettings".into(),
            serde_json::json!({ "defaultReplicaCount": 3 }),
        );
        let rendered = render_longhorn_values(&overrides).unwrap();
        let val: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(val["defaultSettings"]["defaultReplicaCount"], 3);
        assert_eq!(
            val["defaultSettings"]["defaultDataPath"],
            crate::storage::LONGHORN_DATA_PATH
        );
        assert_eq!(val["defaultSettings"]["deletingConfirmationFlag"], false);
        assert_eq!(
            val["defaultSettings"]["defaultDataLocality"],
            "best-effort"
        );
        assert_eq!(
            val["defaultSettings"]["replicaZoneSoftAntiAffinity"],
            true
        );
        assert_eq!(
            val["defaultSettings"]["storageOverProvisioningPercentage"],
            100
        );
        assert_eq!(
            val["defaultSettings"]["storageMinimalAvailablePercentage"],
            5
        );
        assert_eq!(val["csi"]["attacherReplicaCount"], 1);
        assert_eq!(val["longhornUI"]["replicas"], 1);
    }

    #[tokio::test]
    async fn node_reboot_phase_only_includes_nodes_requiring_reboot() {
        let (state, _node0, ctrl2, _ctrl3) = seeded_ha_state().await;
        // Flag ONLY ctrl2 as reboot_required in /ucloud/node-status/.
        let st_key = format!("/ucloud/node-status/{}", ctrl2.node_id);
        let mut st: NodeStatusRecord =
            get_json(state.store(), &st_key).await.unwrap().unwrap();
        st.reboot_required = true;
        put_json(state.store(), &st_key, &st).await.unwrap();

        let phase =
            dummy_phase("node-reboot", PackageDriver::NodeReboot, true);
        let nodes = build_phase_nodes(&state, &phase).await.unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].node_id, ctrl2.node_id);
    }

    #[tokio::test]
    async fn reboot_locks_and_distro_tx_never_overlap() {
        let (state, _node0, mut ctrl2, _ctrl3) = seeded_ha_state().await;
        let now = Utc::now();
        let phase = dummy_phase("k3s", PackageDriver::HostBinary, true);
        let nodes = build_phase_nodes(&state, &phase).await.unwrap();
        let tx = DistroTransaction {
            tx_id: "tx_overlap".into(),
            release_id: "2026.12.31-1".into(),
            state: DistroTransactionState::Running,
            created_by: "alice".into(),
            created_at: now,
            updated_at: now,
            current_phase_index: 0,
            phases: vec![phase.clone()],
            current_nodes: nodes,
            skipped_nodes: Vec::new(),
            catch_up_node: None,
            pause_reason: None,
            drain_override: None,
            include_os: false,
            force_phased: true,
            requires_self_upgrade_first: false,
            solve_mode: Some(SolveMode::UpgradeAll),
        };
        put_json(state.store(), ACTIVE_DISTRO_TX_KEY, &tx)
            .await
            .unwrap();

        // Active distro tx must block automatic reboot leases.
        ctrl2.reboot_required = true;
        let decision =
            evaluate_reboot_for_heartbeat(&state, &mut ctrl2, true, now, 900)
                .await
                .unwrap();
        assert!(!decision.lease_granted);
        assert!(decision.lock_id.is_none());

        // Active reboot lock must block distro dispatch.
        let lock = RebootLockRecord {
            lock_id: "lock-1".into(),
            node_id: ctrl2.node_id.clone(),
            hostname: ctrl2.hostname.clone(),
            role: NodeRole::Controller,
            phase: RebootPhase::Rebooting,
            pre_reboot_boot_id: Some("boot-1".into()),
            reason: "test".into(),
            acquired_at: now,
            reboot_issued_at: Some(now),
        };
        put_json(state.store(), &lock_key(&ctrl2.node_id), &lock)
            .await
            .unwrap();
        assert!(!can_dispatch_node(&state, &tx, &phase, 0, now)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn tick_archives_stranded_completed_tx_and_preserves_revocation() {
        let (state, _node0, ctrl2, _ctrl3) = seeded_ha_state().await;
        let now = Utc::now();

        // Stranded Completed tx at ACTIVE_DISTRO_TX_KEY is cleaned up on tick.
        let done = DistroTransaction {
            tx_id: "tx_stranded".into(),
            release_id: "2026.12.31-1".into(),
            state: DistroTransactionState::Completed,
            created_by: "alice".into(),
            created_at: now,
            updated_at: now,
            current_phase_index: 0,
            phases: Vec::new(),
            current_nodes: Vec::new(),
            skipped_nodes: Vec::new(),
            catch_up_node: None,
            pause_reason: None,
            drain_override: None,
            include_os: false,
            force_phased: true,
            requires_self_upgrade_first: false,
            solve_mode: Some(SolveMode::UpgradeAll),
        };
        put_json(state.store(), ACTIVE_DISTRO_TX_KEY, &done)
            .await
            .unwrap();
        tick_distro_transaction(&state).await;
        assert!(
            get_json::<DistroTransaction>(state.store(), ACTIVE_DISTRO_TX_KEY)
                .await
                .unwrap()
                .is_none(),
            "stranded Completed tx must be cleared from ACTIVE_DISTRO_TX_KEY"
        );
        let last =
            get_json::<DistroTransaction>(state.store(), LAST_DISTRO_TX_KEY)
                .await
                .unwrap()
                .expect("archived to LAST_DISTRO_TX_KEY");
        assert_eq!(last.tx_id, "tx_stranded");

        // Revoked node must NEVER be flipped back to Ready by version persist.
        let node_key = format!("/ucloud/nodes/{}", ctrl2.node_id);
        let mut revoked: NodeRecord =
            get_json(state.store(), &node_key).await.unwrap().unwrap();
        revoked.state = NodeState::Revoked;
        put_json(state.store(), &node_key, &revoked).await.unwrap();

        let mut applied = BTreeMap::new();
        applied.insert("k3s".into(), "v1.37.4+k3s1".into());
        persist_node_applied_versions(&state, &ctrl2.node_id, &applied, false)
            .await;

        let after: NodeRecord =
            get_json(state.store(), &node_key).await.unwrap().unwrap();
        assert_eq!(after.state, NodeState::Revoked);
    }

    async fn report_k3s(
        state: &AppState,
        node_id: &NodeId,
        k3s_version: &str,
        last_seen: DateTime<Utc>,
    ) {
        let status = NodeStatusRecord {
            node_id: node_id.clone(),
            capabilities: NodeCapabilities {
                ucloud_version: Some("0.2.2".into()),
                etcd_version: Some("v3.5.37".into()),
                k3s_version: Some(k3s_version.into()),
                ..Default::default()
            },
            k3s_ready: true,
            last_seen,
            boot_id: Some("boot".into()),
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
        };
        let key = format!("/ucloud/node-status/{node_id}");
        put_json(state.store(), &key, &status).await.unwrap();
    }

    /// Every controller runs k3s 1.38 and the index offers only 1.39, so a
    /// node on anything older has no path to it.
    async fn cluster_one_step_behind() -> AppState {
        let (state, node0, ctrl2, ctrl3) = seeded_ha_state().await;
        for node in [&node0, &ctrl2, &ctrl3] {
            report_k3s(&state, &node.node_id, "v1.38.1+k3s1", Utc::now())
                .await;
        }

        seed_catalog(&state, &["k3s"], &[]).await;
        let key = "/ucloud/distro/cached-archives/official";
        let mut cached: crate::distro::CachedSourceArchive =
            get_json(state.store(), key).await.unwrap().unwrap();
        let k3s = &mut cached.index.packages[0];
        k3s.version = "v1.39.0+k3s1".into();
        k3s.step_policy = ucloud_distro::StepPolicy::MinorByMinor;
        k3s.catalog = vec![ucloud_distro::PackageReleaseEntry {
            version: k3s.version.clone(),
            pre_depends: Vec::new(),
            depends: Vec::new(),
            artifacts: BTreeMap::new(),
        }];
        put_json(state.store(), key, &cached).await.unwrap();
        state
    }

    async fn upgrade_all(
        state: &AppState,
    ) -> Result<DistroTransaction, CtlError> {
        let mode = SolveMode::UpgradeAll;
        create_distro_transaction(state, "alice", mode, false, true, None)
            .await
    }

    fn k3s_steps(tx: &DistroTransaction) -> Vec<(&str, &str)> {
        tx.phases
            .iter()
            .map(|p| {
                let from = p.from_version.as_deref().unwrap();
                (from, p.to_version.as_deref().unwrap())
            })
            .collect()
    }

    #[tokio::test]
    async fn absent_worker_with_no_upgrade_path_does_not_block_the_plan() {
        let state = cluster_one_step_behind().await;
        let weeks_ago = Utc::now() - chrono::Duration::days(20);
        let worker = add_worker(&state, "worker-1", 11, weeks_ago).await;
        report_k3s(&state, &worker, "v1.36.2+k3s1", weeks_ago).await;

        let tx = upgrade_all(&state).await.expect("plan without worker-1");
        assert_eq!(k3s_steps(&tx), [("v1.38.1+k3s1", "v1.39.0+k3s1")]);

        // It reconnects while the upgrade runs. Taking part now would jump
        // from 1.36 to 1.39, so it has to wait for the guarded catch-up.
        report_k3s(&state, &worker, "v1.36.2+k3s1", Utc::now()).await;
        assert!(tx.current_nodes.iter().all(|n| n.node_id != worker));
        assert_eq!(tx.skipped_nodes[0].node_id, worker);
    }

    #[tokio::test]
    async fn worker_that_never_joined_does_not_block_the_plan() {
        let state = cluster_one_step_behind().await;
        let worker = add_worker(&state, "worker-1", 11, Utc::now()).await;
        let status_key = format!("/ucloud/node-status/{worker}");
        state.store().delete(&status_key).await.unwrap();
        let key = format!("/ucloud/nodes/{worker}");
        let mut rec: NodeRecord =
            get_json(state.store(), &key).await.unwrap().unwrap();
        rec.state = NodeState::Pending;
        rec.wireguard_pubkey = String::new();
        put_json(state.store(), &key, &rec).await.unwrap();

        let tx = upgrade_all(&state).await.expect("plan without worker-1");
        assert_eq!(k3s_steps(&tx), [("v1.38.1+k3s1", "v1.39.0+k3s1")]);
    }

    #[tokio::test]
    async fn returning_worker_never_skips_a_step() {
        let state = cluster_one_step_behind().await;
        let now = Utc::now();
        let worker = add_worker(&state, "worker-1", 11, now).await;
        report_k3s(&state, &worker, "v1.36.2+k3s1", now).await;

        let mut missed = dummy_phase("k3s", PackageDriver::HostBinary, true);
        missed.from_version = Some("v1.38.1+k3s1".into());
        missed.to_version = Some("v1.39.0+k3s1".into());
        let mut tx = running_tx("tx_first", vec![missed], Vec::new());
        tx.skipped_nodes.push(SkippedNode {
            node_id: worker.clone(),
            hostname: "worker-1".into(),
            from_phase_index: 0,
        });
        record_catch_ups(&state, &tx).await.unwrap();

        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_none(), "1.37 is missing");
        let waiting = awaiting_catch_up(&state).await.unwrap();
        let blocked = waiting[0].blocked.as_deref().expect("a reason");
        assert!(blocked.contains("too old"), "unexpected: {blocked}");

        report_k3s(&state, &worker, "v1.38.1+k3s1", now).await;
        tick_until_settled(&state, now).await;
        assert!(active_tx(&state).await.is_some(), "one step is fine");
    }

    #[tokio::test]
    async fn present_worker_never_skips_a_step() {
        let state = cluster_one_step_behind().await;
        let now = Utc::now();
        let worker = add_worker(&state, "worker-1", 11, now).await;
        report_k3s(&state, &worker, "v1.36.2+k3s1", now).await;

        let err = upgrade_all(&state).await.expect_err("1.37 is missing");
        assert!(err.to_string().contains("1.37"), "unexpected: {err}");
    }

    #[tokio::test]
    async fn expired_release_rejected_and_self_upgrade_preserves_install_mode()
    {
        let (state, _node0, _ctrl2, _ctrl3) = seeded_ha_state().await;
        let now = Utc::now();
        let expired_rel = ucloud_distro::DistroRelease {
            schema_version: ucloud_distro::SCHEMA_VERSION,
            repo: "jgarzik/dist-ucloud".into(),
            channel: ucloud_distro::Channel::Stable,
            release_id: "2026.12.01-1".into(),
            serial: 1,
            published_at: now - chrono::Duration::days(30),
            valid_until: now - chrono::Duration::minutes(1),
            min_ucloud_version: "0.2.2".into(),
            phased_percent: 100,
            packages_index_path: "packages.json".into(),
            packages_index_sha256: "0".repeat(64),
            packages_index_size: 2,
            yanked: Vec::new(),
            advisories: Vec::new(),
        };
        let cached = crate::distro::CachedSourceArchive {
            release: expired_rel,
            index: ucloud_distro::PackageIndex {
                schema_version: ucloud_distro::SCHEMA_VERSION,
                packages: Vec::new(),
            },
            fetched_at: now - chrono::Duration::days(30),
        };
        put_json(
            state.store(),
            "/ucloud/distro/cached-archives/official",
            &cached,
        )
        .await
        .unwrap();

        let err = create_distro_transaction(
            &state,
            "alice",
            SolveMode::UpgradeAll,
            false,
            true,
            None,
        )
        .await
        .expect_err("expired release must be rejected");
        assert!(
            err.to_string().contains("expired"),
            "unexpected error: {err}"
        );
    }
}
