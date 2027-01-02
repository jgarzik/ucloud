//! Zero-SSH rolling cluster upgrade coordinator for `ucloud-node` (`.deb`),
//! `ucloud-etcd`, and `k3s`.
//!
//! Enforces strict controller-first serial rollout with HA quorum gating,
//! optional background `kubectl drain`, content-addressed mTLS artifact
//! staging (never bloating `ucloud-etcd`), and an automatic circuit breaker
//! when any node rolls back or fails health verification.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use aws_lc_rs::digest::{digest, SHA256};
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use tracing::{info, warn};
use ucloud_api::{
    ClusterBomResponse, ClusterUpgradePlan, CreateUpgradePlanRequest,
    HeartbeatUpgradeDirective, NodeUpgradePhase, NodeUpgradeProgress,
    ReportUpgradeResultRequest, StageUpgradeArtifactResponse,
    UpgradeArchArtifact, UpgradeArtifactSource, UpgradeComponent,
    UpgradePhaseSpec, UpgradePlanState, UpgradeStatusResponse, UpgradeTarget,
};
use ucloud_core::platform_bom::{
    parse_k3s_node_semver, parse_semver_triple, platform_bom,
    PinnedBinaryRelease,
};
use ucloud_core::{authorize, Action, HaMode, NodeRole, NodeState, Role};
use uuid::Uuid;

use crate::k8s::{
    check_cert_manager_converged, cordon_k8s_node, drain_k8s_node,
    parse_k3s_node_version, parse_k8s_major_minor, probe_cert_manager_version,
    probe_k8s_server_version, uncordon_k8s_node,
};
use crate::server::{
    authenticate_caller, effective_node_state, PeerClientCert,
};
use crate::state::AppState;
use crate::storage::{
    check_longhorn_converged, probe_longhorn_manager_version,
};
use crate::store::{
    compare_and_put_json, get_json, get_json_with_rev, put_json,
};
use crate::CtlError;

pub const ACTIVE_UPGRADE_KEY: &str = "/ucloud/upgrades/active";
pub const LAST_UPGRADE_KEY: &str = "/ucloud/upgrades/last";
pub const MAX_STAGE_ARTIFACT_BYTES: usize = 128 * 1024 * 1024;
const UPGRADE_NODE_TIMEOUT_SECS: i64 = 600;
const ADDON_CONVERGENCE_TIMEOUT_SECS: i64 = 900;

/// `POST /v1/upgrades/stage` — elevated human `OrgAdmin` uploads a `.deb`
/// (or air-gapped binary) over mTLS; stored content-addressed by SHA-256 on
/// controller disk (never in `ucloud-etcd`).
pub async fn stage_upgrade_artifact(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    body: Bytes,
) -> Result<Json<StageUpgradeArtifactResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;

    if body.is_empty() {
        return Err(CtlError::BadRequest(
            "upgrade artifact payload is empty".into(),
        ));
    }
    let sha = hex::encode(digest(&SHA256, &body).as_ref());
    let dir = state.upgrade_artifacts_dir();
    let dest = dir.join(format!("{sha}.bin"));
    let size_bytes = u64::try_from(body.len()).unwrap_or(0);
    let data = body.to_vec();

    tokio::task::spawn_blocking(move || write_artifact_atomic(&dest, &data))
        .await
        .map_err(|e| CtlError::Internal(format!("artifact write join: {e}")))?
        .map_err(|e| {
            CtlError::Internal(format!("storing staged upgrade artifact: {e}"))
        })?;

    info!(
        artifact_id = %sha,
        size_bytes,
        by = %caller.username,
        "staged zero-SSH upgrade artifact on controller"
    );
    Ok(Json(StageUpgradeArtifactResponse {
        artifact_id: sha.clone(),
        sha256: sha,
        size_bytes,
    }))
}

/// `GET /v1/upgrades/artifacts/{artifact_id}` — streams a content-addressed
/// staged artifact over mTLS to cluster nodes (or elevated `OrgAdmin`).
pub async fn download_upgrade_artifact(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(artifact_id): AxumPath<String>,
) -> Result<Response, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    if caller.role != Role::Node && caller.role < Role::OrgAdmin {
        return Err(CtlError::Forbidden(
            "only cluster nodes or org-admin may download staged upgrade \
             artifacts"
                .into(),
        ));
    }
    if !is_valid_sha256_hex(&artifact_id) {
        return Err(CtlError::BadRequest(
            "invalid upgrade artifact ID (expected 64 lowercase hex chars)"
                .into(),
        ));
    }
    let path = state
        .upgrade_artifacts_dir()
        .join(format!("{artifact_id}.bin"));
    let bytes = tokio::fs::read(&path).await.map_err(|_| {
        CtlError::NotFound(format!("staged artifact `{artifact_id}`"))
    })?;
    let actual = hex::encode(digest(&SHA256, &bytes).as_ref());
    if actual != artifact_id {
        return Err(CtlError::Internal(format!(
            "on-disk artifact `{artifact_id}` failed SHA-256 integrity check"
        )));
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(bytes))
        .map_err(|e| CtlError::Internal(e.to_string()))
}

/// `GET /v1/upgrades/bom` — returns live cluster component versions alongside
/// this controller's embedded Platform BOM (powers `clu upgrade --check`).
pub async fn get_upgrade_bom(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<ClusterBomResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let bom = platform_bom();
    let all_nodes = state.load_merged_nodes().await?;
    let active: Vec<&ucloud_core::NodeRecord> = all_nodes
        .iter()
        .filter(|n| n.state != NodeState::Revoked)
        .collect();
    let active_node_count = active.len();
    let active_controller_count = active
        .iter()
        .filter(|n| n.role == NodeRole::Controller)
        .count();

    let mut ucloud_set = BTreeSet::new();
    let mut etcd_set = BTreeSet::new();
    let mut k3s_set = BTreeSet::new();
    for n in &active {
        if let Some(v) = &n.capabilities.ucloud_version {
            ucloud_set.insert(v.clone());
        }
        if n.role == NodeRole::Controller {
            if let Some(v) = &n.capabilities.etcd_version {
                etcd_set.insert(v.clone());
            }
        }
        if let Some(v) = &n.capabilities.k3s_version {
            let short = v
                .trim()
                .strip_prefix("k3s version ")
                .unwrap_or(v.trim())
                .split_whitespace()
                .next()
                .unwrap_or(v.trim());
            k3s_set.insert(short.to_string());
        }
    }

    let server_k8s = probe_k8s_server_version(state.kubeconfig()).await;
    let current_cert_manager_version =
        probe_cert_manager_version(state.kubeconfig())
            .await
            .map(|(a, b, c)| format!("v{a}.{b}.{c}"));
    let current_longhorn_version = match state.kubeconfig() {
        Some(kc) if kc.exists() => probe_longhorn_manager_version(kc)
            .await
            .ok()
            .flatten()
            .map(|(a, b, c)| format!("v{a}.{b}.{c}")),
        _ => None,
    };

    let remaining_phases =
        compute_platform_convergence_phases(&all_nodes, server_k8s);
    let k3s_steps_remaining: Vec<String> = remaining_phases
        .iter()
        .flat_map(|p| p.targets.iter())
        .filter(|t| t.component == UpgradeComponent::K3s)
        .map(|t| t.version.clone())
        .collect();

    let addons_converged = check_cluster_addons_converged(&state, &all_nodes)
        .await
        .is_ok();
    let platform_converged = remaining_phases.is_empty() && addons_converged;

    Ok(Json(ClusterBomResponse {
        default_release_repo: bom.default_release_repo.clone(),
        target_bom: bom.summary(env!("CARGO_PKG_VERSION")),
        current_ucloud_versions: ucloud_set.into_iter().collect(),
        current_etcd_versions: etcd_set.into_iter().collect(),
        current_k3s_versions: k3s_set.into_iter().collect(),
        current_cert_manager_version,
        current_longhorn_version,
        active_node_count,
        active_controller_count,
        k3s_steps_remaining,
        platform_converged,
    }))
}

/// `POST /v1/upgrades/plan` — elevated human `OrgAdmin` creates a durable
/// rolling upgrade plan ordered controllers-first (local controller last),
/// then workers. Supports `converge_platform: true` for single-command
/// multi-phase BOM convergence (`ucloud-node` -> `etcd` -> `k3s` steps +
/// add-on convergence gates).
pub async fn create_upgrade_plan(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<CreateUpgradePlanRequest>,
) -> Result<Json<ClusterUpgradePlan>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;

    if !req.targets.is_empty() || !req.converge_platform {
        validate_upgrade_targets(
            &req.targets,
            &state.upgrade_artifacts_dir(),
        )?;
    }

    let existing_rev = active_plan_revision_for_create(&state).await?;

    let all_nodes = state.load_merged_nodes().await?;
    let now = Utc::now();

    // Platform-only convergence (`targets: [], converge_platform: true`):
    // automatically build the ordered phase queue from live versions vs. BOM.
    if req.targets.is_empty() && req.converge_platform {
        return create_platform_convergence_plan(
            &state,
            &all_nodes,
            caller.username,
            req.drain_nodes,
            existing_rev,
            now,
        )
        .await;
    }

    let controllers_only = req
        .targets
        .iter()
        .all(|t| t.component == UpgradeComponent::Etcd);
    let ordered = build_ordered_upgrade_queue(
        &all_nodes,
        state.local_node_id(),
        controllers_only,
    );
    if ordered.is_empty() {
        return Err(CtlError::BadRequest(
            "no active nodes available to upgrade".into(),
        ));
    }
    validate_k3s_upgrade_step_for_cluster(&state, &all_nodes, &req.targets)
        .await?;

    // Only `k3s` restarts affect Kubernetes workloads; `ucloud-etcd` is
    // Cluster 0's separate governance store and does not require pod drains.
    let drain_nodes = req.drain_nodes.unwrap_or_else(|| {
        req.targets
            .iter()
            .any(|t| t.component == UpgradeComponent::K3s)
    });
    let label = format_targets_label(&req.targets);
    let plan = ClusterUpgradePlan {
        plan_id: format!("upg_{}", Uuid::now_v7()),
        state: UpgradePlanState::Running,
        targets: req.targets,
        created_by: caller.username,
        created_at: now,
        updated_at: now,
        nodes: ordered,
        pause_reason: None,
        drain_nodes,
        drain_override: req.drain_nodes,
        converge_platform: req.converge_platform,
        phase_index: 1,
        total_phases: 1,
        phase_label: Some(label),
        pending_phases: Vec::new(),
        addon_wait_started_at: None,
        addon_wait_reason: None,
    };
    insert_new_plan_cas(&state, existing_rev, &plan).await?;
    info!(
        plan_id = %plan.plan_id,
        nodes = plan.nodes.len(),
        drain_nodes = plan.drain_nodes,
        converge_platform = plan.converge_platform,
        "created zero-SSH rolling cluster upgrade plan"
    );
    Ok(Json(plan))
}

async fn active_plan_revision_for_create(
    state: &AppState,
) -> Result<i64, CtlError> {
    if crate::distro_tx::distro_tx_blocks_legacy_reconcilers(state).await {
        return Err(CtlError::Conflict(
            "a Cluster Distribution transaction is currently active; abort or \
             wait for it to complete before starting a legacy upgrade plan"
                .into(),
        ));
    }
    let Some((existing, rev)) = get_json_with_rev::<ClusterUpgradePlan>(
        state.store(),
        ACTIVE_UPGRADE_KEY,
    )
    .await?
    else {
        return Ok(0);
    };
    if matches!(
        existing.state,
        UpgradePlanState::Running
            | UpgradePlanState::WaitingAddons
            | UpgradePlanState::Paused
    ) {
        return Err(CtlError::Conflict(format!(
            "upgrade plan `{}` is already {}; abort or wait for it to \
             complete before starting another",
            existing.plan_id, existing.state
        )));
    }
    Ok(rev)
}

async fn insert_new_plan_cas(
    state: &AppState,
    existing_rev: i64,
    plan: &ClusterUpgradePlan,
) -> Result<(), CtlError> {
    if !compare_and_put_json(
        state.store(),
        ACTIVE_UPGRADE_KEY,
        existing_rev,
        plan,
    )
    .await?
    {
        return Err(CtlError::Conflict(
            "another cluster upgrade plan was started concurrently; retry"
                .into(),
        ));
    }
    Ok(())
}

fn empty_convergence_plan(
    state: UpgradePlanState,
    created_by: String,
    now: DateTime<Utc>,
    phase_index: usize,
    total_phases: usize,
    label: impl Into<String>,
) -> ClusterUpgradePlan {
    ClusterUpgradePlan {
        plan_id: format!("upg_{}", Uuid::now_v7()),
        state,
        targets: Vec::new(),
        created_by,
        created_at: now,
        updated_at: now,
        nodes: Vec::new(),
        pause_reason: None,
        drain_nodes: false,
        drain_override: None,
        converge_platform: true,
        phase_index,
        total_phases,
        phase_label: Some(label.into()),
        pending_phases: Vec::new(),
        addon_wait_started_at: None,
        addon_wait_reason: None,
    }
}

async fn create_platform_convergence_plan(
    state: &AppState,
    all_nodes: &[ucloud_core::NodeRecord],
    created_by: String,
    drain_override: Option<bool>,
    existing_rev: i64,
    now: DateTime<Utc>,
) -> Result<Json<ClusterUpgradePlan>, CtlError> {
    let server_k8s = probe_k8s_server_version(state.kubeconfig()).await;
    let mut phases =
        compute_platform_convergence_phases(all_nodes, server_k8s);
    if let Some(force_drain) = drain_override {
        for p in &mut phases {
            p.drain_nodes = force_drain;
        }
    }
    // Prune any phase where every active node is already at or above target.
    phases.retain(|p| {
        !build_convergence_upgrade_queue(
            all_nodes,
            state.local_node_id(),
            &p.targets,
        )
        .is_empty()
    });

    if phases.is_empty() {
        if let Err(reason) =
            check_cluster_addons_converged(state, all_nodes).await
        {
            let mut plan = empty_convergence_plan(
                UpgradePlanState::WaitingAddons,
                created_by,
                now,
                1,
                1,
                "add-on convergence",
            );
            plan.drain_override = drain_override;
            plan.addon_wait_started_at = Some(now);
            plan.addon_wait_reason = Some(reason);
            insert_new_plan_cas(state, existing_rev, &plan).await?;
            return Ok(Json(plan));
        }
        return Ok(Json(empty_convergence_plan(
            UpgradePlanState::Completed,
            created_by,
            now,
            0,
            0,
            "already up to date",
        )));
    }

    let total_phases = phases.len();
    let has_k8s = state.kubeconfig().is_some_and(Path::exists);
    let addon_err = if should_gate_addons_before_phase(&phases[0], has_k8s) {
        check_cluster_addons_converged(state, all_nodes).await.err()
    } else {
        None
    };

    let plan = if let Some(reason) = addon_err {
        let mut p = empty_convergence_plan(
            UpgradePlanState::WaitingAddons,
            created_by,
            now,
            0,
            total_phases,
            "waiting for add-on readiness",
        );
        p.drain_override = drain_override;
        p.pending_phases = phases;
        p.addon_wait_started_at = Some(now);
        p.addon_wait_reason = Some(reason);
        p
    } else {
        let Some((first, ordered)) = pop_next_non_empty_convergence_phase(
            &mut phases,
            all_nodes,
            state.local_node_id(),
        ) else {
            return Err(CtlError::BadRequest(
                "no active nodes available to upgrade".into(),
            ));
        };
        let mut p = empty_convergence_plan(
            UpgradePlanState::Running,
            created_by,
            now,
            1,
            total_phases,
            first.label,
        );
        p.targets = first.targets;
        p.nodes = ordered;
        p.drain_nodes = first.drain_nodes;
        p.drain_override = drain_override;
        p.pending_phases = phases;
        p
    };
    insert_new_plan_cas(state, existing_rev, &plan).await?;
    info!(
        plan_id = %plan.plan_id,
        total_phases = plan.total_phases,
        state = %plan.state,
        "created multi-phase platform convergence plan"
    );
    Ok(Json(plan))
}

/// `GET /v1/upgrades/status` — view active and last completed/aborted plans.
pub async fn get_upgrade_status(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<UpgradeStatusResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let active_plan =
        get_json::<ClusterUpgradePlan>(state.store(), ACTIVE_UPGRADE_KEY)
            .await?;
    let last_plan =
        get_json::<ClusterUpgradePlan>(state.store(), LAST_UPGRADE_KEY)
            .await?;
    Ok(Json(UpgradeStatusResponse {
        active_plan,
        last_plan,
    }))
}

/// `POST /v1/upgrades/abort` — aborts an active or paused upgrade plan and
/// uncordons any node mid-drain.
pub async fn abort_upgrade_plan(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<ClusterUpgradePlan>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;

    let (mut plan, rev) = get_json_with_rev::<ClusterUpgradePlan>(
        state.store(),
        ACTIVE_UPGRADE_KEY,
    )
    .await?
    .ok_or_else(|| CtlError::NotFound("no active upgrade plan".into()))?;

    let drain_hostnames: Vec<String> = if plan.drain_nodes {
        plan.nodes
            .iter()
            .filter(|n| {
                matches!(
                    n.phase,
                    NodeUpgradePhase::Draining | NodeUpgradePhase::Applying
                )
            })
            .map(|n| n.hostname.clone())
            .collect()
    } else {
        Vec::new()
    };

    plan.state = UpgradePlanState::Aborted;
    plan.pause_reason = Some(format!("aborted by {}", caller.username));
    plan.updated_at = Utc::now();
    if !state
        .store()
        .compare_and_delete(ACTIVE_UPGRADE_KEY, rev)
        .await?
    {
        return Err(CtlError::Conflict(
            "upgrade plan changed concurrently during abort; retry".into(),
        ));
    }
    put_json(state.store(), LAST_UPGRADE_KEY, &plan).await?;
    if state.kubeconfig().is_some_and(Path::exists) {
        for hostname in &drain_hostnames {
            let _ = uncordon_k8s_node(state.kubeconfig(), hostname).await;
        }
    }
    info!(plan_id = %plan.plan_id, by = %caller.username, "aborted upgrade plan");
    Ok(Json(plan))
}

/// `POST /v1/upgrades/retry` — resumes a paused upgrade plan by resetting
/// failed/rolled-back nodes back to `Pending`.
pub async fn retry_upgrade_plan(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<ClusterUpgradePlan>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;

    let (mut plan, rev) = get_json_with_rev::<ClusterUpgradePlan>(
        state.store(),
        ACTIVE_UPGRADE_KEY,
    )
    .await?
    .ok_or_else(|| CtlError::NotFound("no active upgrade plan".into()))?;
    if plan.state != UpgradePlanState::Paused {
        return Err(CtlError::Conflict(format!(
            "upgrade plan `{}` is {}, not paused",
            plan.plan_id, plan.state
        )));
    }
    if plan.addon_wait_started_at.is_some() {
        plan.state = UpgradePlanState::WaitingAddons;
        plan.addon_wait_started_at = Some(Utc::now());
        plan.pause_reason = None;
        plan.updated_at = Utc::now();
    } else {
        for n in &mut plan.nodes {
            if matches!(
                n.phase,
                NodeUpgradePhase::Failed
                    | NodeUpgradePhase::RolledBack
                    | NodeUpgradePhase::Draining
                    | NodeUpgradePhase::Applying
            ) {
                n.phase = NodeUpgradePhase::Pending;
                n.started_at = None;
                n.finished_at = None;
                n.error = None;
                n.rolled_back = false;
            }
        }
        plan.state = UpgradePlanState::Running;
        plan.pause_reason = None;
        plan.updated_at = Utc::now();
    }
    if !compare_and_put_json(state.store(), ACTIVE_UPGRADE_KEY, rev, &plan)
        .await?
    {
        return Err(CtlError::Conflict(
            "upgrade plan changed concurrently during retry; try again".into(),
        ));
    }
    info!(plan_id = %plan.plan_id, by = %caller.username, "resumed paused upgrade plan");
    Ok(Json(plan))
}

/// Returns the opaque directive `plan_id` sent to `clud` for the active phase.
/// Phase 1 uses `plan.plan_id` verbatim for backward compatibility; subsequent
/// phases append `:p<index>` so a retried result from phase N can never match
/// phase N+1.
#[must_use]
pub fn directive_plan_id(plan: &ClusterUpgradePlan) -> String {
    if plan.phase_index <= 1 {
        plan.plan_id.clone()
    } else {
        format!("{}:p{}", plan.plan_id, plan.phase_index)
    }
}

/// `POST /v1/nodes/{node_id}/upgrade/result` — called by `clud` after an
/// upgrade succeeds or rolls back locally.
pub async fn report_upgrade_result(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(node_id): AxumPath<String>,
    Json(req): Json<ReportUpgradeResultRequest>,
) -> Result<Json<ClusterUpgradePlan>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::NodeHeartbeat {
            node_id: node_id.clone(),
        },
    )?;

    let (mut plan, rev) = get_json_with_rev::<ClusterUpgradePlan>(
        state.store(),
        ACTIVE_UPGRADE_KEY,
    )
    .await?
    .ok_or_else(|| CtlError::NotFound("no active upgrade plan".into()))?;
    if plan.state != UpgradePlanState::Running {
        return Err(CtlError::Conflict(format!(
            "upgrade plan `{}` is currently {}, not accepting node results",
            plan.plan_id, plan.state
        )));
    }
    let expected_id = directive_plan_id(&plan);
    if expected_id != req.plan_id {
        return Err(CtlError::Conflict(format!(
            "upgrade result plan_id `{}` does not match active phase `{}`",
            req.plan_id, expected_id
        )));
    }

    let now = Utc::now();
    let (hostname, drain_nodes) =
        apply_node_upgrade_outcome(&mut plan, &node_id, &req, now)?;

    if drain_nodes && state.kubeconfig().is_some_and(Path::exists) {
        if let Err(err) =
            uncordon_k8s_node(state.kubeconfig(), &hostname).await
        {
            warn!(
                node = %hostname,
                error = %err,
                "post-upgrade uncordon warning"
            );
        }
    }

    plan.updated_at = now;
    if !req.succeeded {
        let status_word = if req.rolled_back {
            "rolled back"
        } else {
            "failed"
        };
        plan.state = UpgradePlanState::Paused;
        plan.pause_reason = Some(format!(
            "circuit breaker tripped: `{hostname}` {status_word} during upgrade"
        ));
        commit_plan_cas(&state, rev, &plan).await?;
        return Ok(Json(plan));
    }

    let all_done = plan
        .nodes
        .iter()
        .all(|n| n.phase == NodeUpgradePhase::Completed);
    if all_done {
        advance_after_phase_completed(&state, &mut plan, rev, now).await?;
    } else {
        commit_plan_cas(&state, rev, &plan).await?;
    }
    Ok(Json(plan))
}

async fn commit_plan_cas(
    state: &AppState,
    rev: i64,
    plan: &ClusterUpgradePlan,
) -> Result<(), CtlError> {
    if !compare_and_put_json(state.store(), ACTIVE_UPGRADE_KEY, rev, plan)
        .await?
    {
        return Err(CtlError::Conflict(format!(
            "upgrade plan `{}` was concurrently modified or aborted",
            plan.plan_id
        )));
    }
    Ok(())
}

async fn advance_after_phase_completed(
    state: &AppState,
    plan: &mut ClusterUpgradePlan,
    rev: i64,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let all_nodes = state.load_merged_nodes().await?;

    // If Phase 1 just finished rolling out a new `ucloud-node` release under
    // `converge_platform: true`, compute the remaining platform phases using
    // the newly running `ucloud-ctl`'s embedded Platform BOM!
    let finished_ucloud_deb = plan
        .targets
        .iter()
        .any(|t| t.component == UpgradeComponent::UcloudNodeDeb);
    if plan.converge_platform
        && finished_ucloud_deb
        && plan.pending_phases.is_empty()
    {
        let server_k8s = probe_k8s_server_version(state.kubeconfig()).await;
        let mut remaining =
            compute_platform_convergence_phases(&all_nodes, server_k8s);
        if let Some(force_drain) = plan.drain_override {
            for p in &mut remaining {
                p.drain_nodes = force_drain;
            }
        }
        if !remaining.is_empty() {
            plan.total_phases = plan.phase_index.max(1) + remaining.len();
            plan.pending_phases = remaining;
        }
    }

    let has_k8s = state.kubeconfig().is_some_and(Path::exists);
    if let Some(next_phase) = plan.pending_phases.first() {
        // Gate before any phase targeting `k3s` (even when `--drain false` is
        // set) so `cert-manager` and `Longhorn` converge cleanly between hops.
        if should_gate_addons_before_phase(next_phase, has_k8s) {
            plan.state = UpgradePlanState::WaitingAddons;
            plan.addon_wait_started_at = Some(now);
            plan.addon_wait_reason = Some(format!(
                "waiting for cert-manager and Longhorn convergence before {}",
                next_phase.label
            ));
            plan.updated_at = now;
            commit_plan_cas(state, rev, plan).await?;
            info!(
                plan_id = %plan.plan_id,
                next = %next_phase.label,
                "entered add-on convergence gate before next upgrade phase"
            );
            return Ok(());
        }
        launch_next_pending_phase(state, plan, rev, &all_nodes, now).await?;
        return Ok(());
    }

    // Final add-on convergence gate after the last phase of a platform
    // convergence plan (when Kubernetes is attached).
    if plan.converge_platform && has_k8s {
        if let Err(reason) =
            check_cluster_addons_converged(state, &all_nodes).await
        {
            plan.state = UpgradePlanState::WaitingAddons;
            plan.addon_wait_started_at = Some(now);
            plan.addon_wait_reason = Some(reason);
            plan.phase_label = Some("final add-on convergence".to_string());
            plan.updated_at = now;
            commit_plan_cas(state, rev, plan).await?;
            return Ok(());
        }
    }

    complete_upgrade_plan_cas(state, plan, rev, now).await
}

async fn launch_next_pending_phase(
    state: &AppState,
    plan: &mut ClusterUpgradePlan,
    rev: i64,
    all_nodes: &[ucloud_core::NodeRecord],
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let Some((next, ordered)) = pop_next_non_empty_convergence_phase(
        &mut plan.pending_phases,
        all_nodes,
        state.local_node_id(),
    ) else {
        return complete_upgrade_plan_cas(state, plan, rev, now).await;
    };
    plan.phase_index = plan.phase_index.saturating_add(1);
    plan.targets = next.targets;
    plan.drain_nodes = next.drain_nodes;
    plan.phase_label = Some(next.label.clone());
    plan.nodes = ordered;
    plan.state = UpgradePlanState::Running;
    plan.addon_wait_started_at = None;
    plan.addon_wait_reason = None;
    plan.updated_at = now;
    commit_plan_cas(state, rev, plan).await?;
    info!(
        plan_id = %plan.plan_id,
        phase = plan.phase_index,
        total = plan.total_phases,
        label = %next.label,
        nodes = plan.nodes.len(),
        "started next multi-phase cluster upgrade step"
    );
    Ok(())
}

async fn complete_upgrade_plan_cas(
    state: &AppState,
    plan: &mut ClusterUpgradePlan,
    rev: i64,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    plan.state = UpgradePlanState::Completed;
    plan.addon_wait_started_at = None;
    plan.addon_wait_reason = None;
    plan.updated_at = now;
    commit_plan_cas(state, rev, plan).await?;
    archive_and_clear_completed_plan(state, plan).await?;
    info!(plan_id = %plan.plan_id, "cluster zero-SSH upgrade plan completed");
    Ok(())
}

async fn archive_and_clear_completed_plan(
    state: &AppState,
    plan: &ClusterUpgradePlan,
) -> Result<(), CtlError> {
    put_json(state.store(), LAST_UPGRADE_KEY, plan).await?;
    if let Some((cur, cur_rev)) = get_json_with_rev::<ClusterUpgradePlan>(
        state.store(),
        ACTIVE_UPGRADE_KEY,
    )
    .await?
    {
        if cur.plan_id == plan.plan_id
            && cur.state == UpgradePlanState::Completed
        {
            let _ = state
                .store()
                .compare_and_delete(ACTIVE_UPGRADE_KEY, cur_rev)
                .await?;
        }
    }
    Ok(())
}

/// Returns `true` when an active upgrade plan must pause background
/// `cert-manager` and `Longhorn` reconciliation.
///
/// Allows reconciliation during `WaitingAddons` (so multi-phase upgrades
/// converge add-ons) and during an add-on-wait-timeout `Paused` plan (so a
/// slow add-on rollout can finish before the admin runs `retry`), while
/// blocking during active node rollouts (`Running`) or mid-rollout node
/// failures (`Paused` without `addon_wait_started_at`).
#[must_use]
pub fn upgrade_plan_blocks_addon_reconcile(
    plan: Option<&ClusterUpgradePlan>,
) -> bool {
    let Some(p) = plan else {
        return false;
    };
    match p.state {
        UpgradePlanState::Running => true,
        UpgradePlanState::Paused => p.addon_wait_started_at.is_none(),
        UpgradePlanState::WaitingAddons
        | UpgradePlanState::Completed
        | UpgradePlanState::Aborted => false,
    }
}

/// Background tick that advances any plan currently in
/// [`UpgradePlanState::WaitingAddons`] once `cert-manager` and `Longhorn` have
/// converged, trips the circuit breaker after 15 minutes, and finishes cleanup
/// for any stranded [`UpgradePlanState::Completed`] active plan.
///
/// Runs lock-free with etcd compare-and-swap (`get_json_with_rev` +
/// `compare_and_put_json` / `compare_and_delete`) so `kubectl` add-on probes
/// never stall node heartbeats or `clu upgrade abort`, and concurrent HA
/// controllers can never double-advance or resurrect an aborted plan.
pub async fn tick_upgrade_orchestrator(state: &AppState) {
    let Ok(Some((mut plan, rev))) = get_json_with_rev::<ClusterUpgradePlan>(
        state.store(),
        ACTIVE_UPGRADE_KEY,
    )
    .await
    else {
        return;
    };
    if plan.state == UpgradePlanState::Completed {
        let _ = archive_and_clear_completed_plan(state, &plan).await;
        return;
    }
    if plan.state != UpgradePlanState::WaitingAddons {
        return;
    }
    let Ok(all_nodes) = state.load_merged_nodes().await else {
        return;
    };
    let now = Utc::now();
    match check_cluster_addons_converged(state, &all_nodes).await {
        Ok(()) => {
            advance_waiting_plan_cas(state, &mut plan, rev, &all_nodes, now)
                .await;
        }
        Err(reason) => {
            handle_waiting_addons_pending_cas(
                state, &mut plan, rev, reason, now,
            )
            .await;
        }
    }
}

async fn advance_waiting_plan_cas(
    state: &AppState,
    plan: &mut ClusterUpgradePlan,
    rev: i64,
    all_nodes: &[ucloud_core::NodeRecord],
    now: DateTime<Utc>,
) {
    if plan.pending_phases.is_empty() {
        if complete_upgrade_plan_cas(state, plan, rev, now)
            .await
            .is_ok()
        {
            info!(
                plan_id = %plan.plan_id,
                "cluster zero-SSH upgrade plan completed after add-on convergence"
            );
        }
        return;
    }
    let Some((next, ordered)) = pop_next_non_empty_convergence_phase(
        &mut plan.pending_phases,
        all_nodes,
        state.local_node_id(),
    ) else {
        let _ = complete_upgrade_plan_cas(state, plan, rev, now).await;
        return;
    };
    plan.phase_index = plan.phase_index.saturating_add(1);
    plan.targets = next.targets;
    plan.drain_nodes = next.drain_nodes;
    plan.phase_label = Some(next.label.clone());
    plan.nodes = ordered;
    plan.state = UpgradePlanState::Running;
    plan.addon_wait_started_at = None;
    plan.addon_wait_reason = None;
    plan.updated_at = now;
    if compare_and_put_json(state.store(), ACTIVE_UPGRADE_KEY, rev, plan)
        .await
        .unwrap_or(false)
    {
        info!(
            plan_id = %plan.plan_id,
            phase = plan.phase_index,
            total = plan.total_phases,
            label = %next.label,
            nodes = plan.nodes.len(),
            "started next multi-phase cluster upgrade step"
        );
    }
}

async fn handle_waiting_addons_pending_cas(
    state: &AppState,
    plan: &mut ClusterUpgradePlan,
    rev: i64,
    reason: String,
    now: DateTime<Utc>,
) {
    let started = plan.addon_wait_started_at.unwrap_or(now);
    if (now - started).num_seconds() > ADDON_CONVERGENCE_TIMEOUT_SECS {
        plan.state = UpgradePlanState::Paused;
        plan.pause_reason = Some(format!(
            "circuit breaker tripped: add-on convergence timed out \
             (> {ADDON_CONVERGENCE_TIMEOUT_SECS}s): {reason}"
        ));
        plan.addon_wait_reason = Some(reason);
        plan.updated_at = now;
        if compare_and_put_json(state.store(), ACTIVE_UPGRADE_KEY, rev, plan)
            .await
            .unwrap_or(false)
        {
            warn!(
                plan_id = %plan.plan_id,
                "upgrade circuit breaker tripped waiting for add-on convergence"
            );
        }
    } else if plan.addon_wait_reason.as_deref() != Some(reason.as_str()) {
        plan.addon_wait_reason = Some(reason);
        plan.updated_at = now;
        let _ =
            compare_and_put_json(state.store(), ACTIVE_UPGRADE_KEY, rev, plan)
                .await;
    }
}

fn should_gate_addons_before_phase(
    phase: &UpgradePhaseSpec,
    has_k8s: bool,
) -> bool {
    has_k8s
        && phase
            .targets
            .iter()
            .any(|t| t.component == UpgradeComponent::K3s)
}

async fn check_cluster_addons_converged(
    state: &AppState,
    all_nodes: &[ucloud_core::NodeRecord],
) -> Result<(), String> {
    let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) else {
        return Ok(());
    };
    let Some(k8s_ver) = probe_k8s_server_version(Some(kc_path)).await else {
        return Err("waiting for k3s API server readiness".to_string());
    };
    check_cert_manager_converged(Some(kc_path), k8s_ver).await?;
    check_longhorn_converged(state, all_nodes, k8s_ver).await?;
    Ok(())
}

/// Computes the ordered remaining platform phases (`etcd` if behind, then each
/// required `k3s` minor step up to the embedded Platform BOM).
#[must_use]
pub fn compute_platform_convergence_phases(
    all_nodes: &[ucloud_core::NodeRecord],
    server_k8s: Option<(u32, u32)>,
) -> Vec<UpgradePhaseSpec> {
    let bom = platform_bom();
    let mut phases = Vec::new();

    // 1. Check ucloud-etcd across active controllers.
    let target_etcd = bom.etcd_target();
    let target_etcd_semver = parse_semver_triple(&target_etcd.version);
    let etcd_behind = all_nodes.iter().any(|n| {
        n.state != NodeState::Revoked
            && n.role == NodeRole::Controller
            && n.capabilities
                .etcd_version
                .as_deref()
                .and_then(parse_semver_triple)
                .zip(target_etcd_semver)
                .is_some_and(|(cur, tgt)| cur < tgt)
    });
    if etcd_behind {
        phases.push(UpgradePhaseSpec {
            label: format!("etcd {}", target_etcd.version),
            targets: vec![build_bom_etcd_target(target_etcd)],
            drain_nodes: false,
        });
    }

    // 2. Compute ordered k3s minor steps from lowest active node/server version.
    let mut min_mm = server_k8s;
    let mut min_triple: Option<(u32, u32, u32)> = None;
    for n in all_nodes {
        if n.state == NodeState::Revoked {
            continue;
        }
        if let Some(raw) = n.capabilities.k3s_version.as_deref() {
            if let Some(mm) = parse_k3s_node_version(raw) {
                min_mm = Some(min_mm.map_or(mm, |c| c.min(mm)));
            }
            if let Some(tr) = parse_k3s_node_semver(raw) {
                min_triple = Some(min_triple.map_or(tr, |c| c.min(tr)));
            }
        }
    }
    if let Some(cur_mm) = min_mm {
        for step in bom.k3s_upgrade_steps(cur_mm, min_triple) {
            phases.push(UpgradePhaseSpec {
                label: format!("k3s {}", step.version),
                targets: vec![build_bom_k3s_target(step)],
                drain_nodes: true,
            });
        }
    }

    phases
}

fn build_bom_etcd_target(rel: &PinnedBinaryRelease) -> UpgradeTarget {
    let mut artifacts = BTreeMap::new();
    for (arch, sha) in [
        ("amd64", rel.sha256_amd64.as_str()),
        ("arm64", rel.sha256_arm64.as_str()),
    ] {
        artifacts.insert(
            arch.to_string(),
            UpgradeArchArtifact {
                sha256: sha.to_string(),
                source: UpgradeArtifactSource::Url {
                    url: format!(
                        "https://github.com/etcd-io/etcd/releases/download/\
                         {ver}/etcd-{ver}-linux-{arch}.tar.gz",
                        ver = rel.version
                    ),
                },
            },
        );
    }
    UpgradeTarget {
        component: UpgradeComponent::Etcd,
        version: rel.version.clone(),
        artifacts,
    }
}

fn build_bom_k3s_target(rel: &PinnedBinaryRelease) -> UpgradeTarget {
    let encoded = rel.version.replace('+', "%2B");
    let mut artifacts = BTreeMap::new();
    for (arch, bin_name, sha) in [
        ("amd64", "k3s", rel.sha256_amd64.as_str()),
        ("arm64", "k3s-arm64", rel.sha256_arm64.as_str()),
    ] {
        artifacts.insert(
            arch.to_string(),
            UpgradeArchArtifact {
                sha256: sha.to_string(),
                source: UpgradeArtifactSource::Url {
                    url: format!(
                        "https://github.com/k3s-io/k3s/releases/download/\
                         {encoded}/{bin_name}"
                    ),
                },
            },
        );
    }
    UpgradeTarget {
        component: UpgradeComponent::K3s,
        version: rel.version.clone(),
        artifacts,
    }
}

fn format_targets_label(targets: &[UpgradeTarget]) -> String {
    targets
        .iter()
        .map(|t| format!("{} {}", t.component, t.version))
        .collect::<Vec<_>>()
        .join(", ")
}

fn apply_node_upgrade_outcome(
    plan: &mut ClusterUpgradePlan,
    node_id: &str,
    req: &ReportUpgradeResultRequest,
    now: DateTime<Utc>,
) -> Result<(String, bool), CtlError> {
    let entry = plan
        .nodes
        .iter_mut()
        .find(|n| n.node_id.as_str() == node_id)
        .ok_or_else(|| {
            CtlError::NotFound(format!(
                "node `{node_id}` not in upgrade plan `{}`",
                plan.plan_id
            ))
        })?;
    if entry.phase != NodeUpgradePhase::Applying {
        return Err(CtlError::Conflict(format!(
            "node `{}` is in phase {}, expected applying",
            entry.hostname, entry.phase
        )));
    }
    entry.finished_at = Some(now);
    if req.succeeded {
        entry.phase = NodeUpgradePhase::Completed;
        entry.error = None;
        entry.rolled_back = false;
        info!(
            plan_id = %plan.plan_id,
            node = %entry.hostname,
            versions = ?req.applied_versions,
            "node completed zero-SSH upgrade"
        );
    } else {
        entry.phase = if req.rolled_back {
            NodeUpgradePhase::RolledBack
        } else {
            NodeUpgradePhase::Failed
        };
        entry.rolled_back = req.rolled_back;
        let err_msg = req
            .error
            .clone()
            .unwrap_or_else(|| "unknown upgrade failure".to_string());
        entry.error = Some(err_msg.clone());
        warn!(
            plan_id = %plan.plan_id,
            node = %entry.hostname,
            rolled_back = req.rolled_back,
            error = %err_msg,
            "node upgrade failed; tripping cluster upgrade circuit breaker"
        );
    }
    Ok((entry.hostname.clone(), plan.drain_nodes))
}

/// Evaluates the active `ClusterUpgradePlan` during a node heartbeat,
/// enforcing controller-first ordering, HA quorum safety, worker concurrency
/// caps, and stuck-node circuit-breaking.
pub async fn evaluate_upgrade_for_heartbeat(
    state: &AppState,
    node_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<HeartbeatUpgradeDirective>, CtlError> {
    let guard = state.maintenance_guard().lock().await;
    let Some(mut plan) =
        get_json::<ClusterUpgradePlan>(state.store(), ACTIVE_UPGRADE_KEY)
            .await?
    else {
        return Ok(None);
    };
    if plan.state != UpgradePlanState::Running {
        return Ok(None);
    }

    if trip_timeout_breaker_if_stuck(state, &mut plan, now).await? {
        return Ok(None);
    }

    let Some(idx) = plan
        .nodes
        .iter()
        .position(|n| n.node_id.as_str() == node_id)
    else {
        return Ok(None);
    };

    match plan.nodes[idx].phase {
        NodeUpgradePhase::Applying => {
            return Ok(Some(HeartbeatUpgradeDirective {
                plan_id: directive_plan_id(&plan),
                targets: plan.targets,
            }));
        }
        NodeUpgradePhase::Pending => {}
        NodeUpgradePhase::Draining
        | NodeUpgradePhase::Completed
        | NodeUpgradePhase::RolledBack
        | NodeUpgradePhase::Failed => return Ok(None),
    }

    if !is_node_eligible_now(state, &plan, idx, now).await? {
        return Ok(None);
    }

    let hostname = plan.nodes[idx].hostname.clone();
    let plan_id = plan.plan_id.clone();
    let dir_plan_id = directive_plan_id(&plan);
    let targets = plan.targets.clone();
    let needs_drain =
        plan.drain_nodes && state.kubeconfig().is_some_and(Path::exists);

    if needs_drain {
        plan.nodes[idx].phase = NodeUpgradePhase::Draining;
        plan.nodes[idx].started_at = Some(now);
        plan.updated_at = now;
        put_json(state.store(), ACTIVE_UPGRADE_KEY, &plan).await?;
        drop(guard);
        spawn_upgrade_drain(
            state.clone(),
            plan_id,
            node_id.to_string(),
            hostname,
        );
        return Ok(None);
    }

    plan.nodes[idx].phase = NodeUpgradePhase::Applying;
    plan.nodes[idx].started_at = Some(now);
    plan.updated_at = now;
    put_json(state.store(), ACTIVE_UPGRADE_KEY, &plan).await?;
    info!(
        plan_id = %plan_id,
        node = %hostname,
        "granted zero-SSH upgrade lease to node"
    );
    Ok(Some(HeartbeatUpgradeDirective {
        plan_id: dir_plan_id,
        targets,
    }))
}

async fn trip_timeout_breaker_if_stuck(
    state: &AppState,
    plan: &mut ClusterUpgradePlan,
    now: DateTime<Utc>,
) -> Result<bool, CtlError> {
    let stuck = plan.nodes.iter().find(|n| {
        matches!(
            n.phase,
            NodeUpgradePhase::Draining | NodeUpgradePhase::Applying
        ) && n.started_at.is_some_and(|t| {
            (now - t).num_seconds() > UPGRADE_NODE_TIMEOUT_SECS
        })
    });
    let Some(stuck_node) = stuck.cloned() else {
        return Ok(false);
    };
    plan.state = UpgradePlanState::Paused;
    plan.pause_reason = Some(format!(
        "circuit breaker tripped: `{}` timed out in phase {} (> {}s)",
        stuck_node.hostname, stuck_node.phase, UPGRADE_NODE_TIMEOUT_SECS
    ));
    plan.updated_at = now;
    put_json(state.store(), ACTIVE_UPGRADE_KEY, plan).await?;
    warn!(
        plan_id = %plan.plan_id,
        node = %stuck_node.hostname,
        "upgrade circuit breaker tripped on node timeout"
    );
    Ok(true)
}

async fn is_node_eligible_now(
    state: &AppState,
    plan: &ClusterUpgradePlan,
    idx: usize,
    now: DateTime<Utc>,
) -> Result<bool, CtlError> {
    let controllers_pending = plan.nodes.iter().any(|n| {
        n.role == NodeRole::Controller
            && n.phase != NodeUpgradePhase::Completed
    });

    if controllers_pending {
        if plan.nodes[idx].role != NodeRole::Controller {
            return Ok(false);
        }
        let any_ctrl_in_flight = plan.nodes.iter().any(|n| {
            n.role == NodeRole::Controller
                && matches!(
                    n.phase,
                    NodeUpgradePhase::Draining | NodeUpgradePhase::Applying
                )
        });
        if any_ctrl_in_flight {
            return Ok(false);
        }
        // Strict deterministic order: first Pending controller in queue.
        let first_pending = plan.nodes.iter().position(|n| {
            n.role == NodeRole::Controller
                && n.phase == NodeUpgradePhase::Pending
        });
        if first_pending != Some(idx) {
            return Ok(false);
        }
        return controllers_quorum_healthy_for_upgrade(state, now).await;
    }

    // All controllers completed — enforce worker concurrency limit.
    let max_concurrent =
        usize::from(state.config().maintenance.max_concurrent_nodes.max(1));
    let in_flight = plan
        .nodes
        .iter()
        .filter(|n| {
            matches!(
                n.phase,
                NodeUpgradePhase::Draining | NodeUpgradePhase::Applying
            )
        })
        .count();
    if in_flight >= max_concurrent {
        return Ok(false);
    }
    let first_pending = plan
        .nodes
        .iter()
        .position(|n| n.phase == NodeUpgradePhase::Pending);
    Ok(first_pending == Some(idx))
}

async fn controllers_quorum_healthy_for_upgrade(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<bool, CtlError> {
    let manifest = state.current_manifest().await?;
    if manifest.authoritative.governance.ha_mode != HaMode::Ha {
        return Ok(true);
    }
    let all_nodes = state.load_merged_nodes().await?;
    let active_ctrls: Vec<_> = all_nodes
        .iter()
        .filter(|n| {
            n.role == NodeRole::Controller && n.state != NodeState::Revoked
        })
        .collect();
    if active_ctrls.len() <= 1 {
        return Ok(true);
    }
    let ready_ctrls = active_ctrls
        .iter()
        .filter(|n| {
            effective_node_state(n, now, state.local_node_id())
                == NodeState::Ready
        })
        .count();
    // Taking 1 controller down must still leave strict majority (> N/2).
    let surviving_if_one_upgrades = ready_ctrls.saturating_sub(1);
    let quorum_needed = (active_ctrls.len() / 2) + 1;
    Ok(ready_ctrls == active_ctrls.len()
        && surviving_if_one_upgrades >= quorum_needed)
}

fn spawn_upgrade_drain(
    state: AppState,
    plan_id: String,
    node_id: String,
    hostname: String,
) {
    tokio::spawn(async move {
        let kc = state.kubeconfig();
        let drain_res = match cordon_k8s_node(kc, &hostname).await {
            Ok(()) => drain_k8s_node(kc, &hostname, false, 120).await,
            Err(e) => Err(e),
        };
        if drain_res.is_err() {
            let _ = uncordon_k8s_node(kc, &hostname).await;
        }
        let Ok(Some((mut plan, rev))) =
            get_json_with_rev::<ClusterUpgradePlan>(
                state.store(),
                ACTIVE_UPGRADE_KEY,
            )
            .await
        else {
            return;
        };
        if plan.plan_id != plan_id || plan.state != UpgradePlanState::Running {
            return;
        }
        let Some(entry) = plan
            .nodes
            .iter_mut()
            .find(|n| n.node_id.as_str() == node_id)
        else {
            return;
        };
        match drain_res {
            Ok(()) => {
                entry.phase = NodeUpgradePhase::Applying;
                plan.updated_at = Utc::now();
                if compare_and_put_json(
                    state.store(),
                    ACTIVE_UPGRADE_KEY,
                    rev,
                    &plan,
                )
                .await
                .unwrap_or(false)
                {
                    info!(
                        plan_id = %plan_id,
                        node = %hostname,
                        "drained node cleanly; ready for zero-SSH upgrade apply"
                    );
                }
            }
            Err(err) => {
                entry.phase = NodeUpgradePhase::Failed;
                entry.error = Some(format!("pre-upgrade drain failed: {err}"));
                entry.finished_at = Some(Utc::now());
                plan.state = UpgradePlanState::Paused;
                plan.pause_reason = Some(format!(
                    "pre-upgrade drain failed on `{hostname}`: {err}"
                ));
                plan.updated_at = Utc::now();
                if compare_and_put_json(
                    state.store(),
                    ACTIVE_UPGRADE_KEY,
                    rev,
                    &plan,
                )
                .await
                .unwrap_or(false)
                {
                    warn!(
                        plan_id = %plan_id,
                        node = %hostname,
                        error = %err,
                        "pre-upgrade drain failed; paused cluster upgrade plan"
                    );
                }
            }
        }
    });
}

fn node_needs_convergence_targets(
    node: &ucloud_core::NodeRecord,
    targets: &[UpgradeTarget],
) -> bool {
    targets.iter().any(|t| match t.component {
        UpgradeComponent::Etcd => {
            if node.role != NodeRole::Controller {
                return false;
            }
            match (
                node.capabilities
                    .etcd_version
                    .as_deref()
                    .and_then(parse_semver_triple),
                parse_semver_triple(&t.version),
            ) {
                (Some(cur), Some(tgt)) => cur < tgt,
                _ => true,
            }
        }
        UpgradeComponent::K3s => {
            match (
                node.capabilities
                    .k3s_version
                    .as_deref()
                    .and_then(parse_k3s_node_semver),
                parse_k3s_node_semver(&t.version),
            ) {
                (Some(cur), Some(tgt)) => cur < tgt,
                _ => true,
            }
        }
        UpgradeComponent::UcloudNodeDeb => {
            match (
                node.capabilities
                    .ucloud_version
                    .as_deref()
                    .and_then(parse_semver_triple),
                parse_semver_triple(&t.version),
            ) {
                (Some(cur), Some(tgt)) => cur < tgt,
                _ => true,
            }
        }
    })
}

fn build_convergence_upgrade_queue(
    all_nodes: &[ucloud_core::NodeRecord],
    local_node_id: Option<&ucloud_core::NodeId>,
    targets: &[UpgradeTarget],
) -> Vec<NodeUpgradeProgress> {
    let controllers_only = targets
        .iter()
        .all(|t| t.component == UpgradeComponent::Etcd);
    let eligible: Vec<ucloud_core::NodeRecord> = all_nodes
        .iter()
        .filter(|n| {
            n.state != NodeState::Revoked
                && (!controllers_only || n.role == NodeRole::Controller)
                && node_needs_convergence_targets(n, targets)
        })
        .cloned()
        .collect();
    build_ordered_upgrade_queue(&eligible, local_node_id, controllers_only)
}

fn pop_next_non_empty_convergence_phase(
    pending_phases: &mut Vec<UpgradePhaseSpec>,
    all_nodes: &[ucloud_core::NodeRecord],
    local_node_id: Option<&ucloud_core::NodeId>,
) -> Option<(UpgradePhaseSpec, Vec<NodeUpgradeProgress>)> {
    while !pending_phases.is_empty() {
        let next = pending_phases.remove(0);
        let ordered = build_convergence_upgrade_queue(
            all_nodes,
            local_node_id,
            &next.targets,
        );
        if !ordered.is_empty() {
            return Some((next, ordered));
        }
    }
    None
}

fn build_ordered_upgrade_queue(
    all_nodes: &[ucloud_core::NodeRecord],
    local_node_id: Option<&ucloud_core::NodeId>,
    controllers_only: bool,
) -> Vec<NodeUpgradeProgress> {
    let mut peer_ctrls = Vec::new();
    let mut self_ctrl = Vec::new();
    let mut workers = Vec::new();

    for n in all_nodes {
        if n.state == NodeState::Revoked {
            continue;
        }
        if controllers_only && n.role != NodeRole::Controller {
            continue;
        }
        let item = NodeUpgradeProgress {
            node_id: n.node_id.clone(),
            hostname: n.hostname.clone(),
            role: n.role,
            phase: NodeUpgradePhase::Pending,
            started_at: None,
            finished_at: None,
            error: None,
            rolled_back: false,
        };
        match n.role {
            NodeRole::Controller => {
                if local_node_id.is_some_and(|id| id == &n.node_id) {
                    self_ctrl.push(item);
                } else {
                    peer_ctrls.push(item);
                }
            }
            NodeRole::Worker => workers.push(item),
        }
    }
    peer_ctrls.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    workers.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    peer_ctrls.extend(self_ctrl);
    peer_ctrls.extend(workers);
    peer_ctrls
}

fn validate_upgrade_targets(
    targets: &[UpgradeTarget],
    artifacts_dir: &Path,
) -> Result<(), CtlError> {
    if targets.is_empty() {
        return Err(CtlError::BadRequest(
            "upgrade plan must specify at least one target component".into(),
        ));
    }
    for t in targets {
        if t.version.trim().is_empty() {
            return Err(CtlError::BadRequest(format!(
                "target version for `{}` cannot be empty",
                t.component
            )));
        }
        if t.artifacts.is_empty() {
            return Err(CtlError::BadRequest(format!(
                "target `{}` must include at least one architecture artifact",
                t.component
            )));
        }
        for (arch, art) in &t.artifacts {
            if !matches!(arch.as_str(), "amd64" | "arm64") {
                return Err(CtlError::BadRequest(format!(
                    "unsupported architecture `{arch}` (expected amd64 or arm64)"
                )));
            }
            if !is_valid_sha256_hex(&art.sha256) {
                return Err(CtlError::BadRequest(format!(
                    "invalid SHA-256 digest for `{}` ({arch})",
                    t.component
                )));
            }
            match &art.source {
                UpgradeArtifactSource::Staged { artifact_id } => {
                    if !is_valid_sha256_hex(artifact_id)
                        || artifact_id != &art.sha256
                    {
                        return Err(CtlError::BadRequest(format!(
                            "staged artifact_id must match SHA-256 digest for \
                             `{}` ({arch})",
                            t.component
                        )));
                    }
                    let path =
                        artifacts_dir.join(format!("{artifact_id}.bin"));
                    if !path.is_file() {
                        return Err(CtlError::BadRequest(format!(
                            "staged artifact `{artifact_id}` not found on \
                             controller; upload via `/v1/upgrades/stage` first"
                        )));
                    }
                }
                UpgradeArtifactSource::Url { url } => {
                    if !url.starts_with("https://") {
                        return Err(CtlError::BadRequest(format!(
                            "upgrade artifact URL must use https:// (got `{url}`)"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Enforces Kubernetes's requirement that `k3s` upgrades step at most one
/// minor version at a time (e.g. `1.31 -> 1.32`, never `1.31 -> 1.34`) and
/// never downgrade minor versions.
pub fn validate_k3s_minor_step(
    current: (u32, u32),
    target_version: &str,
) -> Result<(), String> {
    let Some(target) = parse_k8s_major_minor(target_version) else {
        return Err(format!(
            "cannot parse target k3s version `{target_version}` (expected e.g. `v1.32.13+k3s1`)"
        ));
    };
    if target.0 != current.0 {
        return Err(format!(
            "k3s major version change from v{}.{} to `{target_version}` is not supported",
            current.0, current.1
        ));
    }
    if target.1 < current.1 {
        return Err(format!(
            "k3s minor downgrade from v{}.{} to `{target_version}` is not supported",
            current.0, current.1
        ));
    }
    if target.1 > current.1 + 1 {
        return Err(format!(
            "k3s upgrade from v{}.{} to `{target_version}` skips minor versions; \
             Kubernetes requires stepping one minor version at a time \
             (upgrade to v{}.{}.x first)",
            current.0,
            current.1,
            current.0,
            current.1 + 1
        ));
    }
    Ok(())
}

/// Validates a `k3s` upgrade target against every active Kubernetes
/// `(major, minor)` version observed in the cluster (blocking both `> +1`
/// minor skips on lagging nodes and minor downgrades on already-upgraded
/// controllers/nodes).
pub fn validate_k3s_upgrade_against_versions(
    observed: &[(u32, u32)],
    target_version: &str,
) -> Result<(), String> {
    for &ver in observed {
        validate_k3s_minor_step(ver, target_version)?;
    }
    Ok(())
}

fn collect_observed_k3s_versions(
    server_ver: Option<(u32, u32)>,
    all_nodes: &[ucloud_core::NodeRecord],
) -> Vec<(u32, u32)> {
    let mut versions = Vec::new();
    if let Some(v) = server_ver {
        versions.push(v);
    }
    for node in all_nodes {
        if node.state == NodeState::Revoked {
            continue;
        }
        if let Some(v) = node
            .capabilities
            .k3s_version
            .as_deref()
            .and_then(parse_k3s_node_version)
        {
            if !versions.contains(&v) {
                versions.push(v);
            }
        }
    }
    versions
}

/// Validates any `K3s` upgrade target against both the live Kubernetes API
/// server version and all active enrolled nodes' reported `k3s` versions.
async fn validate_k3s_upgrade_step_for_cluster(
    state: &AppState,
    all_nodes: &[ucloud_core::NodeRecord],
    targets: &[UpgradeTarget],
) -> Result<(), CtlError> {
    let k3s_targets: Vec<&UpgradeTarget> = targets
        .iter()
        .filter(|t| t.component == UpgradeComponent::K3s)
        .collect();
    if k3s_targets.is_empty() {
        return Ok(());
    }

    let server_ver = probe_k8s_server_version(state.kubeconfig()).await;
    let observed = collect_observed_k3s_versions(server_ver, all_nodes);
    for target in k3s_targets {
        validate_k3s_upgrade_against_versions(&observed, &target.version)
            .map_err(CtlError::BadRequest)?;
    }
    Ok(())
}

fn write_artifact_atomic(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp =
        parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)?;
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    drop(f);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k3s_minor_step_guard_allows_patch_and_plus_one_rejects_skips() {
        assert!(validate_k3s_minor_step((1, 31), "v1.31.9+k3s1").is_ok());
        assert!(validate_k3s_minor_step((1, 31), "v1.32.13+k3s1").is_ok());
        assert!(validate_k3s_minor_step((1, 36), "v1.37.4+k3s1").is_ok());

        let skip_err =
            validate_k3s_minor_step((1, 31), "v1.33.13+k3s2").unwrap_err();
        assert!(skip_err.contains("skips minor versions"));
        assert!(skip_err.contains("v1.32.x"));

        let down_err =
            validate_k3s_minor_step((1, 34), "v1.33.13+k3s2").unwrap_err();
        assert!(down_err.contains("downgrade"));

        let major_err =
            validate_k3s_minor_step((1, 37), "v2.0.0+k3s1").unwrap_err();
        assert!(major_err.contains("major version"));

        assert!(validate_k3s_minor_step((1, 31), "bogus").is_err());
    }

    fn make_test_node(
        name: &str,
        state: NodeState,
        ver: &str,
    ) -> ucloud_core::NodeRecord {
        use std::net::Ipv4Addr;
        use ucloud_core::{ClusterId, NodeCapabilities, NodeId, NodeRecord};

        NodeRecord {
            node_id: NodeId::new(),
            cluster_id: ClusterId::new(),
            hostname: name.to_string(),
            role: NodeRole::Worker,
            state,
            wireguard_ip: Ipv4Addr::new(10, 90, 0, 10),
            wireguard_pubkey: "pk".to_string(),
            endpoint: None,
            capabilities: NodeCapabilities {
                k3s_version: Some(ver.to_string()),
                ..NodeCapabilities::default()
            },
            enrolled_at: Utc::now(),
            last_seen: Utc::now(),
            boot_id: None,
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            cordoned: false,
            reboot_requested_at: None,
            reboot_force: false,
            site: "default".to_string(),
            site_settled: false,
        }
    }

    #[test]
    fn k3s_guard_handles_real_node_lines_mixed_versions_and_revoked_nodes() {
        let make_node = make_test_node;

        let nodes = vec![
            make_node(
                "ctrl1",
                NodeState::Ready,
                "k3s version v1.32.13+k3s1 (abcdef01)",
            ),
            make_node(
                "worker1",
                NodeState::Ready,
                "k3s version v1.31.6+k3s1 (15f95273)",
            ),
            make_node(
                "revoked-old",
                NodeState::Revoked,
                "k3s version v1.28.0+k3s1 (00000000)",
            ),
        ];

        let observed = collect_observed_k3s_versions(Some((1, 32)), &nodes);
        assert_eq!(observed, vec![(1, 32), (1, 31)]);
        // Completing the 1.32 upgrade is allowed.
        assert!(validate_k3s_upgrade_against_versions(
            &observed,
            "v1.32.13+k3s1"
        )
        .is_ok());
        // Jumping to 1.33 is rejected because worker1 is still on 1.31.
        assert!(validate_k3s_upgrade_against_versions(
            &observed,
            "v1.33.13+k3s2"
        )
        .is_err());
        // Downgrading ctrl1 (1.32) back to 1.31 is rejected.
        assert!(validate_k3s_upgrade_against_versions(
            &observed,
            "v1.31.6+k3s1"
        )
        .is_err());

        // Platform convergence phases from v1.31 + lagging etcd v3.5.17:
        let mut ctrl = make_node(
            "node1",
            NodeState::Ready,
            "k3s version v1.31.6+k3s1 (15f95273)",
        );
        ctrl.role = NodeRole::Controller;
        ctrl.capabilities.etcd_version = Some("v3.5.17".into());
        let phases = compute_platform_convergence_phases(
            &[ctrl.clone(), nodes[1].clone()],
            Some((1, 31)),
        );
        assert_eq!(phases.len(), 7);
        assert_eq!(phases[0].targets[0].component, UpgradeComponent::Etcd);
        assert!(!phases[0].drain_nodes);
        assert_eq!(phases[1].targets[0].version, "v1.32.13+k3s1");
        assert!(phases[1].drain_nodes);
        assert_eq!(phases[6].targets[0].version, "v1.37.4+k3s1");

        // When etcd is already current, only the 6 k3s hops are queued.
        ctrl.capabilities.etcd_version = Some("v3.5.37".into());
        let k3s_only = compute_platform_convergence_phases(
            &[ctrl, nodes[1].clone()],
            Some((1, 31)),
        );
        assert_eq!(k3s_only.len(), 6);
        assert_eq!(k3s_only[0].targets[0].component, UpgradeComponent::K3s);

        // Finding 2: k3s phases gate add-on convergence even when drain=false,
        // while etcd phases do not require a Kubernetes add-on gate.
        let mut k3s_no_drain = k3s_only[0].clone();
        k3s_no_drain.drain_nodes = false;
        assert!(should_gate_addons_before_phase(&k3s_no_drain, true));
        assert!(!should_gate_addons_before_phase(&k3s_no_drain, false));
        assert!(!should_gate_addons_before_phase(&phases[0], true));
    }

    #[test]
    fn convergence_queue_filters_newer_minors_patches_and_etcd() {
        let mut ctrl_old = make_test_node(
            "ctrl-old",
            NodeState::Ready,
            "k3s version v1.31.6+k3s1 (15f95273)",
        );
        ctrl_old.role = NodeRole::Controller;
        ctrl_old.capabilities.etcd_version = Some("v3.5.17".into());

        let mut ctrl_new = make_test_node(
            "ctrl-new",
            NodeState::Ready,
            "k3s version v1.34.15+k3s1 (newerpatch)",
        );
        ctrl_new.role = NodeRole::Controller;
        ctrl_new.capabilities.etcd_version = Some("v3.5.37".into());

        let worker_bom = make_test_node(
            "worker-bom",
            NodeState::Ready,
            "k3s version v1.37.4+k3s1 (cafebabe)",
        );
        let fleet = vec![ctrl_old, ctrl_new, worker_bom];
        let phases =
            compute_platform_convergence_phases(&fleet, Some((1, 31)));

        // etcd phase only queues ctrl-old (ctrl-new already on v3.5.37).
        let etcd_q =
            build_convergence_upgrade_queue(&fleet, None, &phases[0].targets);
        assert_eq!(etcd_q.len(), 1);
        assert_eq!(etcd_q[0].hostname, "ctrl-old");

        // k3s v1.34.13 phase only queues ctrl-old (skips v1.34.15 newer patch
        // and v1.37.4 worker-bom).
        let p134 = phases
            .iter()
            .find(|p| p.targets[0].version.starts_with("v1.34."))
            .unwrap();
        let q134 =
            build_convergence_upgrade_queue(&fleet, None, &p134.targets);
        assert_eq!(q134.len(), 1);
        assert_eq!(q134[0].hostname, "ctrl-old");

        // k3s v1.35.12 phase queues ctrl-old and ctrl-new (v1.34.15 < v1.35.12),
        // still skipping worker-bom (v1.37.4).
        let p135 = phases
            .iter()
            .find(|p| p.targets[0].version.starts_with("v1.35."))
            .unwrap();
        let q135 =
            build_convergence_upgrade_queue(&fleet, None, &p135.targets);
        let names135: Vec<&str> =
            q135.iter().map(|n| n.hostname.as_str()).collect();
        assert_eq!(names135, vec!["ctrl-new", "ctrl-old"]);
    }

    #[tokio::test]
    async fn tick_cleans_up_stranded_completed_plan_without_maintenance_lock()
    {
        use std::sync::Arc;
        use ucloud_bundle::init_organization;
        use ucloud_core::ClusterConfig;

        use crate::store::MemoryStore;

        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let store = Arc::new(MemoryStore::default());
        let state = AppState::seed_from_bundle(
            store.clone(),
            &init.bootstrap_bundle,
            None,
        )
        .await
        .unwrap();

        let completed = empty_convergence_plan(
            UpgradePlanState::Completed,
            "alice".to_string(),
            Utc::now(),
            1,
            1,
            "done",
        );
        put_json(state.store(), ACTIVE_UPGRADE_KEY, &completed)
            .await
            .unwrap();

        // Finding 12: holding `maintenance_guard` (as heartbeats/abort do) must
        // NOT block `tick_upgrade_orchestrator`.
        let _held = state.maintenance_guard().lock().await;
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            tick_upgrade_orchestrator(&state),
        )
        .await
        .expect(
            "tick_upgrade_orchestrator must not deadlock on maintenance_guard",
        );

        // Finding 11: stranded Completed active plan is archived & cleared.
        assert!(
            get_json::<ClusterUpgradePlan>(state.store(), ACTIVE_UPGRADE_KEY)
                .await
                .unwrap()
                .is_none(),
            "stranded Completed plan must be removed from ACTIVE_UPGRADE_KEY"
        );
        let archived =
            get_json::<ClusterUpgradePlan>(state.store(), LAST_UPGRADE_KEY)
                .await
                .unwrap()
                .expect("completed plan must be archived to LAST_UPGRADE_KEY");
        assert_eq!(archived.plan_id, completed.plan_id);
    }

    #[tokio::test]
    async fn stale_rev_cannot_resurrect_aborted_plan_on_completion() {
        use std::sync::Arc;
        use ucloud_bundle::init_organization;
        use ucloud_core::ClusterConfig;

        use crate::store::MemoryStore;

        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let store = Arc::new(MemoryStore::default());
        let state = AppState::seed_from_bundle(
            store.clone(),
            &init.bootstrap_bundle,
            None,
        )
        .await
        .unwrap();

        let running = empty_convergence_plan(
            UpgradePlanState::Running,
            "alice".to_string(),
            Utc::now(),
            1,
            1,
            "k3s v1.37.4+k3s1",
        );
        put_json(state.store(), ACTIVE_UPGRADE_KEY, &running)
            .await
            .unwrap();
        let (mut controller_a_copy, stale_rev) =
            get_json_with_rev::<ClusterUpgradePlan>(
                state.store(),
                ACTIVE_UPGRADE_KEY,
            )
            .await
            .unwrap()
            .unwrap();

        // Simulate controller B handling `clu upgrade abort` concurrently.
        let mut aborted = controller_a_copy.clone();
        aborted.state = UpgradePlanState::Aborted;
        assert!(state
            .store()
            .compare_and_delete(ACTIVE_UPGRADE_KEY, stale_rev)
            .await
            .unwrap());
        put_json(state.store(), LAST_UPGRADE_KEY, &aborted)
            .await
            .unwrap();

        // Controller A's delayed completion MUST fail with Conflict and MUST
        // NOT resurrect ACTIVE_UPGRADE_KEY or overwrite LAST_UPGRADE_KEY!
        let err = complete_upgrade_plan_cas(
            &state,
            &mut controller_a_copy,
            stale_rev,
            Utc::now(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, CtlError::Conflict(_)));
        assert!(get_json::<ClusterUpgradePlan>(
            state.store(),
            ACTIVE_UPGRADE_KEY
        )
        .await
        .unwrap()
        .is_none());
        let last =
            get_json::<ClusterUpgradePlan>(state.store(), LAST_UPGRADE_KEY)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(last.state, UpgradePlanState::Aborted);
    }

    #[test]
    fn addon_reconciler_blocks_on_running_and_node_paused_plans() {
        assert!(!upgrade_plan_blocks_addon_reconcile(None));

        let mut plan = empty_convergence_plan(
            UpgradePlanState::Running,
            "alice".into(),
            Utc::now(),
            1,
            2,
            "k3s v1.34.13+k3s1",
        );
        assert!(upgrade_plan_blocks_addon_reconcile(Some(&plan)));

        // Node rollout failure pauses the plan -> must still block add-ons!
        plan.state = UpgradePlanState::Paused;
        plan.addon_wait_started_at = None;
        assert!(upgrade_plan_blocks_addon_reconcile(Some(&plan)));

        // Explicit WaitingAddons -> allow reconcilers to converge add-ons.
        plan.state = UpgradePlanState::WaitingAddons;
        plan.addon_wait_started_at = Some(Utc::now());
        assert!(!upgrade_plan_blocks_addon_reconcile(Some(&plan)));

        // Paused due to add-on wait timeout -> allow slow rollout to finish.
        plan.state = UpgradePlanState::Paused;
        assert!(!upgrade_plan_blocks_addon_reconcile(Some(&plan)));

        plan.state = UpgradePlanState::Completed;
        assert!(!upgrade_plan_blocks_addon_reconcile(Some(&plan)));
        plan.state = UpgradePlanState::Aborted;
        assert!(!upgrade_plan_blocks_addon_reconcile(Some(&plan)));
    }
}
