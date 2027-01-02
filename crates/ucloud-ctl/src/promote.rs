//! Zero-SSH in-place worker -> HA controller promotion state machine.
//!
//! Drives the entire CSR generation, Org-Root signing, `ucloud-etcd` Raft
//! learner join, WireGuard PSK sync, and `k3s-agent` -> `k3s server`
//! transition strictly over existing mTLS + WireGuard `wg0` heartbeats so
//! break-glass SSH (`TCP 22`) never needs to be unsealed.

use std::collections::BTreeMap;

use aws_lc_rs::digest::{digest, SHA256};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::{Extension, Json};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rand::RngExt;
use tracing::{info, warn};
use ucloud_api::{
    CommitNodePromoteRequest, HeartbeatPromotionDirective,
    NodePromotionRecord, NodePromotionStatusResponse, PromotionPhase,
    ReportPromotionResultRequest, SubmitPromotionCsrsRequest,
};
use ucloud_bundle::{ControllerApplyPayload, HaControllerJoinInfo};
use ucloud_core::{
    authorize, Action, HaMode, NodeId, NodeRecord, NodeRole, NodeState,
};
use ucloud_manifest::GlobalManifest;

use crate::departure::refuse_if_leaving;
use crate::k8s::{cordon_k8s_node, drain_k8s_node, uncordon_k8s_node};
use crate::maintenance::lock_key;
use crate::server::{
    authenticate_caller, sync_controller_acme_endpoints, PeerClientCert,
};
use crate::state::AppState;
use crate::store::{
    compare_and_put_json, get_json, get_json_with_rev, list_json, put_json,
};
use crate::CtlError;

pub fn promotion_key(node_id: &str) -> String {
    format!("/ucloud/promotions/{node_id}")
}

/// Returns the active heartbeat promotion directive for `node_id`, if any.
pub async fn load_heartbeat_promotion_directive(
    state: &AppState,
    node_id: &str,
) -> Result<Option<HeartbeatPromotionDirective>, CtlError> {
    let Some(rec) = get_json::<NodePromotionRecord>(
        state.store(),
        &promotion_key(node_id),
    )
    .await?
    else {
        return Ok(None);
    };
    let directive = match rec.phase {
        PromotionPhase::KeygenRequested => {
            Some(HeartbeatPromotionDirective::GenerateCsrs {
                org_id: state.org_id().clone(),
                hostname: rec.hostname,
            })
        }
        PromotionPhase::ApplyReady => {
            match (rec.apply_payload, rec.ctl_binary_sha256) {
                (Some(payload), Some(ctl_binary_sha256)) => {
                    Some(HeartbeatPromotionDirective::ApplyController {
                        payload,
                        ctl_binary_sha256,
                    })
                }
                _ => None,
            }
        }
        PromotionPhase::CsrsReady
        | PromotionPhase::Completed
        | PromotionPhase::Failed => None,
    };
    Ok(directive)
}

/// `POST /v1/nodes/{node_id}/promote/begin` — elevated human `OrgAdmin`
/// requests local CA CSR generation on a healthy worker node.
pub async fn begin_node_promote(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
) -> Result<Json<NodePromotionStatusResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::EnableHa)?;

    let manifest = state.current_manifest().await?;
    if manifest.authoritative.governance.ha_mode != HaMode::Ha {
        return Err(CtlError::BadRequest(
            "Cluster 0 is in single-node mode; flip `ha_mode = ha` via \
             `clu sudo clu cluster enable-ha` first"
                .into(),
        ));
    }

    let node = load_promotable_worker(&state, &node_id).await?;
    refuse_if_leaving(&state, &node).await?;
    if get_json::<serde_json::Value>(state.store(), &lock_key(&node.node_id))
        .await?
        .is_some()
    {
        return Err(CtlError::Conflict(format!(
            "node `{}` has an active reboot lock; wait for maintenance to \
             complete before promoting",
            node.hostname
        )));
    }

    let ctl_sha = current_ctl_binary_sha256()?;
    let key = promotion_key(&node_id);
    if let Some(existing) =
        get_json::<NodePromotionRecord>(state.store(), &key).await?
    {
        if matches!(
            existing.phase,
            PromotionPhase::KeygenRequested | PromotionPhase::CsrsReady
        ) {
            return Ok(Json(NodePromotionStatusResponse {
                record: existing,
                node,
                config: state.config().clone(),
            }));
        }
    }

    let now = Utc::now();
    let record = NodePromotionRecord {
        node_id: node.node_id.clone(),
        hostname: node.hostname.clone(),
        phase: PromotionPhase::KeygenRequested,
        requested_by: caller.username,
        requested_at: now,
        updated_at: now,
        csr_report: None,
        apply_payload: None,
        ctl_binary_sha256: Some(ctl_sha),
        error: None,
    };
    put_json(state.store(), &key, &record).await?;
    info!(
        node = %node.hostname,
        node_id = %node.node_id,
        "initiated zero-SSH worker -> controller HA promotion"
    );
    Ok(Json(NodePromotionStatusResponse {
        record,
        node,
        config: state.config().clone(),
    }))
}

/// `GET /v1/nodes/{node_id}/promote` — poll promotion status and CSR report.
pub async fn get_node_promote_status(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
) -> Result<Json<NodePromotionStatusResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let node: NodeRecord =
        get_json(state.store(), &format!("/ucloud/nodes/{node_id}"))
            .await?
            .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    let mut record: NodePromotionRecord =
        get_json(state.store(), &promotion_key(&node_id))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!(
                    "no active promotion for node `{node_id}`"
                ))
            })?;
    // Never leak sensitive k3s_token/peer_psks in status polling responses.
    record.apply_payload = None;
    Ok(Json(NodePromotionStatusResponse {
        record,
        node,
        config: state.config().clone(),
    }))
}

/// `POST /v1/nodes/{node_id}/promote/csrs` — called by the worker's `clud`
/// daemon over node mTLS after generating local CA private keys.
pub async fn submit_promotion_csrs(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<SubmitPromotionCsrsRequest>,
) -> Result<Json<NodePromotionRecord>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::NodeHeartbeat {
            node_id: node_id.clone(),
        },
    )?;

    let node = load_promotable_worker(&state, &node_id).await?;
    if req.csr_report.org_id != *state.org_id()
        || req.csr_report.hostname != node.hostname
    {
        return Err(CtlError::BadRequest(
            "CSR report org_id or hostname does not match target worker"
                .into(),
        ));
    }

    let key = promotion_key(&node_id);
    let mut record: NodePromotionRecord =
        get_json(state.store(), &key).await?.ok_or_else(|| {
            CtlError::NotFound(format!(
                "no active promotion for node `{node_id}`"
            ))
        })?;
    if record.phase != PromotionPhase::KeygenRequested {
        return Err(CtlError::Conflict(format!(
            "promotion for `{}` is in phase {:?}, not keygen-requested",
            node.hostname, record.phase
        )));
    }

    record.csr_report = Some(req.csr_report);
    record.phase = PromotionPhase::CsrsReady;
    record.updated_at = Utc::now();
    put_json(state.store(), &key, &record).await?;
    info!(
        node = %node.hostname,
        "received locally generated controller CA CSRs from worker over mTLS"
    );
    Ok(Json(record))
}

/// `POST /v1/nodes/{node_id}/promote/commit` — elevated human `OrgAdmin`
/// submits Org-Root-signed CA certs and updated Global Manifest; `ucloud-ctl`
/// promotes `NodeRecord`, preserves existing `wg0` PSKs, drains workloads,
/// adds the host as a `ucloud-etcd` Raft learner, and stages `ApplyReady`.
pub async fn commit_node_promote(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<CommitNodePromoteRequest>,
) -> Result<Json<NodePromotionStatusResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::EnableHa)?;

    let current = state.current_manifest().await?;
    if current.authoritative.governance.ha_mode != HaMode::Ha {
        return Err(CtlError::BadRequest(
            "Cluster 0 must be in HA mode before promoting workers".into(),
        ));
    }
    current
        .verify_update(&req.updated_manifest)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;

    let node = load_promotable_worker(&state, &node_id).await?;
    refuse_if_leaving(&state, &node).await?;
    validate_manifest_has_controller_cas(
        &req.updated_manifest,
        &node.node_id,
    )?;

    let prom_key = promotion_key(&node_id);
    let mut record: NodePromotionRecord =
        get_json(state.store(), &prom_key).await?.ok_or_else(|| {
            CtlError::NotFound(format!(
                "no active promotion for node `{node_id}`"
            ))
        })?;
    if record.phase != PromotionPhase::CsrsReady {
        return Err(CtlError::Conflict(format!(
            "promotion for `{}` is in phase {:?}, expected csrs-ready",
            node.hostname, record.phase
        )));
    }

    cordon_and_drain_for_promotion(&state, &node.hostname).await;

    // The worker may have been revoked while it was drained. Its CAs become
    // trusted only after its record says that it is a controller.
    let node_key = format!("/ucloud/nodes/{}", node.node_id);
    let node = change_role(&state, &node_key, NodeRole::Controller).await?;
    admit_or_demote(&state, &node, &req.updated_manifest).await?;

    let all_nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    let peer_psks = assign_controller_psks_preserving_existing(
        &state,
        &all_nodes,
        &node.node_id,
    )
    .await?;

    let etcd_initial_cluster = build_etcd_initial_cluster(&all_nodes);
    let manifest = state.refresh_manifest_cache().await?;
    sync_controller_acme_endpoints(&state, &all_nodes).await;

    let payload = build_promotion_apply_payload(
        &state,
        &node,
        manifest,
        req.identity_ca_cert_pem,
        req.infra_ca_cert_pem,
        etcd_initial_cluster,
        peer_psks,
    )
    .await?;

    record.apply_payload = Some(Box::new(payload));
    record.ctl_binary_sha256 = Some(current_ctl_binary_sha256()?);
    record.phase = PromotionPhase::ApplyReady;
    record.updated_at = Utc::now();
    put_json(state.store(), &prom_key, &record).await?;

    info!(
        node = %node.hostname,
        wg_ip = %node.wireguard_ip,
        "committed worker -> controller promotion and added Raft learner"
    );

    let mut sanitized = record;
    sanitized.apply_payload = None;
    Ok(Json(NodePromotionStatusResponse {
        record: sanitized,
        node,
        config: state.config().clone(),
    }))
}

async fn cordon_and_drain_for_promotion(state: &AppState, hostname: &str) {
    if !state.kubeconfig().is_some_and(std::path::Path::exists) {
        return;
    }
    if let Err(err) = cordon_k8s_node(state.kubeconfig(), hostname).await {
        warn!(node = %hostname, error = %err, "pre-promotion cordon failed");
    } else if let Err(err) =
        drain_k8s_node(state.kubeconfig(), hostname, false, 120).await
    {
        warn!(node = %hostname, error = %err, "pre-promotion drain warning");
    }
}

fn build_etcd_initial_cluster(all_nodes: &[NodeRecord]) -> String {
    all_nodes
        .iter()
        .filter(|n| {
            n.role == NodeRole::Controller && n.state != NodeState::Revoked
        })
        .map(|n| format!("{}=https://{}:2480", n.hostname, n.wireguard_ip))
        .collect::<Vec<_>>()
        .join(",")
}

/// `GET /v1/nodes/{node_id}/promote/binary/ucloud-ctl` — streams the live
/// controller's `ucloud-ctl` binary over mTLS to a node in `ApplyReady` phase.
pub async fn download_promotion_ctl_binary(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
) -> Result<Response, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::NodeHeartbeat {
            node_id: node_id.clone(),
        },
    )?;

    let record: NodePromotionRecord =
        get_json(state.store(), &promotion_key(&node_id))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!(
                    "no active promotion for node `{node_id}`"
                ))
            })?;
    if record.phase != PromotionPhase::ApplyReady {
        return Err(CtlError::Forbidden(
            "ucloud-ctl binary download is only permitted during apply-ready \
             promotion"
                .into(),
        ));
    }

    let exe = std::env::current_exe().map_err(|e| {
        CtlError::Internal(format!("resolving ucloud-ctl binary path: {e}"))
    })?;
    let bytes = tokio::fs::read(&exe).await.map_err(|e| {
        CtlError::Internal(format!(
            "reading ucloud-ctl binary {}: {e}",
            exe.display()
        ))
    })?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(bytes))
        .map_err(|e| CtlError::Internal(e.to_string()))
}

/// `POST /v1/nodes/{node_id}/promote/result` — called by the promoted node's
/// `clud` daemon once `apply-controller` completes or fails.
pub async fn report_promotion_result(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<ReportPromotionResultRequest>,
) -> Result<Json<NodePromotionRecord>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::NodeHeartbeat {
            node_id: node_id.clone(),
        },
    )?;

    let prom_key = promotion_key(&node_id);
    let mut record: NodePromotionRecord =
        get_json(state.store(), &prom_key).await?.ok_or_else(|| {
            CtlError::NotFound(format!(
                "no active promotion for node `{node_id}`"
            ))
        })?;
    // Clear apply_payload immediately so k3s_token / PSKs do not linger.
    record.apply_payload = None;
    record.updated_at = Utc::now();
    if req.succeeded {
        record.phase = PromotionPhase::Completed;
        record.error = None;
        let node_key = format!("/ucloud/nodes/{node_id}");
        if let Some(mut node) =
            get_json::<NodeRecord>(state.store(), &node_key).await?
        {
            node.cordoned = false;
            node.state = NodeState::Ready;
            let _ = put_json(state.store(), &node_key, &node).await;
            if state.kubeconfig().is_some_and(std::path::Path::exists) {
                let _ = uncordon_k8s_node(state.kubeconfig(), &node.hostname)
                    .await;
            }
        }
        info!(node = %record.hostname, "zero-SSH controller promotion completed");
    } else {
        record.phase = PromotionPhase::Failed;
        record.error = Some(
            req.error
                .unwrap_or_else(|| "unknown promotion error".to_string()),
        );
        warn!(
            node = %record.hostname,
            error = ?record.error,
            "zero-SSH controller promotion failed on worker"
        );
    }
    put_json(state.store(), &prom_key, &record).await?;
    Ok(Json(record))
}

async fn load_promotable_worker(
    state: &AppState,
    node_id: &str,
) -> Result<NodeRecord, CtlError> {
    let node: NodeRecord =
        get_json(state.store(), &format!("/ucloud/nodes/{node_id}"))
            .await?
            .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::BadRequest(format!(
            "node `{}` is revoked",
            node.hostname
        )));
    }
    if node.role != NodeRole::Worker {
        return Err(CtlError::BadRequest(format!(
            "node `{}` is already a controller",
            node.hostname
        )));
    }
    if node.state != NodeState::Ready {
        return Err(CtlError::BadRequest(format!(
            "worker `{}` is in state {:?}; must be Ready before promotion",
            node.hostname, node.state
        )));
    }
    Ok(node)
}

fn validate_manifest_has_controller_cas(
    manifest: &GlobalManifest,
    node_id: &NodeId,
) -> Result<(), CtlError> {
    let has_id = manifest
        .authoritative
        .identity_cas
        .iter()
        .any(|c| c.controller_node_id == *node_id && !c.revoked);
    let has_infra = manifest
        .authoritative
        .infra_cas
        .iter()
        .any(|c| c.controller_node_id == *node_id && !c.revoked);
    if !has_id || !has_infra {
        return Err(CtlError::BadRequest(
            "updated Global Manifest must include signed Identity CA and \
             Infrastructure CA entries for the promoted node"
                .into(),
        ));
    }
    Ok(())
}

/// Adds the new controller to `ucloud-etcd` as a learner and then makes its
/// CAs trusted. If either fails, the node becomes a worker again. Publishing
/// comes last, so a worker never has trusted CAs.
async fn admit_or_demote(
    state: &AppState,
    node: &NodeRecord,
    manifest: &GlobalManifest,
) -> Result<(), CtlError> {
    let peer_url = format!("https://{}:2480", node.wireguard_ip);
    let (learner, outcome) =
        match state.store().etcd_add_member(&peer_url, true).await {
            Ok(id) => (Some(id), publish_manifest(state, manifest).await),
            Err(err) => (None, Err(err)),
        };
    let Err(err) = outcome else {
        return Ok(());
    };

    // The write may have succeeded although its answer was lost.
    let stored = state.current_manifest().await?;
    if validate_manifest_has_controller_cas(&stored, &node.node_id).is_ok() {
        return Ok(());
    }
    if let Some(member) = &learner {
        let _ = state.store().etcd_remove_member(member).await;
    }
    let node_key = format!("/ucloud/nodes/{}", node.node_id);
    change_role(state, &node_key, NodeRole::Worker).await?;
    let _ = uncordon_k8s_node(state.kubeconfig(), &node.hostname).await;
    Err(err)
}

/// Replaces the manifest with a newer one. The stored one is read again each
/// time, because its cached part may be refreshed at any moment.
async fn publish_manifest(
    state: &AppState,
    manifest: &GlobalManifest,
) -> Result<(), CtlError> {
    for _ in 0..8 {
        let (current, rev) = state.current_manifest_with_rev().await?;
        current
            .verify_update(manifest)
            .map_err(|e| CtlError::BadRequest(e.to_string()))?;
        let key = "/ucloud/manifest";
        if compare_and_put_json(state.store(), key, rev, manifest).await? {
            return Ok(());
        }
    }
    Err(CtlError::Conflict(
        "Global Manifest was updated concurrently; retry".into(),
    ))
}

/// Changes the role of a node that is being promoted, unless it was revoked.
/// Everything else about the node stays as it is, and a controller remains
/// cordoned until its promotion is complete.
async fn change_role(
    state: &AppState,
    node_key: &str,
    role: NodeRole,
) -> Result<NodeRecord, CtlError> {
    for _ in 0..8 {
        let Some((mut node, rev)) =
            get_json_with_rev::<NodeRecord>(state.store(), node_key).await?
        else {
            break;
        };
        // Another request may have promoted the node in the meantime.
        if node.state == NodeState::Revoked || node.role == role {
            break;
        }
        node.role = role;
        node.cordoned = role == NodeRole::Controller;
        if compare_and_put_json(state.store(), node_key, rev, &node).await? {
            return Ok(node);
        }
    }
    Err(CtlError::Conflict(
        "the node was revoked, promoted, or changed in the meantime".into(),
    ))
}

/// Preserves any existing WireGuard PSK (such as the worker's live ML-KEM-1024
/// PSK with `node1`) so `wg0` never drops mid-promotion, while generating fresh
/// 256-bit PSKs for peers that do not yet share a PSK.
async fn assign_controller_psks_preserving_existing(
    state: &AppState,
    all_nodes: &[NodeRecord],
    promoted_id: &NodeId,
) -> Result<BTreeMap<NodeId, String>, CtlError> {
    let existing = state.load_peer_psks(promoted_id.as_str()).await?;
    let mut peer_psks = BTreeMap::new();
    for peer in all_nodes {
        if peer.state == NodeState::Revoked || peer.node_id == *promoted_id {
            continue;
        }
        if let Some(psk) = existing.get(&peer.node_id) {
            peer_psks.insert(peer.node_id.clone(), psk.clone());
        } else {
            let raw: [u8; 32] = rand::rng().random();
            let psk = B64.encode(raw);
            state
                .store_peer_psk(&peer.node_id, promoted_id, &psk)
                .await?;
            peer_psks.insert(peer.node_id.clone(), psk);
        }
    }
    Ok(peer_psks)
}

async fn build_promotion_apply_payload(
    state: &AppState,
    node: &NodeRecord,
    manifest: GlobalManifest,
    identity_ca_cert_pem: String,
    infra_ca_cert_pem: String,
    etcd_initial_cluster: String,
    peer_psks: BTreeMap<NodeId, String>,
) -> Result<ControllerApplyPayload, CtlError> {
    let k3s_token: String = get_json(state.store(), "/ucloud/k3s_token")
        .await?
        .unwrap_or_default();
    let k3s_agent_token: String =
        get_json(state.store(), "/ucloud/k3s_agent_token")
            .await?
            .filter(|s: &String| !s.is_empty())
            .unwrap_or_else(|| k3s_token.clone());
    let k3s_server_url = format!("https://{}:6443", state.local_wg_ip());
    let ext_host = node
        .endpoint
        .as_deref()
        .map(strip_wg_port)
        .unwrap_or_default()
        .to_string();

    Ok(ControllerApplyPayload {
        version: 1,
        config: state.config().clone(),
        manifest,
        node_id: node.node_id.clone(),
        hostname: node.hostname.clone(),
        wireguard_ip: node.wireguard_ip,
        wireguard_prefix_len: state
            .config()
            .network
            .wireguard_cidr
            .prefix_len(),
        external_endpoint: ext_host,
        identity_ca_cert_pem,
        infra_ca_cert_pem,
        k3s_token: k3s_token.clone(),
        k3s_agent_token,
        acme_eab_kid: String::new(),
        acme_eab_hmac_key_b64url: String::new(),
        ha_join: Some(HaControllerJoinInfo {
            etcd_initial_cluster,
            k3s_server_url,
            k3s_token,
            peer_psks,
        }),
        admin_csr_pem: None,
        admin_principal_id: None,
        // A promoted worker keeps the choice that was made when it joined.
        claim_storage: false,
    })
}

fn current_ctl_binary_sha256() -> Result<String, CtlError> {
    let exe = std::env::current_exe().map_err(|e| {
        CtlError::Internal(format!("resolving ucloud-ctl executable: {e}"))
    })?;
    let bytes = std::fs::read(&exe).map_err(|e| {
        CtlError::Internal(format!(
            "reading ucloud-ctl executable {}: {e}",
            exe.display()
        ))
    })?;
    let d = digest(&SHA256, &bytes);
    Ok(hex::encode(d.as_ref()))
}

fn strip_wg_port(ep: &str) -> &str {
    if let Some(rest) = ep.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &ep[..=end + 1];
        }
    }
    ep.rsplit_once(':').map_or(ep, |(h, _)| h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn worker_revoked_while_draining_is_not_promoted() {
        let state = crate::testing::single_node_state().await;
        let now = Utc::now();
        let worker = crate::testing::add_worker(&state, 11, now).await;
        let key = format!("/ucloud/nodes/{}", worker.node_id);
        let promoted = change_role(&state, &key, NodeRole::Controller)
            .await
            .unwrap();
        assert_eq!(promoted.role, NodeRole::Controller);
        // A second request at the same time must not go on, or its failure
        // would demote the controller.
        let again = change_role(&state, &key, NodeRole::Controller).await;
        assert!(matches!(again, Err(CtlError::Conflict(_))));

        let revoked = NodeRecord {
            state: NodeState::Revoked,
            ..worker
        };
        put_json(state.store(), &key, &revoked).await.unwrap();
        assert!(change_role(&state, &key, NodeRole::Controller)
            .await
            .is_err());
        let stored: NodeRecord =
            get_json(state.store(), &key).await.unwrap().unwrap();
        assert_eq!(stored, revoked);
    }

    #[tokio::test]
    async fn worker_stays_a_worker_if_its_cas_cannot_be_published() {
        let state = crate::testing::single_node_state().await;
        let now = Utc::now();
        let worker = crate::testing::add_worker(&state, 11, now).await;
        let key = format!("/ucloud/nodes/{}", worker.node_id);
        let node = change_role(&state, &key, NodeRole::Controller)
            .await
            .unwrap();

        let mut manifest = state.current_manifest().await.unwrap();
        manifest.authoritative.org_name = "forged".into();
        assert!(admit_or_demote(&state, &node, &manifest).await.is_err());
        let stored: NodeRecord =
            get_json(state.store(), &key).await.unwrap().unwrap();
        assert_eq!(stored, worker);
        let members = state.store().etcd_list_members().await.unwrap();
        let peer = worker.wireguard_ip.to_string();
        assert!(members
            .iter()
            .all(|m| m.peer_urls.iter().all(|u| !u.contains(&peer))));
    }
}
