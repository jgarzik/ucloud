//! Upgrades workers that were offline while the rest of the cluster upgraded.
//!
//! A finished upgrade leaves one record per skipped worker, holding the exact
//! phases that worker missed. When it reconnects, those phases run as an
//! ordinary single-node transaction. Replaying what the admin approved, rather
//! than solving again, keeps a returning node from pulling in a newer release.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::info;
use ucloud_api::{
    ClusterUpgradePlan, DistroTransaction, DistroTransactionState,
};
use ucloud_core::{NodeId, NodeRecord, NodeState, NodeStatusRecord};
use ucloud_distro::{PlannedPhase, TargetScope};
use uuid::Uuid;

use crate::distro_tx::{
    phase_nodes_for_tx, spawn_background_prewarm, ACTIVE_DISTRO_TX_KEY,
};
use crate::maintenance::load_maintenance_state;
use crate::server::effective_node_state;
use crate::state::AppState;
use crate::store::{create_json_if_absent, get_json, list_json, put_json};
use crate::upgrade::ACTIVE_UPGRADE_KEY;
use crate::CtlError;

const CATCH_UP_PREFIX: &str = "/ucloud/distro/catch-up/";

/// Upgrade phases an offline worker missed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CatchUpRecord {
    node_id: NodeId,
    hostname: String,
    release_id: String,
    created_by: String,
    drain_override: Option<bool>,
    include_os: bool,
    phases: Vec<PlannedPhase>,
}

fn catch_up_key(node_id: &NodeId) -> String {
    format!("{CATCH_UP_PREFIX}{node_id}")
}

async fn list_catch_ups(
    state: &AppState,
) -> Result<Vec<CatchUpRecord>, CtlError> {
    list_json(state.store(), CATCH_UP_PREFIX).await
}

/// Hostnames of workers that upgrade once they reconnect.
pub(crate) async fn hosts_awaiting_catch_up(
    state: &AppState,
) -> Result<Vec<String>, CtlError> {
    let mut hosts: Vec<String> = list_catch_ups(state)
        .await?
        .into_iter()
        .map(|rec| rec.hostname)
        .collect();
    hosts.sort();
    Ok(hosts)
}

/// Digests the artifact cache must keep. An air-gapped controller cannot
/// download them again.
pub(crate) async fn catch_up_artifact_digests(
    state: &AppState,
) -> Result<BTreeSet<String>, CtlError> {
    Ok(list_catch_ups(state)
        .await?
        .iter()
        .flat_map(|rec| &rec.phases)
        .flat_map(|phase| phase.artifacts.values())
        .map(|art| art.sha256.clone())
        .collect())
}

/// Cancels the automatic upgrade of `node_id`.
pub(crate) async fn forget_catch_up(
    state: &AppState,
    node_id: &NodeId,
) -> Result<(), CtlError> {
    state.store().delete(&catch_up_key(node_id)).await
}

/// Updates the records after `tx` finished: adds the workers it skipped and
/// drops what its other nodes no longer miss.
///
/// Every plan starts from the oldest version in the fleet, so a newer plan for
/// a package replaces whatever was recorded for that package before.
pub(crate) async fn record_catch_ups(
    state: &AppState,
    tx: &DistroTransaction,
) -> Result<(), CtlError> {
    let worker_phases: Vec<(usize, &PlannedPhase)> = tx
        .phases
        .iter()
        .enumerate()
        .filter(|(_, p)| runs_on_workers(p))
        .collect();
    let covered: BTreeSet<&str> = worker_phases
        .iter()
        .map(|(_, p)| p.package.as_str())
        .collect();
    let existing = list_catch_ups(state).await?;

    for rec in &existing {
        let in_scope = tx
            .catch_up_node
            .as_ref()
            .is_none_or(|id| id == &rec.node_id);
        let skipped_again =
            tx.skipped_nodes.iter().any(|s| s.node_id == rec.node_id);
        if in_scope && !skipped_again {
            let mut rec = rec.clone();
            rec.phases.retain(|p| !covered.contains(p.package.as_str()));
            save_or_forget(state, &rec).await?;
        }
    }

    for skipped in &tx.skipped_nodes {
        let older = existing.iter().find(|r| r.node_id == skipped.node_id);
        let still_missing = older
            .into_iter()
            .flat_map(|r| &r.phases)
            .filter(|p| !covered.contains(p.package.as_str()));
        let newly_missed = worker_phases
            .iter()
            .filter(|(idx, _)| *idx >= skipped.from_phase_index)
            .map(|(_, p)| *p);
        let rec = CatchUpRecord {
            node_id: skipped.node_id.clone(),
            hostname: skipped.hostname.clone(),
            release_id: tx.release_id.clone(),
            created_by: tx.created_by.clone(),
            drain_override: tx.drain_override,
            include_os: tx.include_os || older.is_some_and(|r| r.include_os),
            phases: still_missing.chain(newly_missed).cloned().collect(),
        };
        save_or_forget(state, &rec).await?;
    }
    Ok(())
}

fn runs_on_workers(phase: &PlannedPhase) -> bool {
    !matches!(
        phase.target_scope,
        TargetScope::ClusterSingleton
            | TargetScope::ControllersOnly
            | TargetScope::Workstation
    )
}

async fn save_or_forget(
    state: &AppState,
    rec: &CatchUpRecord,
) -> Result<(), CtlError> {
    if rec.phases.is_empty() {
        forget_catch_up(state, &rec.node_id).await
    } else {
        put_json(state.store(), &catch_up_key(&rec.node_id), rec).await
    }
}

/// Starts upgrading one worker that has reconnected, if there is one.
///
/// Call only while no transaction is active. Workers go one at a time, and not
/// at all while an admin has paused maintenance.
pub(crate) async fn start_next_catch_up(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let records = list_catch_ups(state).await?;
    if records.is_empty()
        || load_maintenance_state(state).await?.paused
        || get_json::<ClusterUpgradePlan>(state.store(), ACTIVE_UPGRADE_KEY)
            .await?
            .is_some()
    {
        return Ok(());
    }

    let fleet = state.load_merged_nodes().await?;
    for rec in &records {
        let node = fleet
            .iter()
            .find(|n| n.node_id == rec.node_id)
            .filter(|n| n.state != NodeState::Revoked);
        let Some(node) = node else {
            forget_catch_up(state, &rec.node_id).await?;
            continue;
        };
        if is_back(state, node, now).await? {
            return start_catch_up(state, rec, now).await;
        }
    }
    Ok(())
}

/// Waits for Kubernetes as well as the heartbeat: a node that is still booting
/// would fail the health check that follows its upgrade.
async fn is_back(
    state: &AppState,
    node: &NodeRecord,
    now: DateTime<Utc>,
) -> Result<bool, CtlError> {
    let status: Option<NodeStatusRecord> = get_json(
        state.store(),
        &format!("/ucloud/node-status/{}", node.node_id),
    )
    .await?;
    Ok(status.is_some_and(|s| s.k3s_ready)
        && effective_node_state(node, now, state.local_node_id())
            == NodeState::Ready)
}

async fn start_catch_up(
    state: &AppState,
    rec: &CatchUpRecord,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let Some(first_phase) = rec.phases.first() else {
        return forget_catch_up(state, &rec.node_id).await;
    };
    let mut phases = rec.phases.clone();
    for (idx, phase) in phases.iter_mut().enumerate() {
        phase.phase_index = idx;
    }
    let mut tx = DistroTransaction {
        tx_id: format!("tx_{}", Uuid::now_v7()),
        release_id: rec.release_id.clone(),
        state: DistroTransactionState::Running,
        created_by: rec.created_by.clone(),
        created_at: now,
        updated_at: now,
        current_phase_index: 0,
        phases,
        current_nodes: Vec::new(),
        skipped_nodes: Vec::new(),
        catch_up_node: Some(rec.node_id.clone()),
        pause_reason: None,
        drain_override: rec.drain_override,
        include_os: rec.include_os,
        force_phased: false,
        requires_self_upgrade_first: false,
        solve_mode: None,
    };
    tx.current_nodes = phase_nodes_for_tx(state, &tx, first_phase).await?;

    if create_json_if_absent(state.store(), ACTIVE_DISTRO_TX_KEY, &tx).await? {
        spawn_background_prewarm(state.clone(), first_phase.clone());
        info!(
            tx_id = %tx.tx_id,
            node = %rec.hostname,
            "upgrading a worker that was offline during the last upgrade"
        );
    }
    Ok(())
}
