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
    AwaitingCatchUp, ClusterUpgradePlan, DistroTransaction,
    DistroTransactionState,
};
use ucloud_core::{NodeId, NodeRecord, NodeState, NodeStatusRecord};
use ucloud_distro::{
    parse_major_minor, PackageSpec, PlannedPhase, StepPolicy, TargetScope,
};
use uuid::Uuid;

use crate::distro::{
    load_active_catalog, load_package_record, reported_host_version,
};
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

/// Workers that still have an upgrade to catch up on, for status output.
pub(crate) async fn awaiting_catch_up(
    state: &AppState,
) -> Result<Vec<AwaitingCatchUp>, CtlError> {
    let records = list_catch_ups(state).await?;
    if records.is_empty() {
        return Ok(Vec::new());
    }
    let fleet = state.load_merged_nodes().await?;
    let mut waiting = Vec::new();
    for rec in records {
        let Some(node) = fleet.iter().find(|n| n.node_id == rec.node_id)
        else {
            continue;
        };
        waiting.push(AwaitingCatchUp {
            blocked: reason_to_hold_back(state, &rec, node).await?,
            hostname: rec.hostname,
        });
    }
    waiting.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    Ok(waiting)
}

/// Explains why the recorded phases must not run now.
///
/// Time has passed since the admin approved them, so they have to meet the
/// same conditions as a new upgrade: a current package index that still offers
/// each package unchanged, no recall, and no hold. An admin who paused
/// maintenance does not want unattended changes either.
async fn reason_to_hold_back(
    state: &AppState,
    rec: &CatchUpRecord,
    node: &NodeRecord,
) -> Result<Option<String>, CtlError> {
    if load_maintenance_state(state).await?.paused {
        return Ok(Some("maintenance is paused".into()));
    }
    let (release, packages, ..) = load_active_catalog(state).await?;
    let Some(release) = release.filter(|r| Utc::now() < r.valid_until) else {
        return Ok(Some(
            "the package index is missing or expired; run `clu sudo clu \
             update`"
                .into(),
        ));
    };
    for phase in &rec.phases {
        let name = phase.package.as_str();
        let Some(version) = phase.to_version.as_deref() else {
            continue;
        };
        if load_package_record(state, name).await?.held {
            return Ok(Some(format!("`{name}` is on hold")));
        }
        let recalled = release
            .yanked
            .iter()
            .any(|y| y.package == name && y.version == version);
        if recalled {
            return Ok(Some(format!("`{name}` {version} was recalled")));
        }
        let Some(package) = packages
            .get(name)
            .map(|p| &p.spec)
            .filter(|spec| offers(spec, phase))
        else {
            return Ok(Some(format!(
                "`{name}` {version} is no longer in the package index"
            )));
        };
        let running = reported_host_version(node, name);
        if running.is_some_and(|v| skips_a_step(package, v, &rec.phases)) {
            return Ok(Some(format!(
                "its `{name}` is too old to upgrade to {version}; revoke the \
                 node and add it again"
            )));
        }
    }
    Ok(None)
}

/// Checks whether `phases` would take `package` from `running` past a minor
/// version that it has to go through.
fn skips_a_step(
    package: &PackageSpec,
    running: &str,
    phases: &[PlannedPhase],
) -> bool {
    if package.step_policy != StepPolicy::MinorByMinor {
        return false;
    }
    let steps = phases
        .iter()
        .filter(|p| p.package == package.name)
        .filter_map(|p| p.to_version.as_deref());
    let versions: Vec<(u32, u32)> = std::iter::once(running)
        .chain(steps)
        .filter_map(parse_major_minor)
        .collect();
    versions.windows(2).any(|pair| {
        let ((major, minor), next) = (pair[0], pair[1]);
        next > (major, minor + 1)
    })
}

/// Checks that a package still offers the exact files that `phase` installs,
/// wherever they are downloaded from now. OS phases install no files of ours, so the package alone is enough.
fn offers(package: &PackageSpec, phase: &PlannedPhase) -> bool {
    phase.artifacts.is_empty()
        || phase
            .to_version
            .as_deref()
            .and_then(|v| package.find_release(v))
            .is_some_and(|entry| {
                phase.artifacts.iter().all(|(arch, file)| {
                    entry
                        .artifacts
                        .get(arch)
                        .is_some_and(|offered| offered.sha256 == file.sha256)
                })
            })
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
/// Call only while no transaction is active. Workers go one at a time.
pub(crate) async fn start_next_catch_up(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let records = list_catch_ups(state).await?;
    if records.is_empty()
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
        if is_back(state, node, now).await?
            && reason_to_hold_back(state, rec, node).await?.is_none()
        {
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ucloud_distro::{
        ArtifactRef, DrainPolicy, PackageDriver, PackagePriority,
        PackageReleaseEntry, StepPolicy,
    };

    use super::*;

    fn files(url: &str, sha256: &str) -> BTreeMap<String, ArtifactRef> {
        let file = serde_json::json!({
            "urls": [url],
            "sha256": sha256,
            "format": "binary",
        });
        BTreeMap::from([(
            "amd64".to_string(),
            serde_json::from_value(file).unwrap(),
        )])
    }

    fn package(artifacts: BTreeMap<String, ArtifactRef>) -> PackageSpec {
        PackageSpec {
            name: "k3s".into(),
            version: "v2".into(),
            summary: String::new(),
            priority: PackagePriority::Essential,
            driver: PackageDriver::HostBinary,
            target_scope: TargetScope::ControllersFirstThenWorkers,
            drain_policy: DrainPolicy::Always,
            quorum_gate: true,
            triggers_reboot: false,
            pre_depends: Vec::new(),
            depends: Vec::new(),
            breaks: Vec::new(),
            step_policy: StepPolicy::Direct,
            phased_percent: None,
            catalog: vec![PackageReleaseEntry {
                version: "v2".into(),
                pre_depends: Vec::new(),
                depends: Vec::new(),
                artifacts,
            }],
            os_spec: None,
            chart_name: None,
            k8s_namespace: None,
        }
    }

    #[test]
    fn index_must_still_offer_the_same_files() {
        let phase = PlannedPhase {
            phase_index: 0,
            package: "k3s".into(),
            from_version: None,
            to_version: Some("v2".into()),
            is_removal: false,
            driver: PackageDriver::HostBinary,
            target_scope: TargetScope::ControllersFirstThenWorkers,
            drain_policy: DrainPolicy::Always,
            quorum_gate: true,
            triggers_reboot: false,
            artifacts: files("https://a.invalid/k3s", "aa"),
            os_spec: None,
            chart_name: None,
            k8s_namespace: None,
            reason: String::new(),
        };
        let moved = package(files("https://b.invalid/k3s", "aa"));
        let replaced = package(files("https://a.invalid/k3s", "bb"));
        let mut dropped = package(files("https://a.invalid/k3s", "aa"));
        dropped.catalog.clear();

        assert!(offers(&moved, &phase), "a new download URL is harmless");
        assert!(!offers(&replaced, &phase));
        assert!(!offers(&dropped, &phase));
    }
}
