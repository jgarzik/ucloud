//! Plans upgrades for the nodes that are present.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use tracing::warn;
use ucloud_core::{NodeRecord, NodeRole};
use ucloud_distro::{
    solve_plan, DistroRelease, InstalledPackageInfo, MergedPackageEntry,
    PhasedPolicy, PlannedPhase, SolveMode, SolvePlan,
};

use crate::distro::package_state_of;
use crate::liveness::SILENT_NODE_GRACE_SECS;
use crate::state::AppState;
use crate::CtlError;

/// What to plan, and from which package index.
pub(crate) struct PlanRequest<'a> {
    pub release: &'a DistroRelease,
    pub packages: &'a BTreeMap<String, MergedPackageEntry>,
    pub mode: &'a SolveMode,
    pub phased: PhasedPolicy,
    /// A phase that just finished. Heartbeats may not show its version yet.
    pub just_finished: Option<&'a PlannedPhase>,
}

/// Plans from the oldest version in the cluster.
///
/// Absent workers count as long as that works, because the plan is also what
/// they catch up on later. A worker that has been away for so long that the
/// index has no path from its version must not stop everyone else, so the plan
/// is then made without the absent workers. Controllers always count.
pub(crate) async fn plan_for_fleet(
    state: &AppState,
    request: &PlanRequest<'_>,
) -> Result<SolvePlan, CtlError> {
    let fleet = state.load_merged_nodes().await?;
    let err = match plan_for(state, &fleet, request).await {
        Ok(plan) => return Ok(plan),
        Err(err) => err,
    };

    let now = Utc::now();
    let (absent, present): (Vec<_>, Vec<_>) = fleet
        .into_iter()
        .partition(|n| is_absent_worker(state, n, now));
    if absent.is_empty() {
        return Err(err);
    }
    let plan = plan_for(state, &present, request).await?;
    let absent: Vec<&str> =
        absent.iter().map(|n| n.hostname.as_str()).collect();
    warn!(
        error = %err,
        absent = absent.join(", "),
        "planned the upgrade without absent workers"
    );
    Ok(plan)
}

fn is_absent_worker(
    state: &AppState,
    node: &NodeRecord,
    now: DateTime<Utc>,
) -> bool {
    node.role == NodeRole::Worker
        && state.local_node_id() != Some(&node.node_id)
        && (now - node.last_seen).num_seconds() > SILENT_NODE_GRACE_SECS
}

async fn plan_for(
    state: &AppState,
    nodes: &[NodeRecord],
    request: &PlanRequest<'_>,
) -> Result<SolvePlan, CtlError> {
    let mut installed = package_state_of(state, nodes).await?;
    if let Some((phase, version)) = request
        .just_finished
        .and_then(|p| p.to_version.as_ref().map(|v| (p, v)))
    {
        installed.unknown_host_packages.remove(&phase.package);
        installed.installed.insert(
            phase.package.clone(),
            InstalledPackageInfo {
                version: version.clone(),
                held: false,
                source_name: None,
            },
        );
    }
    solve_plan(
        request.release,
        request.packages,
        &installed,
        request.mode,
        request.phased,
    )
    .map_err(|e| CtlError::BadRequest(e.to_string()))
}
