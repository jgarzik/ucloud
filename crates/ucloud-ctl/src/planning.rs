//! Plans upgrades for the nodes that are present.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use tracing::warn;
use ucloud_api::SkippedNode;
use ucloud_core::{NodeRecord, NodeRole};
use ucloud_distro::{
    solve_plan, DistroRelease, InstalledPackageInfo, MergedPackageEntry,
    PhasedPolicy, PlannedPhase, SolveMode, SolvePlan,
};

use crate::absence::without_lost;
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

/// A plan, and the absent workers that it could not include.
pub(crate) struct FleetPlan {
    pub plan: SolvePlan,
    /// These must not take part even if they reconnect while the plan runs,
    /// because its steps do not start from their versions.
    pub left_out: Vec<NodeRecord>,
    /// Why `left_out` could not be included.
    pub warning: Option<String>,
}

impl FleetPlan {
    /// Workers to skip from `from_phase_index` on.
    pub(crate) fn skips(
        &self,
        from_phase_index: usize,
    ) -> impl Iterator<Item = SkippedNode> + '_ {
        self.left_out.iter().map(move |n| SkippedNode {
            node_id: n.node_id.clone(),
            hostname: n.hostname.clone(),
            from_phase_index,
        })
    }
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
) -> Result<FleetPlan, CtlError> {
    let fleet = plannable_nodes(state).await?;
    let err = match plan_for(state, &fleet, request).await {
        Ok(plan) => {
            return Ok(FleetPlan {
                plan,
                left_out: Vec::new(),
                warning: None,
            })
        }
        Err(err) => err,
    };

    let now = Utc::now();
    let (left_out, present): (Vec<_>, Vec<_>) = fleet
        .into_iter()
        .partition(|n| is_absent_worker(state, n, now));
    if left_out.is_empty() {
        return Err(err);
    }
    let plan = plan_for(state, &present, request).await?;
    let names: Vec<&str> =
        left_out.iter().map(|n| n.hostname.as_str()).collect();
    let warning =
        format!("planned without offline {}: {err}", names.join(", "));
    warn!("{warning}");
    Ok(FleetPlan {
        plan,
        left_out,
        warning: Some(warning),
    })
}

/// Nodes that upgrades are planned for. Lost workers are not: they would keep
/// asking for an upgrade that never comes.
pub(crate) async fn plannable_nodes(
    state: &AppState,
) -> Result<Vec<NodeRecord>, CtlError> {
    without_lost(state, state.load_merged_nodes().await?).await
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
