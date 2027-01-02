//! Decides when a silent node stops holding up cluster-wide work.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use ucloud_core::{NodeId, NodeRecord, NodeState};

use crate::state::AppState;

/// How long a node stays silent before upgrades stop waiting for it. Long
/// enough to ride out a network blip or a daemon restart.
pub(crate) const SILENT_NODE_GRACE_SECS: i64 = 120;

/// Returns the enrolled nodes that have been silent past the grace period.
///
/// Nodes cannot heartbeat to a controller that is down, so silence counts only
/// from when this controller started listening.
pub(crate) fn silent_node_ids(
    state: &AppState,
    nodes: &[NodeRecord],
    now: DateTime<Utc>,
) -> BTreeSet<NodeId> {
    nodes
        .iter()
        .filter(|n| n.state != NodeState::Revoked)
        .filter(|n| state.local_node_id() != Some(&n.node_id))
        .filter(|n| {
            let heard = n.last_seen.max(state.started_at());
            (now - heard).num_seconds() > SILENT_NODE_GRACE_SECS
        })
        .map(|n| n.node_id.clone())
        .collect()
}
