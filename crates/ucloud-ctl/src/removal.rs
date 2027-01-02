//! Removes workers that have been silent for too long.
//!
//! A server that is gone for good cannot say so, and its disks may still hold
//! keys that the cluster trusts. Removal revokes them. It cannot be undone, so
//! anything that suggests the server is not simply gone stops it.

use chrono::{DateTime, Duration, Utc};
use tracing::info;
use ucloud_core::{NodeRecord, NodeRole, NodeState};

use crate::absence::AbsenceView;
use crate::departure::staying_nodes;
use crate::liveness::SILENT_NODE_GRACE_SECS;
use crate::maintenance::load_maintenance_state;
use crate::retire::retire_worker;
use crate::state::AppState;
use crate::storage::only_copies_on;
use crate::CtlError;

/// Why a node that is due for removal stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeepReason {
    pub text: String,
    /// Volumes that would be lost with the node.
    pub only_copies: Vec<String>,
}

impl KeepReason {
    fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            only_copies: Vec::new(),
        }
    }
}

/// Removes every worker that is past its limit and safe to remove.
pub(crate) async fn remove_long_absent(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    for due in due_for_removal(state, now).await? {
        if reason_to_keep_absent(state, &due, now).await?.is_some() {
            continue;
        }
        // The checks take a while. Make sure the node has not come back.
        let still_due = due_for_removal(state, now)
            .await?
            .iter()
            .any(|n| n.node_id == due.node_id);
        if still_due && retire_worker(state, &due.node_id).await?.newly_revoked
        {
            info!(
                node = %due.hostname,
                last_seen = %due.last_seen,
                "removed a worker that was silent for too long"
            );
        }
    }
    Ok(())
}

async fn due_for_removal(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<Vec<NodeRecord>, CtlError> {
    let view = AbsenceView::load(state, now).await?;
    let mut fleet = state.load_merged_nodes().await?;
    fleet.retain(|n| {
        n.state != NodeState::Revoked
            && view.is_silent(n)
            && view.remove_at(n).is_some_and(|at| at <= now)
    });
    Ok(fleet)
}

/// Explains why a worker that has been silent for too long must stay.
pub(crate) async fn reason_to_keep_absent(
    state: &AppState,
    node: &NodeRecord,
    now: DateTime<Utc>,
) -> Result<Option<KeepReason>, CtlError> {
    if let Some(why) = reason_to_keep(state, node, now).await? {
        return Ok(Some(why));
    }
    let settled = AbsenceView::load(state, now).await?.has_settled();
    Ok((!settled).then(|| {
        KeepReason::new("most of the cluster was silent until recently")
    }))
}

/// Checks that apply to any automatic removal, planned or not.
pub(crate) async fn reason_to_keep(
    state: &AppState,
    node: &NodeRecord,
    now: DateTime<Utc>,
) -> Result<Option<KeepReason>, CtlError> {
    if node.role != NodeRole::Worker {
        return Ok(Some(KeepReason::new("it is a controller")));
    }
    if load_maintenance_state(state).await?.paused {
        return Ok(Some(KeepReason::new("maintenance is paused")));
    }
    let fleet = state.load_merged_nodes().await?;
    if AbsenceView::load(state, now)
        .await?
        .is_mostly_silent(&fleet)
    {
        return Ok(Some(KeepReason::new(
            "most of the cluster is silent, which looks like a network fault",
        )));
    }

    let others = nodes_that_keep_copies(state, node, now).await?;
    let others: Vec<&str> = others.iter().map(String::as_str).collect();
    Ok(match only_copies_on(state, &node.hostname, &others).await {
        Err(_) => Some(KeepReason::new("its volumes could not be checked")),
        Ok(volumes) if volumes.is_empty() => None,
        Ok(volumes) => Some(KeepReason {
            text: format!(
                "it holds the only copy of {} volume(s)",
                volumes.len()
            ),
            only_copies: volumes,
        }),
    })
}

/// Names the nodes whose volume copies can replace those on `node`.
///
/// This asks for a recent heartbeat, not just for a node that does not count
/// as silent: after an outage of the controllers nobody does. Nodes that are
/// leaving are left out, or two of them could each rely on the other.
pub(crate) async fn nodes_that_keep_copies(
    state: &AppState,
    node: &NodeRecord,
    now: DateTime<Utc>,
) -> Result<Vec<String>, CtlError> {
    // Draining other nodes may have taken minutes since `now`.
    let now = now.max(Utc::now());
    let grace = Duration::seconds(SILENT_NODE_GRACE_SECS);
    let is_up = |n: &NodeRecord| {
        state.local_node_id() == Some(&n.node_id) || now - n.last_seen <= grace
    };
    let fleet = state.load_merged_nodes().await?;
    Ok(staying_nodes(state, fleet)
        .await?
        .into_iter()
        .filter(|n| n.node_id != node.node_id)
        .filter(|n| n.state != NodeState::Revoked && is_up(n))
        .map(|n| n.hostname)
        .collect())
}

#[cfg(test)]
mod tests {
    use ucloud_api::AbsencePolicy;
    use ucloud_core::MaintenanceState;

    use crate::absence::tests::{observed_since, set_policy};
    use crate::absence::tick;
    use crate::maintenance::MAINTENANCE_STATE_KEY;
    use crate::store::{get_json, put_json};
    use crate::testing::{add_worker, single_node_state};

    use super::*;

    async fn state_of(state: &AppState, node: &NodeRecord) -> NodeState {
        let key = format!("/ucloud/nodes/{}", node.node_id);
        let rec: NodeRecord =
            get_json(state.store(), &key).await.unwrap().unwrap();
        rec.state
    }

    /// One controller, two workers heard from just now, and one worker that
    /// has been silent for `days`.
    async fn cluster_with_absent_worker(
        days: i64,
    ) -> (AppState, NodeRecord, DateTime<Utc>) {
        let state = single_node_state().await;
        let now = Utc::now();
        observed_since(&state, now - Duration::days(365)).await;
        add_worker(&state, 11, now).await;
        add_worker(&state, 12, now).await;
        let last_seen = now - Duration::days(days);
        let absent = add_worker(&state, 13, last_seen).await;
        (state, absent, now)
    }

    #[tokio::test]
    async fn worker_is_removed_after_the_limit_and_not_before() {
        let (state, absent, now) = cluster_with_absent_worker(29).await;
        remove_long_absent(&state, now).await.unwrap();
        assert_eq!(state_of(&state, &absent).await, NodeState::Ready);

        let later = now + Duration::days(2);
        for node in state.load_merged_nodes().await.unwrap() {
            if node.node_id != absent.node_id {
                let key = format!("/ucloud/nodes/{}", node.node_id);
                let seen = NodeRecord {
                    last_seen: later,
                    ..node
                };
                put_json(state.store(), &key, &seen).await.unwrap();
            }
        }
        remove_long_absent(&state, later).await.unwrap();
        assert_eq!(state_of(&state, &absent).await, NodeState::Revoked);
        let fleet = state.load_merged_nodes().await.unwrap();
        let revoked = fleet.iter().filter(|n| n.state == NodeState::Revoked);
        assert_eq!(revoked.count(), 1, "the other nodes stay");
    }

    #[tokio::test]
    async fn nothing_is_removed_when_most_of_the_cluster_is_silent() {
        let (state, absent, now) = cluster_with_absent_worker(40).await;
        for ip in [14, 15, 16] {
            add_worker(&state, ip, now - Duration::hours(1)).await;
        }
        remove_long_absent(&state, now).await.unwrap();
        assert_eq!(state_of(&state, &absent).await, NodeState::Ready);
    }

    #[tokio::test]
    async fn paused_maintenance_or_policy_prevents_removal() {
        let (state, absent, now) = cluster_with_absent_worker(40).await;
        let paused = MaintenanceState {
            paused: true,
            ..Default::default()
        };
        put_json(state.store(), MAINTENANCE_STATE_KEY, &paused)
            .await
            .unwrap();
        remove_long_absent(&state, now).await.unwrap();
        assert_eq!(state_of(&state, &absent).await, NodeState::Ready);

        let running = MaintenanceState::default();
        put_json(state.store(), MAINTENANCE_STATE_KEY, &running)
            .await
            .unwrap();
        let never = AbsencePolicy {
            remove_after_days: None,
            ..Default::default()
        };
        set_policy(&state, never).await;
        remove_long_absent(&state, now).await.unwrap();
        assert_eq!(state_of(&state, &absent).await, NodeState::Ready);
    }

    #[tokio::test]
    async fn dead_nodes_hold_no_copies_right_after_an_outage() {
        let (state, dead, now) = cluster_with_absent_worker(40).await;
        // Controllers were down as well, so nobody counts as silent yet.
        observed_since(&state, now).await;
        let fleet = state.load_merged_nodes().await.unwrap();
        let leaving =
            fleet.iter().find(|n| n.hostname == "worker-11").unwrap();
        let hosts =
            nodes_that_keep_copies(&state, leaving, now).await.unwrap();
        assert!(hosts.contains(&"worker-12".to_string()), "{hosts:?}");
        assert!(!hosts.contains(&dead.hostname), "{hosts:?}");
    }

    #[tokio::test]
    async fn slow_returners_survive_a_long_network_fault() {
        let state = single_node_state().await;
        let now = Utc::now();
        observed_since(&state, now - Duration::days(365)).await;
        let cut_off = now - Duration::days(31);
        let early = add_worker(&state, 11, cut_off).await;
        let late = add_worker(&state, 12, cut_off).await;
        tick(&state, now).await.unwrap();

        // The link is back, but only one worker has reported so far.
        let key = format!("/ucloud/nodes/{}", early.node_id);
        let heard = NodeRecord {
            last_seen: now,
            ..early
        };
        put_json(state.store(), &key, &heard).await.unwrap();
        tick(&state, now + Duration::minutes(1)).await.unwrap();
        assert_eq!(state_of(&state, &late).await, NodeState::Ready);
    }

    #[tokio::test]
    async fn controller_is_never_removed() {
        let (state, mut absent, now) = cluster_with_absent_worker(400).await;
        absent.role = NodeRole::Controller;
        let key = format!("/ucloud/nodes/{}", absent.node_id);
        put_json(state.store(), &key, &absent).await.unwrap();
        remove_long_absent(&state, now).await.unwrap();
        assert_eq!(state_of(&state, &absent).await, NodeState::Ready);
        let outcome = retire_worker(&state, &absent.node_id).await.unwrap();
        assert!(!outcome.newly_revoked);
    }
}
