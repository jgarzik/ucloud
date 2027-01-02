//! Removes workers that have been silent for too long.
//!
//! A server that is gone for good cannot say so, and its disks may still hold
//! keys that the cluster trusts. Removal revokes them. It cannot be undone, so
//! anything that suggests the server is not simply gone stops it.

use chrono::{DateTime, Utc};
use tracing::info;
use ucloud_core::{NodeRecord, NodeRole, NodeState};

use crate::absence::AbsenceView;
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
    let view = AbsenceView::load(state, now).await?;
    let fleet = state.load_merged_nodes().await?;
    let (silent, heard): (Vec<&NodeRecord>, Vec<&NodeRecord>) = fleet
        .iter()
        .filter(|n| n.state != NodeState::Revoked)
        .partition(|n| view.is_silent(n));
    if silent.len() > heard.len() {
        return Ok(Some(KeepReason::new(
            "most of the cluster is silent, which looks like a network fault",
        )));
    }
    reason_to_keep(state, node, now).await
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

    let view = AbsenceView::load(state, now).await?;
    let fleet = state.load_merged_nodes().await?;
    let others: Vec<&str> = fleet
        .iter()
        .filter(|n| n.node_id != node.node_id)
        .filter(|n| n.state != NodeState::Revoked && !view.is_silent(n))
        .map(|n| n.hostname.as_str())
        .collect();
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

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use ucloud_api::AbsencePolicy;
    use ucloud_core::MaintenanceState;

    use crate::absence::tests::{observed_since, set_policy};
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
