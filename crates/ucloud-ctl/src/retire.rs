//! Takes workers out of the cluster for good.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tracing::warn;
use ucloud_core::{NodeId, NodeRecord, NodeRole, NodeState};

use crate::k8s::delete_k8s_node;
use crate::maintenance::lock_key;
use crate::server::{revoke_node_certs, sync_controller_acme_endpoints};
use crate::state::AppState;
use crate::store::{
    compare_and_put_json, get_json, get_json_with_rev, list_json, put_json,
};
use crate::CtlError;

const TEARDOWN_PREFIX: &str = "/ucloud/node-teardown/";

/// A teardown older than this was interrupted rather than still running.
const TEARDOWN_RETRY_MINS: i64 = 2;

/// Notes that a worker's teardown has begun, until every step succeeded.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Teardown {
    node_id: NodeId,
    started_at: DateTime<Utc>,
}

/// What [`retire_worker`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Retirement {
    /// `false` if the node is not a worker or was revoked before.
    pub newly_revoked: bool,
    /// `false` if a step failed and will be tried again.
    pub complete: bool,
}

fn teardown_key(node_id: &NodeId) -> String {
    format!("{TEARDOWN_PREFIX}{node_id}")
}

/// Revokes a worker's keys and certificates and deletes it from Kubernetes.
///
/// Steps that fail are tried again in the background, and when this is called
/// again.
pub(crate) async fn retire_worker(
    state: &AppState,
    node_id: &NodeId,
) -> Result<Retirement, CtlError> {
    let teardown = Teardown {
        node_id: node_id.clone(),
        started_at: Utc::now(),
    };
    put_json(state.store(), &teardown_key(node_id), &teardown).await?;

    let newly_revoked = mark_revoked(state, node_id).await?;
    let complete = finish_teardown(state, node_id).await?;
    Ok(Retirement {
        newly_revoked,
        complete,
    })
}

/// Completes teardowns that were interrupted or had a step fail.
pub(crate) async fn finish_teardowns(
    state: &AppState,
    now: DateTime<Utc>,
) -> Result<(), CtlError> {
    let teardowns: Vec<Teardown> =
        list_json(state.store(), TEARDOWN_PREFIX).await?;
    for teardown in teardowns {
        let age = now - teardown.started_at;
        if age >= Duration::minutes(TEARDOWN_RETRY_MINS) {
            finish_teardown(state, &teardown.node_id).await?;
        }
    }
    Ok(())
}

async fn mark_revoked(
    state: &AppState,
    node_id: &NodeId,
) -> Result<bool, CtlError> {
    let key = format!("/ucloud/nodes/{node_id}");
    for _ in 0..8 {
        let Some((mut node, rev)) =
            get_json_with_rev::<NodeRecord>(state.store(), &key).await?
        else {
            return Ok(false);
        };
        // A worker can be promoted while its removal is being decided.
        if node.state == NodeState::Revoked || node.role != NodeRole::Worker {
            return Ok(false);
        }
        node.state = NodeState::Revoked;
        if compare_and_put_json(state.store(), &key, rev, &node).await? {
            return Ok(true);
        }
    }
    Err(CtlError::Conflict(format!(
        "node `{node_id}` kept changing; try again"
    )))
}

/// Returns whether nothing is left to do.
async fn finish_teardown(
    state: &AppState,
    node_id: &NodeId,
) -> Result<bool, CtlError> {
    let node: Option<NodeRecord> =
        get_json(state.store(), &format!("/ucloud/nodes/{node_id}")).await?;
    let revoked_worker = node.filter(|n| {
        n.state == NodeState::Revoked && n.role == NodeRole::Worker
    });
    if let Some(node) = revoked_worker {
        let failures = tear_down(state, &node).await;
        for err in &failures {
            warn!(
                node = %node.hostname,
                error = %err,
                "removing a worker is not complete yet; will try again"
            );
        }
        if !failures.is_empty() {
            return Ok(false);
        }
    }
    state.store().delete(&teardown_key(node_id)).await?;
    Ok(true)
}

/// Every step can safely run again, and one that fails does not stop the
/// others. A later node may have the same hostname or address, so steps that
/// go by those check first.
async fn tear_down(state: &AppState, node: &NodeRecord) -> Vec<CtlError> {
    let node_id = &node.node_id;
    let status_key = format!("/ucloud/node-status/{node_id}");
    // The other nodes drop the peer once it is gone from the manifest.
    let steps = [
        state.refresh_manifest_cache().await.map(|_| ()),
        revoke_node_certs(state, node).await,
        state.delete_peer_psks_for_peer(node_id).await,
        state.store().delete(&status_key).await,
        state.store().delete(&lock_key(node_id)).await,
        release_address(state, node).await,
        leave_kubernetes(state, node).await,
    ];
    steps.into_iter().filter_map(Result::err).collect()
}

async fn leave_kubernetes(
    state: &AppState,
    node: &NodeRecord,
) -> Result<(), CtlError> {
    let fleet: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    sync_controller_acme_endpoints(state, &fleet).await;
    let replaced = fleet
        .iter()
        .any(|n| n.state != NodeState::Revoked && n.hostname == node.hostname);
    if replaced {
        return Ok(());
    }
    if state.kubeconfig().is_some_and(|path| !path.exists()) {
        return Err(CtlError::Internal(
            "Kubernetes is not available yet".into(),
        ));
    }
    delete_k8s_node(state.kubeconfig(), &node.hostname)
        .await
        .map_err(CtlError::Internal)
}

async fn release_address(
    state: &AppState,
    node: &NodeRecord,
) -> Result<(), CtlError> {
    let key = format!("/ucloud/wg-ips/{}", node.wireguard_ip);
    if let Some((owner, rev)) =
        get_json_with_rev::<String>(state.store(), &key).await?
    {
        if owner == format!("node:{}", node.node_id) {
            state.store().compare_and_delete(&key, rev).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::testing::{add_worker, single_node_state};

    use super::*;

    async fn exists(state: &AppState, key: &str) -> bool {
        let found: Option<serde_json::Value> =
            get_json(state.store(), key).await.unwrap();
        found.is_some()
    }

    #[tokio::test]
    async fn interrupted_teardown_is_finished_later() {
        let state = single_node_state().await;
        let now = Utc::now();
        let worker = add_worker(&state, 11, now).await;
        let psk = format!("/ucloud/psks/{}/peer", worker.node_id);
        put_json(state.store(), &psk, &"secret").await.unwrap();

        // The controller stops right after marking the node as revoked.
        let teardown = Teardown {
            node_id: worker.node_id.clone(),
            started_at: now,
        };
        let key = teardown_key(&worker.node_id);
        put_json(state.store(), &key, &teardown).await.unwrap();
        assert!(mark_revoked(&state, &worker.node_id).await.unwrap());

        finish_teardowns(&state, now).await.unwrap();
        assert!(exists(&state, &psk).await, "may still be running");

        let later = now + Duration::minutes(TEARDOWN_RETRY_MINS);
        finish_teardowns(&state, later).await.unwrap();
        assert!(!exists(&state, &psk).await);
        assert!(!exists(&state, &key).await);
    }

    #[tokio::test]
    async fn address_of_a_newer_node_is_not_released() {
        let state = single_node_state().await;
        let worker = add_worker(&state, 11, Utc::now()).await;
        let key = format!("/ucloud/wg-ips/{}", worker.wireguard_ip);
        put_json(state.store(), &key, &"node:someone-else")
            .await
            .unwrap();
        let first = retire_worker(&state, &worker.node_id).await.unwrap();
        assert!(first.newly_revoked && first.complete);
        assert!(exists(&state, &key).await);

        let own = format!("node:{}", worker.node_id);
        put_json(state.store(), &key, &own).await.unwrap();
        let again = retire_worker(&state, &worker.node_id).await.unwrap();
        assert!(!again.newly_revoked && again.complete);
        assert!(!exists(&state, &key).await, "revoking again cleans up");
    }
}
