//! Keeps Longhorn in step with nodes that go down or leave for good.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{json, Value};
use tokio::process::Command;
use tracing::{debug, info, warn};
use ucloud_core::{NodeRecord, NodeState};

use crate::distro::load_package_record;
use crate::k8s::kubectl_bin;
use crate::state::AppState;
use crate::storage::{kubectl_list, LONGHORN_NAMESPACE};

const NODE_DOWN_SETTING: &str = "node-down-pod-deletion-policy";

/// Kubernetes never deletes the pods of a node that is down. Their volumes stay
/// attached there, so a replacement pod could not start until the node is back.
pub(crate) const NODE_DOWN_POLICY: &str =
    "delete-both-statefulset-and-deployment-pod";

/// Adapts Longhorn to the fleet. Logs problems, since this runs again soon.
pub(crate) async fn follow_fleet(
    state: &AppState,
    kc_path: &Path,
    fleet: &[NodeRecord],
) {
    if let Err(err) = release_volumes_of_down_nodes(state, kc_path).await {
        warn!(error = %err, "failed to set Longhorn's node-down policy");
    }
    if let Err(err) = forget_removed_nodes(kc_path, fleet).await {
        warn!(error = %err, "failed to remove old nodes from Longhorn");
    }
}

/// Applies the policy for pods of nodes that are down, also to clusters whose
/// Longhorn was installed before there was one.
async fn release_volumes_of_down_nodes(
    state: &AppState,
    kc_path: &Path,
) -> Result<(), String> {
    let package = load_package_record(state, "longhorn")
        .await
        .map_err(|e| e.to_string())?;
    let wanted = node_down_policy(package.config.get("defaultSettings"));
    let setting = ["get", "settings.longhorn.io", NODE_DOWN_SETTING];
    let current = kubectl(kc_path, &setting, &["-o", "jsonpath={.value}"]);
    if current.await? == wanted {
        return Ok(());
    }
    let patch = json!({ "value": wanted });
    patch_longhorn(kc_path, "settings.longhorn.io", NODE_DOWN_SETTING, &patch)
        .await?;
    info!(
        policy = wanted,
        "set Longhorn's policy for nodes that are down"
    );
    Ok(())
}

/// The admin's choice from `clu pkg config`, or else [`NODE_DOWN_POLICY`].
fn node_down_policy(settings: Option<&Value>) -> &str {
    settings
        .and_then(|s| s["nodeDownPodDeletionPolicy"].as_str())
        .unwrap_or(NODE_DOWN_POLICY)
}

/// Lets Longhorn drop nodes that left the cluster.
///
/// Longhorn does so by itself, but not while a node is still marked as taking
/// volumes or has old copies, and it does not try again later. A server that
/// joins under the same name could not provide storage, because Longhorn would
/// expect the old disk.
async fn forget_removed_nodes(
    kc_path: &Path,
    fleet: &[NodeRecord],
) -> Result<(), String> {
    let args = ["-n", LONGHORN_NAMESPACE, "get", "nodes.longhorn.io"];
    let known = kubectl_list(kc_path, &args).await?;
    for (hostname, usage) in find_removed_nodes(&known, fleet) {
        if usage == Usage::TakesVolumes {
            let patch = json!({ "spec": { "allowScheduling": false } });
            patch_longhorn(kc_path, "nodes.longhorn.io", hostname, &patch)
                .await?;
        }
        let delete = ["delete", "nodes.longhorn.io", hostname];
        match kubectl(kc_path, &delete, &["--wait=false"]).await {
            Ok(_) => info!(node = %hostname, "removed old node from Longhorn"),
            Err(why) => {
                debug!(node = %hostname, why, "Longhorn keeps old node for now");
            }
        }
    }
    Ok(())
}

/// What Longhorn has on record for a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Usage {
    TakesVolumes,
    Disabled,
}

/// Names nodes that are gone from Kubernetes and from `fleet`, but that
/// Longhorn still has on record.
fn find_removed_nodes<'a>(
    known: &'a [Value],
    fleet: &[NodeRecord],
) -> Vec<(&'a str, Usage)> {
    let (revoked, members): (Vec<_>, Vec<_>) =
        fleet.iter().partition(|n| n.state == NodeState::Revoked);
    let names = |nodes: Vec<&NodeRecord>| -> BTreeSet<String> {
        nodes.into_iter().map(|n| n.hostname.clone()).collect()
    };
    let (revoked, members) = (names(revoked), names(members));
    known
        .iter()
        .filter(|n| n["metadata"]["deletionTimestamp"].is_null())
        .filter(|n| is_gone(n))
        .filter_map(|n| {
            let usage = match n["spec"]["allowScheduling"].as_bool() {
                Some(false) => Usage::Disabled,
                _ => Usage::TakesVolumes,
            };
            Some((n["metadata"]["name"].as_str()?, usage))
        })
        .filter(|(name, _)| {
            revoked.contains(*name) && !members.contains(*name)
        })
        .collect()
}

fn is_gone(longhorn_node: &Value) -> bool {
    longhorn_node["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["type"] == "Ready" && c["reason"] == "KubernetesNodeGone")
}

async fn patch_longhorn(
    kc_path: &Path,
    kind: &str,
    name: &str,
    patch: &Value,
) -> Result<(), String> {
    let patch = patch.to_string();
    let options = ["--type=merge", "-p", &patch];
    kubectl(kc_path, &["patch", kind, name], &options).await?;
    Ok(())
}

async fn kubectl(
    kc_path: &Path,
    command: &[&str],
    options: &[&str],
) -> Result<String, String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["-n", LONGHORN_NAMESPACE, "--request-timeout=5s"])
        .args(command)
        .args(options)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use crate::testing::{add_worker, single_node_state};

    use super::*;

    fn longhorn_node(name: &str, takes_volumes: bool, reason: &str) -> Value {
        json!({
            "metadata": { "name": name },
            "spec": { "allowScheduling": takes_volumes },
            "status": { "conditions": [{ "type": "Ready", "reason": reason }] },
        })
    }

    #[tokio::test]
    async fn finds_only_nodes_that_left_for_good() {
        let state = single_node_state().await;
        let mut fleet = Vec::new();
        for ip in 11..=14 {
            fleet.push(add_worker(&state, ip, Utc::now()).await);
        }
        // 11, 12 and 13 were revoked; another server took the name of 12.
        for node in &mut fleet[..3] {
            node.state = NodeState::Revoked;
        }
        fleet[3].hostname = "worker-12".into();

        let gone = "KubernetesNodeGone";
        let known = [
            longhorn_node("worker-11", true, gone),
            longhorn_node("worker-12", true, gone),
            longhorn_node("worker-13", true, ""),
            longhorn_node("unknown", true, gone),
        ];
        let first = find_removed_nodes(&known, &fleet);
        assert_eq!(first, [("worker-11", Usage::TakesVolumes)]);

        // Longhorn refuses to delete a node while old copies remain, so this
        // must try again. It also refuses to disable a node twice.
        let refused_before = [longhorn_node("worker-11", false, gone)];
        let again = find_removed_nodes(&refused_before, &fleet);
        assert_eq!(again, [("worker-11", Usage::Disabled)]);
    }

    #[test]
    fn configured_policy_wins() {
        let chosen = json!({ "nodeDownPodDeletionPolicy": "do-nothing" });
        assert_eq!(node_down_policy(Some(&chosen)), "do-nothing");
        let other = json!({ "defaultReplicaCount": 3 });
        assert_eq!(node_down_policy(Some(&other)), NODE_DOWN_POLICY);
        assert_eq!(node_down_policy(None), NODE_DOWN_POLICY);
    }
}
