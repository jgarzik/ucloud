//! Shared fixtures for unit tests.

use std::net::Ipv4Addr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ucloud_bundle::init_organization;
use ucloud_core::{
    ClusterConfig, NodeCapabilities, NodeId, NodeRecord, NodeRole, NodeState,
};

use crate::state::AppState;
use crate::store::{put_json, MemoryStore};

/// A cluster with one controller and no Kubernetes.
pub(crate) async fn single_node_state() -> AppState {
    let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
    let init = init_organization(&cfg, Some("test-passphrase")).unwrap();
    let store = Arc::new(MemoryStore::default());
    AppState::seed_from_bundle(store, &init.bootstrap_bundle, None)
        .await
        .unwrap()
}

/// Adds an enrolled worker last heard from at `last_seen`.
pub(crate) async fn add_worker(
    state: &AppState,
    ip: u8,
    last_seen: DateTime<Utc>,
) -> NodeRecord {
    let node = NodeRecord {
        node_id: NodeId::new(),
        cluster_id: state.cluster0_id().clone(),
        hostname: format!("worker-{ip}"),
        role: NodeRole::Worker,
        state: NodeState::Ready,
        site: ucloud_core::default_node_site(),
        site_settled: false,
        wireguard_ip: Ipv4Addr::new(10, 90, 0, ip),
        wireguard_pubkey: format!("pk-{ip}"),
        endpoint: None,
        capabilities: NodeCapabilities {
            cpu_cores: 8,
            ..Default::default()
        },
        enrolled_at: last_seen,
        last_seen,
        boot_id: None,
        reboot_required: false,
        reboot_required_pkgs: Vec::new(),
        cordoned: false,
        reboot_requested_at: None,
        reboot_force: false,
    };
    put_json(
        state.store(),
        &format!("/ucloud/nodes/{}", node.node_id),
        &node,
    )
    .await
    .unwrap();
    node
}
