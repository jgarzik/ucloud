use chrono::{DateTime, Utc};
use tracing::{info, warn};
use ucloud_core::{
    HaMode, MaintenanceState, NodeId, NodeRecord, NodeRole, NodeState,
    RebootLockRecord, RebootPhase,
};
use uuid::Uuid;

use crate::k8s::{cordon_k8s_node, drain_k8s_node, uncordon_k8s_node};
use crate::server::effective_node_state;
use crate::state::AppState;
use crate::store::{
    compare_and_put_json, create_json_if_absent, get_json, get_json_with_rev,
    list_json, put_json,
};
use crate::CtlError;

/// Key storing cluster-wide maintenance pause / circuit-breaker state.
pub const MAINTENANCE_STATE_KEY: &str = "/ucloud/maintenance/state";

/// Prefix storing active per-node reboot locks.
pub const REBOOT_LOCKS_PREFIX: &str = "/ucloud/maintenance/locks/";

/// Default maximum time a node may hold a reboot lock before the circuit
/// breaker halts further automatic reboots (15 minutes).
pub const DEFAULT_REBOOT_TIMEOUT_SECS: i64 = 900;

/// Default `kubectl drain` timeout per node before safely aborting.
const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 120;

/// Outcome of evaluating reboot coordination for a node's heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebootDecision {
    pub lease_granted: bool,
    pub lock_id: Option<String>,
}

pub fn lock_key(node_id: &NodeId) -> String {
    format!("{REBOOT_LOCKS_PREFIX}{node_id}")
}

pub async fn load_maintenance_state(
    state: &AppState,
) -> Result<MaintenanceState, CtlError> {
    Ok(get_json(state.store(), MAINTENANCE_STATE_KEY)
        .await?
        .unwrap_or_default())
}

pub async fn list_reboot_locks(
    state: &AppState,
) -> Result<Vec<RebootLockRecord>, CtlError> {
    list_json(state.store(), REBOOT_LOCKS_PREFIX).await
}

/// Evaluates whether `node` has completed an in-flight reboot or should be
/// granted a new coordinated reboot lease (after cordon + drain + quorum
/// verification).
pub async fn evaluate_reboot_for_heartbeat(
    state: &AppState,
    node: &mut NodeRecord,
    k3s_ready: bool,
    now: DateTime<Utc>,
    timeout_secs: i64,
) -> Result<RebootDecision, CtlError> {
    let guard = state.maintenance_guard().lock().await;
    let node_lock_key = lock_key(&node.node_id);

    // 1. Check if this node already holds an active reboot lock.
    if let Some(lock) =
        get_json::<RebootLockRecord>(state.store(), &node_lock_key).await?
    {
        drop(guard);
        return handle_existing_lock(state, node, &lock, k3s_ready, now).await;
    }

    // 2. Run circuit breaker across all active reboot locks.
    let mut maint_state = load_maintenance_state(state).await?;
    let active_locks = list_reboot_locks(state).await?;
    let _ = check_circuit_breaker(
        state,
        &active_locks,
        &mut maint_state,
        now,
        timeout_secs,
    )
    .await?;

    // 3. Determine whether this node is eligible to reboot right now.
    let policy = &state.config().maintenance;
    let explicit_request = node.reboot_requested_at.is_some();
    let distro_tx_active =
        crate::distro_tx::distro_tx_blocks_legacy_reconcilers(state).await;
    let auto_eligible = node.reboot_required
        && policy.auto_reboot
        && !maint_state.paused
        && !distro_tx_active
        && policy.is_in_window(now);
    let manual_eligible =
        explicit_request && (!maint_state.paused || node.reboot_force);

    if !auto_eligible && !manual_eligible {
        return Ok(RebootDecision {
            lease_granted: false,
            lock_id: None,
        });
    }

    // 4. Enforce concurrency cap and controller HA quorum safety.
    let manifest = state.current_manifest().await?;
    let ha_mode = manifest.authoritative.governance.ha_mode;
    let all_nodes = state.load_merged_nodes().await?;
    let max_concurrent = usize::from(policy.max_concurrent_nodes.max(1));

    if !passes_safety_gates(
        state,
        node,
        &all_nodes,
        &active_locks,
        ha_mode,
        max_concurrent,
        now,
    ) {
        return Ok(RebootDecision {
            lease_granted: false,
            lock_id: None,
        });
    }

    // 5. Claim durable Draining lock under guard, then spawn cordon/drain in
    //    a background controller task so HTTP heartbeats NEVER block across
    //    long drains (avoids 30s client timeout stranding a draining node).
    let Some(lock) = try_claim_draining_lock(
        state,
        node,
        max_concurrent,
        now,
        explicit_request,
    )
    .await?
    else {
        return Ok(RebootDecision {
            lease_granted: false,
            lock_id: None,
        });
    };
    drop(guard);

    let active_node_count = all_nodes
        .iter()
        .filter(|n| n.state != NodeState::Revoked)
        .count();
    node.state = NodeState::Draining;
    node.cordoned = true;
    let lock_id = lock.lock_id.clone();
    spawn_background_drain(
        state.clone(),
        node.node_id.clone(),
        node.hostname.clone(),
        node.reboot_force,
        active_node_count,
        lock,
        explicit_request,
    )
    .await;
    Ok(RebootDecision {
        lease_granted: false,
        lock_id: Some(lock_id),
    })
}

async fn handle_existing_lock(
    state: &AppState,
    node: &mut NodeRecord,
    lock: &RebootLockRecord,
    k3s_ready: bool,
    now: DateTime<Utc>,
) -> Result<RebootDecision, CtlError> {
    if lock.phase == RebootPhase::Draining {
        node.state = NodeState::Draining;
        node.cordoned = true;
        // Resume an orphaned drain if the controller that started draining
        // crashed/restarted or failed over to another HA peer.
        let is_running =
            state.active_drains().lock().await.contains(&node.node_id);
        if !is_running && (now - lock.acquired_at).num_seconds() >= 30 {
            let all_nodes = state.load_merged_nodes().await?;
            let active_node_count = all_nodes
                .iter()
                .filter(|n| n.state != NodeState::Revoked)
                .count();
            warn!(
                node = %node.hostname,
                lock_id = %lock.lock_id,
                "resuming orphaned Draining lock in background"
            );
            spawn_background_drain(
                state.clone(),
                node.node_id.clone(),
                node.hostname.clone(),
                node.reboot_force,
                active_node_count,
                lock.clone(),
                node.reboot_requested_at.is_some(),
            )
            .await;
        }
        return Ok(RebootDecision {
            lease_granted: false,
            lock_id: Some(lock.lock_id.clone()),
        });
    }

    let boot_changed = match (&lock.pre_reboot_boot_id, &node.boot_id) {
        (Some(before), Some(after)) => before != after,
        (None, _) => {
            !node.reboot_required
                && lock
                    .reboot_issued_at
                    .is_some_and(|t| (now - t).num_seconds() > 15)
        }
        (Some(_), None) => false,
    };

    if boot_changed && !node.reboot_required && k3s_ready {
        if let Err(err) =
            uncordon_k8s_node(state.kubeconfig(), &node.hostname).await
        {
            warn!(
                node = %node.hostname,
                error = %err,
                "failed to uncordon node after reboot; keeping lock"
            );
            return Ok(RebootDecision {
                lease_granted: false,
                lock_id: Some(lock.lock_id.clone()),
            });
        }
        state.store().delete(&lock_key(&node.node_id)).await?;
        node.cordoned = false;
        node.state = NodeState::Ready;
        node.reboot_requested_at = None;
        node.reboot_force = false;
        info!(
            node = %node.hostname,
            lock_id = %lock.lock_id,
            "node recovered after reboot; uncordoned and released lock"
        );
        return Ok(RebootDecision {
            lease_granted: false,
            lock_id: None,
        });
    }

    if !boot_changed {
        // Heartbeat raced `systemctl reboot`; re-confirm the granted lease.
        node.state = NodeState::Draining;
        node.cordoned = true;
        return Ok(RebootDecision {
            lease_granted: true,
            lock_id: Some(lock.lock_id.clone()),
        });
    }

    // Boot ID changed, but k3s is not ready yet (or reboot-required persists):
    // hold the lock until post-reboot health verification passes.
    node.state = NodeState::Pending;
    node.cordoned = true;
    Ok(RebootDecision {
        lease_granted: false,
        lock_id: Some(lock.lock_id.clone()),
    })
}

async fn check_circuit_breaker(
    state: &AppState,
    active_locks: &[RebootLockRecord],
    maint_state: &mut MaintenanceState,
    now: DateTime<Utc>,
    timeout_secs: i64,
) -> Result<bool, CtlError> {
    if maint_state.paused {
        return Ok(false);
    }
    for lock in active_locks {
        if (now - lock.acquired_at).num_seconds() > timeout_secs {
            let reason = format!(
                "circuit breaker: node `{}` did not recover within \
                 {timeout_secs}s after reboot; automatic reboots halted",
                lock.hostname
            );
            warn!(node = %lock.hostname, %reason);
            maint_state.paused = true;
            maint_state.pause_reason = Some(reason);
            maint_state.paused_by = Some("system:reboot-controller".into());
            maint_state.paused_at = Some(now);
            put_json(state.store(), MAINTENANCE_STATE_KEY, maint_state)
                .await?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn passes_safety_gates(
    state: &AppState,
    node: &NodeRecord,
    all_nodes: &[NodeRecord],
    active_locks: &[RebootLockRecord],
    ha_mode: HaMode,
    max_concurrent: usize,
    now: DateTime<Utc>,
) -> bool {
    if active_locks.len() >= max_concurrent {
        return false;
    }
    if node.role == NodeRole::Controller {
        // Never reboot more than 1 controller simultaneously.
        if active_locks.iter().any(|l| l.role == NodeRole::Controller) {
            return false;
        }
        // In HA mode, every other non-revoked controller must be healthy so
        // rebooting this controller preserves Raft quorum (N-1 healthy).
        if ha_mode == HaMode::Ha && !node.reboot_force {
            let self_id = state.local_node_id();
            let all_peers_ready = all_nodes
                .iter()
                .filter(|n| {
                    n.role == NodeRole::Controller
                        && n.state != NodeState::Revoked
                        && n.node_id != node.node_id
                })
                .all(|peer| {
                    effective_node_state(peer, now, self_id)
                        == NodeState::Ready
                });
            if !all_peers_ready {
                warn!(
                    node = %node.hostname,
                    "deferring controller reboot: not all HA peer controllers \
                     are Ready"
                );
                return false;
            }
        }
    }
    true
}

async fn try_claim_draining_lock(
    state: &AppState,
    node: &NodeRecord,
    max_concurrent: usize,
    now: DateTime<Utc>,
    explicit_request: bool,
) -> Result<Option<RebootLockRecord>, CtlError> {
    let lock_id = Uuid::now_v7().to_string();
    let reason = if explicit_request {
        "admin-requested reboot".to_string()
    } else {
        "unattended security update (/var/run/reboot-required)".to_string()
    };
    let lock = RebootLockRecord {
        lock_id,
        node_id: node.node_id.clone(),
        hostname: node.hostname.clone(),
        role: node.role,
        phase: RebootPhase::Draining,
        pre_reboot_boot_id: node.boot_id.clone(),
        reason,
        acquired_at: now,
        reboot_issued_at: None,
    };

    let key = lock_key(&node.node_id);
    if !create_json_if_absent(state.store(), &key, &lock).await? {
        return Ok(None);
    }

    // Linearizable multi-controller tie-breaker: re-read all locks and back
    // off if concurrent controllers exceeded concurrency or controller limit.
    let mut post_locks = list_reboot_locks(state).await?;
    post_locks.sort_by(|a, b| a.node_id.as_str().cmp(b.node_id.as_str()));
    let ctrl_locks: Vec<&RebootLockRecord> = post_locks
        .iter()
        .filter(|l| l.role == NodeRole::Controller)
        .collect();
    let lost_ctrl_race = node.role == NodeRole::Controller
        && ctrl_locks.len() > 1
        && ctrl_locks.first().map(|l| &l.node_id) != Some(&node.node_id);
    let lost_conc_race = post_locks.len() > max_concurrent
        && !post_locks
            .iter()
            .take(max_concurrent)
            .any(|l| l.node_id == node.node_id);
    if lost_ctrl_race || lost_conc_race {
        let _ = state.store().delete(&key).await;
        return Ok(None);
    }
    Ok(Some(lock))
}

async fn spawn_background_drain(
    state: AppState,
    node_id: NodeId,
    hostname: String,
    reboot_force: bool,
    active_node_count: usize,
    mut lock: RebootLockRecord,
    explicit_request: bool,
) {
    {
        let mut active = state.active_drains().lock().await;
        if !active.insert(node_id.clone()) {
            return;
        }
    }
    tokio::spawn(async move {
        let key = lock_key(&node_id);
        let cordon_res = cordon_k8s_node(state.kubeconfig(), &hostname).await;
        let drain_res = if cordon_res.is_ok() && active_node_count > 1 {
            drain_k8s_node(
                state.kubeconfig(),
                &hostname,
                reboot_force,
                DEFAULT_DRAIN_TIMEOUT_SECS,
            )
            .await
        } else {
            cordon_res
        };

        if let Err(err) = drain_res {
            warn!(
                node = %hostname,
                error = %err,
                "background cordon/drain failed (PDB or timeout); aborting reboot"
            );
            let _ = uncordon_k8s_node(state.kubeconfig(), &hostname).await;
            let _ = state.store().delete(&key).await;
            clear_aborted_drain_node_state(
                &state,
                &node_id,
                explicit_request && !reboot_force,
            )
            .await;
        } else if let Ok(Some((cur_lock, rev))) =
            get_json_with_rev::<RebootLockRecord>(state.store(), &key).await
        {
            if cur_lock.lock_id == lock.lock_id {
                lock.phase = RebootPhase::Rebooting;
                lock.reboot_issued_at = Some(Utc::now());
                let _ = compare_and_put_json(state.store(), &key, rev, &lock)
                    .await;
                info!(
                    node = %hostname,
                    lock_id = %lock.lock_id,
                    "background drain complete; reboot lease ready"
                );
            }
        }
        state.active_drains().lock().await.remove(&node_id);
    });
}

async fn clear_aborted_drain_node_state(
    state: &AppState,
    node_id: &NodeId,
    clear_request: bool,
) {
    let node_key = format!("/ucloud/nodes/{node_id}");
    for _ in 0..4 {
        let Ok(Some((mut node, rev))) =
            get_json_with_rev::<NodeRecord>(state.store(), &node_key).await
        else {
            return;
        };
        if node.state == NodeState::Revoked {
            return;
        }
        node.cordoned = false;
        if node.state == NodeState::Draining {
            node.state = NodeState::Ready;
        }
        if clear_request {
            node.reboot_requested_at = None;
        }
        if compare_and_put_json(state.store(), &node_key, rev, &node)
            .await
            .unwrap_or(false)
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use chrono::Duration;
    use ucloud_bundle::init_organization;
    use ucloud_core::{ClusterConfig, NodeCapabilities};

    use crate::store::MemoryStore;

    use super::*;

    async fn seeded_state(
        window_utc: &str,
        max_concurrent: u16,
        ha_mode: HaMode,
    ) -> (AppState, NodeRecord) {
        let mut cfg =
            ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        cfg.maintenance.window_utc = window_utc.to_string();
        cfg.maintenance.max_concurrent_nodes = max_concurrent;
        let mut init =
            init_organization(&cfg, Some("test-passphrase")).unwrap();
        if ha_mode == HaMode::Ha {
            let root_kp = init
                .recovery_kit
                .unseal_with_passphrase("test-passphrase")
                .unwrap();
            let root_ca = init
                .bootstrap_bundle
                .manifest
                .authoritative
                .root_ca_cert_pem
                .clone();
            let mut next_auth =
                init.bootstrap_bundle.manifest.authoritative.clone();
            next_auth.revision += 1;
            next_auth.governance.ha_mode = HaMode::Ha;
            init.bootstrap_bundle.manifest = init
                .bootstrap_bundle
                .manifest
                .update_authoritative(
                    next_auth,
                    &[(&root_kp, root_ca.as_str())],
                )
                .unwrap();
        }
        let store = Arc::new(MemoryStore::default());
        let state =
            AppState::seed_from_bundle(store, &init.bootstrap_bundle, None)
                .await
                .unwrap();
        let node0: NodeRecord = get_json(
            state.store(),
            &format!("/ucloud/nodes/{}", init.bootstrap_bundle.node0_id),
        )
        .await
        .unwrap()
        .unwrap();
        (state, node0)
    }

    fn make_node(
        state: &AppState,
        hostname: &str,
        role: NodeRole,
        ip: Ipv4Addr,
        now: DateTime<Utc>,
    ) -> NodeRecord {
        NodeRecord {
            node_id: NodeId::new(),
            cluster_id: state.cluster0_id().clone(),
            hostname: hostname.to_string(),
            role,
            state: NodeState::Ready,
            site: ucloud_core::default_node_site(),
            site_settled: false,
            wireguard_ip: ip,
            wireguard_pubkey: String::new(),
            endpoint: None,
            capabilities: NodeCapabilities::default(),
            enrolled_at: now,
            last_seen: now,
            boot_id: Some(format!("boot-{hostname}-1")),
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            cordoned: false,
            reboot_requested_at: None,
            reboot_force: false,
        }
    }

    #[tokio::test]
    async fn coordinates_serial_worker_reboots_and_verifies_boot_recovery() {
        let (state, _ctrl) =
            seeded_state("00:00-24:00", 1, HaMode::SingleNode).await;
        let now = Utc::now();
        let mut w1 = make_node(
            &state,
            "w1",
            NodeRole::Worker,
            Ipv4Addr::new(10, 90, 0, 2),
            now,
        );
        let mut w2 = make_node(
            &state,
            "w2",
            NodeRole::Worker,
            Ipv4Addr::new(10, 90, 0, 3),
            now,
        );
        w1.reboot_required = true;
        w2.reboot_required = true;
        put_json(state.store(), &format!("/ucloud/nodes/{}", w1.node_id), &w1)
            .await
            .unwrap();
        put_json(state.store(), &format!("/ucloud/nodes/{}", w2.node_id), &w2)
            .await
            .unwrap();

        // w1 claims Draining lock immediately without blocking heartbeat, then
        // background drain transitions lock to Rebooting for the next heartbeat.
        let d1_start =
            evaluate_reboot_for_heartbeat(&state, &mut w1, true, now, 900)
                .await
                .unwrap();
        assert!(!d1_start.lease_granted);
        assert!(d1_start.lock_id.is_some());
        assert!(w1.cordoned);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let d1 =
            evaluate_reboot_for_heartbeat(&state, &mut w1, true, now, 900)
                .await
                .unwrap();
        assert!(d1.lease_granted);
        assert!(w1.cordoned);

        // w2 must wait while w1 holds the lock.
        let d2 =
            evaluate_reboot_for_heartbeat(&state, &mut w2, true, now, 900)
                .await
                .unwrap();
        assert!(!d2.lease_granted);

        // w1 returns with a new boot_id, but k3s is not ready yet -> lock stays.
        w1.boot_id = Some("boot-w1-2".to_string());
        w1.reboot_required = false;
        let d1_booting =
            evaluate_reboot_for_heartbeat(&state, &mut w1, false, now, 900)
                .await
                .unwrap();
        assert!(!d1_booting.lease_granted);
        assert!(d1_booting.lock_id.is_some());
        assert!(w1.cordoned);

        // w1 reports k3s_ready = true -> lock released & uncordoned.
        let d1_done =
            evaluate_reboot_for_heartbeat(&state, &mut w1, true, now, 900)
                .await
                .unwrap();
        assert!(!d1_done.lease_granted);
        assert!(d1_done.lock_id.is_none());
        assert!(!w1.cordoned);

        // Now w2 claims Draining lock, finishes background drain, and gets lease!
        let d2_start =
            evaluate_reboot_for_heartbeat(&state, &mut w2, true, now, 900)
                .await
                .unwrap();
        assert!(d2_start.lock_id.is_some());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let d2_now =
            evaluate_reboot_for_heartbeat(&state, &mut w2, true, now, 900)
                .await
                .unwrap();
        assert!(d2_now.lease_granted);
    }

    #[tokio::test]
    async fn ha_controller_quorum_gate_blocks_degraded_and_concurrent_reboots()
    {
        let (state, mut n1) = seeded_state("00:00-24:00", 2, HaMode::Ha).await;
        let now = Utc::now();
        n1.boot_id = Some("boot-n1-1".to_string());
        n1.reboot_required = true;
        n1.last_seen = now;
        put_json(state.store(), &format!("/ucloud/nodes/{}", n1.node_id), &n1)
            .await
            .unwrap();

        let mut n2 = make_node(
            &state,
            "node2",
            NodeRole::Controller,
            Ipv4Addr::new(10, 90, 0, 2),
            now - Duration::seconds(60), // stale / Offline!
        );
        let mut n3 = make_node(
            &state,
            "node3",
            NodeRole::Controller,
            Ipv4Addr::new(10, 90, 0, 3),
            now,
        );
        n3.reboot_required = true;
        put_json(state.store(), &format!("/ucloud/nodes/{}", n2.node_id), &n2)
            .await
            .unwrap();
        put_json(state.store(), &format!("/ucloud/nodes/{}", n3.node_id), &n3)
            .await
            .unwrap();

        // With node2 stale/offline, node1 must NOT reboot (protects quorum).
        let blocked =
            evaluate_reboot_for_heartbeat(&state, &mut n1, true, now, 900)
                .await
                .unwrap();
        assert!(!blocked.lease_granted);

        // Once node2 is healthy again, node1 claims Draining lock and gets lease...
        n2.last_seen = now;
        put_json(state.store(), &format!("/ucloud/nodes/{}", n2.node_id), &n2)
            .await
            .unwrap();
        let draining =
            evaluate_reboot_for_heartbeat(&state, &mut n1, true, now, 900)
                .await
                .unwrap();
        assert!(draining.lock_id.is_some());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let granted =
            evaluate_reboot_for_heartbeat(&state, &mut n1, true, now, 900)
                .await
                .unwrap();
        assert!(granted.lease_granted);

        // ...but node3 is STILL blocked (max 1 controller at a time even when
        // max_concurrent_nodes = 2).
        let second_ctrl =
            evaluate_reboot_for_heartbeat(&state, &mut n3, true, now, 900)
                .await
                .unwrap();
        assert!(!second_ctrl.lease_granted);
    }

    #[tokio::test]
    async fn circuit_breaker_halts_automatic_reboots_on_stuck_node() {
        let (state, _ctrl) =
            seeded_state("00:00-24:00", 2, HaMode::SingleNode).await;
        let t0 = Utc::now();
        let mut w1 = make_node(
            &state,
            "w1",
            NodeRole::Worker,
            Ipv4Addr::new(10, 90, 0, 2),
            t0,
        );
        let mut w2 = make_node(
            &state,
            "w2",
            NodeRole::Worker,
            Ipv4Addr::new(10, 90, 0, 3),
            t0,
        );
        w1.reboot_required = true;
        w2.reboot_required = true;
        put_json(state.store(), &format!("/ucloud/nodes/{}", w1.node_id), &w1)
            .await
            .unwrap();
        put_json(state.store(), &format!("/ucloud/nodes/{}", w2.node_id), &w2)
            .await
            .unwrap();

        let d1_start =
            evaluate_reboot_for_heartbeat(&state, &mut w1, true, t0, 60)
                .await
                .unwrap();
        assert!(d1_start.lock_id.is_some());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let d1 = evaluate_reboot_for_heartbeat(&state, &mut w1, true, t0, 60)
            .await
            .unwrap();
        assert!(d1.lease_granted);

        // 120 seconds later (> 60s timeout), w1 still hasn't recovered ->
        // evaluating w2 must trip the circuit breaker and refuse w2!
        let t1 = t0 + Duration::seconds(120);
        let d2 = evaluate_reboot_for_heartbeat(&state, &mut w2, true, t1, 60)
            .await
            .unwrap();
        assert!(!d2.lease_granted);

        let st = load_maintenance_state(&state).await.unwrap();
        assert!(st.paused);
        assert!(st
            .pause_reason
            .as_deref()
            .unwrap_or("")
            .contains("circuit breaker"));
    }

    #[tokio::test]
    async fn resumes_orphaned_draining_lock_after_controller_restart() {
        let (state, _ctrl) =
            seeded_state("00:00-24:00", 1, HaMode::SingleNode).await;
        let t0 = Utc::now();
        let mut w1 = make_node(
            &state,
            "w1",
            NodeRole::Worker,
            Ipv4Addr::new(10, 90, 0, 2),
            t0,
        );
        w1.reboot_required = true;
        put_json(state.store(), &format!("/ucloud/nodes/{}", w1.node_id), &w1)
            .await
            .unwrap();

        // Simulate a Draining lock left behind by a crashed controller 45s ago
        // (no local background drain task is registered in active_drains).
        let orphaned = RebootLockRecord {
            lock_id: Uuid::now_v7().to_string(),
            node_id: w1.node_id.clone(),
            hostname: w1.hostname.clone(),
            role: w1.role,
            phase: RebootPhase::Draining,
            pre_reboot_boot_id: w1.boot_id.clone(),
            reason: "simulated crash".into(),
            acquired_at: t0 - Duration::seconds(45),
            reboot_issued_at: None,
        };
        put_json(state.store(), &lock_key(&w1.node_id), &orphaned)
            .await
            .unwrap();

        let d1 = evaluate_reboot_for_heartbeat(&state, &mut w1, true, t0, 900)
            .await
            .unwrap();
        assert!(!d1.lease_granted);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let d2 = evaluate_reboot_for_heartbeat(&state, &mut w1, true, t0, 900)
            .await
            .unwrap();
        assert!(d2.lease_granted);
    }
}
