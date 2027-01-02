use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Stdio;

use axum::extract::{Extension, Path as AxumPath, State};
use axum::Json;
use chrono::Utc;
use tokio::process::Command;
use tracing::{info, warn};
use ucloud_api::{
    CreateStoragePoolRequest, NodeStorageSummary, SetNodeSiteRequest,
    StorageDfResponse, StoragePoolMutationResponse, StoragePoolStatus,
    UpdateStoragePoolRequest, VolumeSummary,
};
use ucloud_core::{
    authorize, compute_storage_reserve_bytes, parse_k8s_memory_bytes,
    validate_pool_name, validate_site_name, Action, DiskMediaType,
    NodeCapabilities, NodeId, NodeRecord, NodeState, Role, StorageMediaFilter,
    StoragePoolRecord, DEFAULT_NODE_SITE,
};

use crate::departure::staying_nodes;
use crate::k8s::{
    apply_yaml, kubectl_bin, parse_image_semver, parse_semver_triple,
    platform_bom, probe_k8s_server_version,
};
use crate::liveness::silent_node_ids;
use crate::longhorn::{self, NODE_DOWN_POLICY};
use crate::server::{
    authenticate_caller, effective_node_state, PeerClientCert,
};
use crate::state::AppState;
use crate::store::{
    compare_and_put_json, create_json_if_absent, get_json, get_json_with_rev,
    list_json, put_json,
};
use crate::upgrade::ACTIVE_UPGRADE_KEY;
use crate::CtlError;

pub const STORAGE_POOL_PREFIX: &str = "/ucloud/storage/pools/";
pub const STORAGE_DEFAULT_POOL_KEY: &str = "/ucloud/storage/default_pool";
pub const LONGHORN_DATA_PATH: &str = "/var/lib/ucloud/storage";
pub const LONGHORN_NAMESPACE: &str = "longhorn-system";
pub const SCRATCH_POOL_NAME: &str = "scratch";

#[must_use]
pub fn longhorn_chart_version() -> &'static str {
    platform_bom().longhorn.version.as_str()
}

#[must_use]
pub fn longhorn_step_1_12_version() -> &'static str {
    platform_bom().longhorn.step_1_12_version.as_str()
}

#[must_use]
pub fn longhorn_1_13_min_k8s_minor() -> u32 {
    platform_bom().longhorn.min_k8s_minor_1_13
}

fn pool_key(name: &str) -> String {
    format!("{STORAGE_POOL_PREFIX}{name}")
}

fn auto_pool_name_for_site(
    site: &str,
    existing: &[StoragePoolRecord],
) -> String {
    if !existing.iter().any(|p| p.name == site) {
        return site.to_string();
    }
    let prefixed = format!("site-{site}");
    if prefixed.len() <= 48 && !existing.iter().any(|p| p.name == prefixed) {
        return prefixed;
    }
    site.to_string()
}

fn pick_default_pool_name(
    pools: &[StoragePoolRecord],
    active_sites: &BTreeSet<String>,
    primary_site: &str,
    current_default: Option<&str>,
) -> Option<String> {
    if let Some(cur_name) = current_default {
        if let Some(cur) = pools.iter().find(|p| p.name == cur_name) {
            let empty_sited =
                cur.site != "*" && !active_sites.contains(&cur.site);
            let has_replacement = pools.iter().any(|q| q.site == primary_site);
            if !empty_sited || !has_replacement {
                return Some(cur.name.clone());
            }
        }
    }
    pools
        .iter()
        .find(|p| p.site == primary_site && p.name == primary_site)
        .or_else(|| pools.iter().find(|p| p.site == primary_site))
        .or_else(|| pools.first())
        .map(|p| p.name.clone())
}

fn apply_default_and_sort(
    pools: &mut [StoragePoolRecord],
    default_name: Option<&str>,
) {
    for p in pools.iter_mut() {
        p.is_default = default_name == Some(p.name.as_str());
    }
    pools.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.name.cmp(&b.name))
    });
}

async fn cas_set_default_pool(
    state: &AppState,
    pool_name: &str,
) -> Result<(), CtlError> {
    let target = pool_name.to_string();
    for _ in 0..8 {
        let rev = get_json_with_rev::<String>(
            state.store(),
            STORAGE_DEFAULT_POOL_KEY,
        )
        .await?
        .map_or(0, |(_, r)| r);
        if compare_and_put_json(
            state.store(),
            STORAGE_DEFAULT_POOL_KEY,
            rev,
            &target,
        )
        .await?
        {
            return Ok(());
        }
    }
    Err(CtlError::Conflict(
        "default storage pool was updated concurrently; retry".to_string(),
    ))
}

/// Strictly read-only loader for `GET` handlers (`clu status`, `clu df`,
/// `clu storage pool list|show`): never writes to `ucloud-etcd` or Kubernetes
/// so concurrent HA reads can never race with `set-default` or reconcilers.
pub async fn load_storage_pools_readonly(
    state: &AppState,
    nodes: &[NodeRecord],
) -> Result<Vec<StoragePoolRecord>, CtlError> {
    let active_nodes: Vec<&NodeRecord> =
        nodes.iter().filter(|n| n.is_placed()).collect();
    let mut pools: Vec<StoragePoolRecord> =
        list_json(state.store(), STORAGE_POOL_PREFIX).await?;
    let stored_default: Option<String> =
        get_json(state.store(), STORAGE_DEFAULT_POOL_KEY).await?;

    let mut active_sites: BTreeSet<String> =
        active_nodes.iter().map(|n| n.site.clone()).collect();
    if active_sites.is_empty() {
        active_sites.insert(DEFAULT_NODE_SITE.to_string());
    }
    let primary_site = active_nodes
        .iter()
        .find(|n| n.role == ucloud_core::NodeRole::Controller)
        .map(|n| n.site.clone())
        .or_else(|| active_sites.iter().next().cloned())
        .unwrap_or_else(|| DEFAULT_NODE_SITE.to_string());

    for site in &active_sites {
        if !pools
            .iter()
            .any(|p| p.site == *site && p.media == StorageMediaFilter::Any)
        {
            let name = auto_pool_name_for_site(site, &pools);
            pools.push(StoragePoolRecord {
                name,
                site: site.clone(),
                media: StorageMediaFilter::Any,
                replicas: 2,
                is_default: false,
                auto_managed: true,
                created_at: Utc::now(),
            });
        }
    }
    if !pools.iter().any(|p| p.name == SCRATCH_POOL_NAME) {
        pools.push(StoragePoolRecord {
            name: SCRATCH_POOL_NAME.to_string(),
            site: "*".to_string(),
            media: StorageMediaFilter::Any,
            replicas: 1,
            is_default: false,
            auto_managed: true,
            created_at: Utc::now(),
        });
    }

    let legacy_default =
        pools.iter().find(|p| p.is_default).map(|p| p.name.clone());
    let desired_default = pick_default_pool_name(
        &pools,
        &active_sites,
        &primary_site,
        stored_default.as_deref().or(legacy_default.as_deref()),
    );
    apply_default_and_sort(&mut pools, desired_default.as_deref());
    Ok(pools)
}

/// Ensures auto-managed site pools and the cluster-wide 1-copy `scratch` pool
/// exist in `ucloud-etcd`, and guarantees a single CAS-managed default pool in
/// `/ucloud/storage/default_pool`.
pub async fn ensure_auto_storage_pools(
    state: &AppState,
    allow_prune: bool,
) -> Result<Vec<StoragePoolRecord>, CtlError> {
    let _pool_guard = state.lock_storage_pool().await;
    ensure_auto_storage_pools_locked(state, allow_prune).await
}

async fn ensure_auto_storage_pools_locked(
    state: &AppState,
    allow_prune: bool,
) -> Result<Vec<StoragePoolRecord>, CtlError> {
    let nodes = state.load_merged_nodes().await?;
    let active_nodes: Vec<&NodeRecord> =
        nodes.iter().filter(|n| n.is_placed()).collect();
    let mut pools: Vec<StoragePoolRecord> =
        list_json(state.store(), STORAGE_POOL_PREFIX).await?;

    let mut active_sites: BTreeSet<String> =
        active_nodes.iter().map(|n| n.site.clone()).collect();
    if active_sites.is_empty() {
        active_sites.insert(DEFAULT_NODE_SITE.to_string());
    }

    let primary_site = active_nodes
        .iter()
        .find(|n| n.role == ucloud_core::NodeRole::Controller)
        .map(|n| n.site.clone())
        .or_else(|| active_sites.iter().next().cloned())
        .unwrap_or_else(|| DEFAULT_NODE_SITE.to_string());

    // Ensure one 2-copy general-purpose pool per active site.
    for site in &active_sites {
        if !pools
            .iter()
            .any(|p| p.site == *site && p.media == StorageMediaFilter::Any)
        {
            let name = auto_pool_name_for_site(site, &pools);
            let rec = StoragePoolRecord {
                name,
                site: site.clone(),
                media: StorageMediaFilter::Any,
                replicas: 2,
                is_default: false,
                auto_managed: true,
                created_at: Utc::now(),
            };
            if create_json_if_absent(state.store(), &pool_key(&rec.name), &rec)
                .await?
            {
                pools.push(rec);
            } else if let Some(existing) = get_json::<StoragePoolRecord>(
                state.store(),
                &pool_key(&rec.name),
            )
            .await?
            {
                pools.push(existing);
            }
        }
    }

    // Ensure cluster-wide 1-copy strict-local `scratch` pool.
    if !pools.iter().any(|p| p.name == SCRATCH_POOL_NAME) {
        let scratch = StoragePoolRecord {
            name: SCRATCH_POOL_NAME.to_string(),
            site: "*".to_string(),
            media: StorageMediaFilter::Any,
            replicas: 1,
            is_default: false,
            auto_managed: true,
            created_at: Utc::now(),
        };
        if create_json_if_absent(
            state.store(),
            &pool_key(&scratch.name),
            &scratch,
        )
        .await?
        {
            pools.push(scratch);
        } else if let Some(existing) = get_json::<StoragePoolRecord>(
            state.store(),
            &pool_key(&scratch.name),
        )
        .await?
        {
            pools.push(existing);
        }
    }

    let effective_default = reconcile_default_pool_key_cas(
        state,
        &pools,
        &active_sites,
        &primary_site,
    )
    .await?;

    apply_default_and_sort(&mut pools, effective_default.as_deref());
    if allow_prune {
        prune_empty_auto_pools(state, &active_sites, &mut pools).await?;
    }
    Ok(pools)
}

async fn reconcile_default_pool_key_cas(
    state: &AppState,
    pools: &[StoragePoolRecord],
    active_sites: &BTreeSet<String>,
    primary_site: &str,
) -> Result<Option<String>, CtlError> {
    let existing_default =
        get_json_with_rev::<String>(state.store(), STORAGE_DEFAULT_POOL_KEY)
            .await?;
    let (stored_name, stored_rev) = match &existing_default {
        Some((name, rev)) => (Some(name.as_str()), *rev),
        None => (None, 0),
    };
    let legacy_default =
        pools.iter().find(|p| p.is_default).map(|p| p.name.clone());
    let desired_default = pick_default_pool_name(
        pools,
        active_sites,
        primary_site,
        stored_name.or(legacy_default.as_deref()),
    );
    let Some(want) = desired_default.as_deref() else {
        return Ok(None);
    };
    if stored_name == Some(want) {
        return Ok(Some(want.to_string()));
    }
    if compare_and_put_json(
        state.store(),
        STORAGE_DEFAULT_POOL_KEY,
        stored_rev,
        &want.to_string(),
    )
    .await?
    {
        Ok(Some(want.to_string()))
    } else {
        get_json::<String>(state.store(), STORAGE_DEFAULT_POOL_KEY).await
    }
}

/// Auto-prunes empty, non-default auto-managed site pools (e.g. `default`
/// after all nodes move to explicit sites like `us`/`sgp`) once zero PVCs
/// reference their `StorageClass`. Deletes the Kubernetes `StorageClass`
/// first so a failed delete never leaves an orphaned class behind, and skips
/// pruning whenever a configured kubeconfig is not yet present on disk.
async fn prune_empty_auto_pools(
    state: &AppState,
    active_sites: &BTreeSet<String>,
    pools: &mut Vec<StoragePoolRecord>,
) -> Result<(), CtlError> {
    let stale_candidates: Vec<(String, String)> = pools
        .iter()
        .filter(|p| {
            p.auto_managed
                && !p.is_default
                && p.site != "*"
                && !active_sites.contains(&p.site)
        })
        .map(|p| (p.name.clone(), p.storage_class_name()))
        .collect();
    if stale_candidates.is_empty() {
        return Ok(());
    }
    // Fail closed when kubeconfig is configured but not yet initialized (e.g.
    // a new HA controller starting up) so we never prune an in-use pool from
    // shared etcd without verifying k8s PVCs.
    let in_use_classes = match state.kubeconfig() {
        Some(kc_path) if kc_path.exists() => {
            let Ok(set) = fetch_active_pvc_storage_classes(kc_path).await
            else {
                return Ok(());
            };
            set
        }
        Some(_) => return Ok(()),
        None => BTreeSet::new(),
    };
    let mut pruned = BTreeSet::new();
    for (name, sc) in stale_candidates {
        if in_use_classes.contains(&sc) {
            continue;
        }
        if let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) {
            if let Err(err) = delete_k8s_storage_class(kc_path, &sc).await {
                warn!(
                    pool = %name,
                    storage_class = %sc,
                    error = %err,
                    "deferring empty auto-pool prune because StorageClass \
                     delete failed"
                );
                continue;
            }
        }
        state.store().delete(&pool_key(&name)).await?;
        pruned.insert(name.clone());
        info!(
            pool = %name,
            storage_class = %sc,
            "pruned empty auto-managed site storage pool"
        );
    }
    if !pruned.is_empty() {
        pools.retain(|p| !pruned.contains(&p.name));
    }
    Ok(())
}

async fn delete_k8s_storage_class(
    kc_path: &Path,
    sc_name: &str,
) -> Result<(), String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "delete",
            "storageclass",
            sc_name,
            "--ignore-not-found",
            "--request-timeout=5s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Garbage-collects any orphaned Kubernetes `StorageClass` carrying a
/// `ucloud.io/pool` annotation whose pool record no longer exists in etcd
/// and has zero active PVCs referencing it.
async fn prune_orphaned_ucloud_storage_classes(
    kc_path: &Path,
    pools: &[StoragePoolRecord],
) {
    let Ok(in_use) = fetch_active_pvc_storage_classes(kc_path).await else {
        return;
    };
    let Ok(out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["get", "storageclass", "-o", "json", "--request-timeout=5s"])
        .output()
        .await
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
    else {
        return;
    };
    let known_classes: BTreeSet<String> = pools
        .iter()
        .map(StoragePoolRecord::storage_class_name)
        .collect();
    for item in val
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let has_ucloud_pool = item
            .pointer("/metadata/annotations/ucloud.io~1pool")
            .and_then(serde_json::Value::as_str)
            .is_some();
        let Some(sc_name) = item
            .pointer("/metadata/name")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        if has_ucloud_pool
            && !known_classes.contains(sc_name)
            && !in_use.contains(sc_name)
        {
            if let Err(err) = delete_k8s_storage_class(kc_path, sc_name).await
            {
                warn!(
                    storage_class = sc_name,
                    error = %err,
                    "failed to delete orphaned ucloud StorageClass"
                );
            } else {
                info!(
                    storage_class = sc_name,
                    "garbage-collected orphaned ucloud StorageClass"
                );
            }
        }
    }
}

async fn fetch_active_pvc_storage_classes(
    kc_path: &Path,
) -> Result<BTreeSet<String>, String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["get", "pvc", "-A", "-o", "json", "--request-timeout=5s"])
        .output()
        .await
        .map_err(|e| format!("failed to run kubectl get pvc: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "kubectl get pvc failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("failed to parse PVC list JSON: {e}"))?;
    let mut classes = BTreeSet::new();
    for item in val
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(sc) = item
            .pointer("/spec/storageClassName")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        {
            classes.insert(sc.to_string());
        }
    }
    Ok(classes)
}

/// Computes the exact maximum replicated capacity `C` that can be placed across
/// heterogeneous nodes with anti-affinity (`replicas` distinct nodes per
/// volume): the largest `C` such that `sum(min(node_i, C)) >= replicas * C`.
#[must_use]
pub fn max_replicated_capacity(per_node: &[u64], replicas: u8) -> u64 {
    let r = u128::from(replicas.max(1));
    if per_node.len() < usize::from(replicas.max(1)) {
        return 0;
    }
    let sum: u128 = per_node.iter().map(|&v| u128::from(v)).sum();
    let mut lo = 0u128;
    let mut hi = sum / r;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let placed: u128 =
            per_node.iter().map(|&v| u128::from(v).min(mid)).sum();
        if placed >= r * mid {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    u64::try_from(lo).unwrap_or(u64::MAX)
}

/// Computes the effective replica count for a pool given active/ready nodes.
/// On a 1-node pool, caps to `1` so volumes mount cleanly without stalling.
#[must_use]
pub fn effective_replicas_for_pool(
    pool: &StoragePoolRecord,
    ready_nodes: usize,
) -> u8 {
    let target = pool.replicas.clamp(1, 3);
    if ready_nodes == 0 {
        return target;
    }
    let ready_u8 = u8::try_from(ready_nodes).unwrap_or(u8::MAX);
    target.min(ready_u8).max(1)
}

/// Aggregates honest filesystem capacity for one pool across matching nodes
/// that are up, accounting for heterogeneous node sizes under anti-affinity
/// placement.
#[must_use]
pub fn compute_pool_status(
    pool: &StoragePoolRecord,
    nodes: &[NodeRecord],
    volumes: &[VolumeSummary],
) -> StoragePoolStatus {
    let matched: Vec<&NodeRecord> =
        nodes.iter().filter(|n| pool.matches_node(n)).collect();
    let eligible_nodes = matched.len();
    let ready: Vec<&NodeRecord> = matched
        .into_iter()
        .filter(|n| n.state == NodeState::Ready)
        .collect();
    let ready_nodes = ready.len();
    let effective_replicas = effective_replicas_for_pool(pool, ready_nodes);

    let mut raw_capacity_bytes = 0u64;
    let mut per_node_cap = Vec::with_capacity(ready_nodes);
    let mut per_node_avail = Vec::with_capacity(ready_nodes);
    for node in &ready {
        let caps = &node.capabilities;
        let (cap, avail) = if caps.root_fs.is_some() {
            caps.filesystems_for(pool.media).fold(
                (0u64, 0u64),
                |(cap, avail), fs| {
                    (
                        cap.saturating_add(fs.pool_capacity_bytes()),
                        avail.saturating_add(fs.pool_available_bytes()),
                    )
                },
            )
        } else {
            let fallback: u64 = node
                .capabilities
                .disks
                .iter()
                .map(|d| d.size_bytes)
                .fold(0u64, u64::saturating_add);
            let reserve = compute_storage_reserve_bytes(fallback);
            let pool_cap = fallback.saturating_sub(reserve);
            (pool_cap, pool_cap)
        };
        raw_capacity_bytes = raw_capacity_bytes.saturating_add(cap);
        per_node_cap.push(cap);
        per_node_avail.push(avail);
    }
    let usable_capacity_bytes =
        max_replicated_capacity(&per_node_cap, effective_replicas);
    let available_bytes =
        max_replicated_capacity(&per_node_avail, effective_replicas)
            .min(usable_capacity_bytes);
    let used_bytes = usable_capacity_bytes.saturating_sub(available_bytes);
    let sc = pool.storage_class_name();
    let volume_count =
        volumes.iter().filter(|v| v.storage_class == sc).count();

    StoragePoolStatus {
        pool: pool.clone(),
        storage_class: sc,
        eligible_nodes,
        ready_nodes,
        effective_replicas,
        raw_capacity_bytes,
        usable_capacity_bytes,
        used_bytes,
        available_bytes,
        volume_count,
    }
}

/// Renders the k3s `HelmChart` manifest that installs and configures Longhorn.
/// Selects the next safe Longhorn HelmChart version given the currently
/// running `longhorn-manager` version (if installed) and live Kubernetes
/// `(major, minor)` version.
///
/// Returns `None` when the installed version is already at or newer than
/// [`LONGHORN_CHART_VERSION`] (never downgrading). Fresh installs on
/// Kubernetes `>= 1.34` go directly to [`LONGHORN_CHART_VERSION`] (`1.13.1`).
/// Existing `1.11.x` clusters step through `1.12.2` first (Longhorn forbids
/// skipping minor versions), and clusters on Kubernetes `< 1.34` stay on
/// `1.12.2` until `k3s` reaches `>= 1.34`.
#[must_use]
pub fn select_longhorn_chart_version(
    installed_manager: Option<(u32, u32, u32)>,
    k8s_ver: (u32, u32),
) -> Option<&'static str> {
    let target_ver = longhorn_chart_version();
    let step_1_12 = longhorn_step_1_12_version();
    let target = parse_semver_triple(target_ver)?;
    if let Some(installed) = installed_manager {
        if installed >= target {
            return None;
        }
    }
    let k8s_supports_1_13 = k8s_ver.0 > 1
        || (k8s_ver.0 == 1 && k8s_ver.1 >= longhorn_1_13_min_k8s_minor());
    match installed_manager {
        Some((1, m, _)) if m < 12 => Some(step_1_12),
        None | Some((1, 12, _)) => {
            if k8s_supports_1_13 {
                Some(target_ver)
            } else {
                Some(step_1_12)
            }
        }
        Some(_) => Some(target_ver),
    }
}

/// Renders the k3s `helm.cattle.io/v1` `HelmChart` manifest deploying Longhorn
/// at the default pinned release [`longhorn_chart_version`].
#[must_use]
pub fn render_longhorn_helmchart_yaml() -> String {
    render_longhorn_helmchart_yaml_for_version(longhorn_chart_version())
}

/// Returns the canonical default Longhorn Helm values used by both the legacy
/// storage reconciler and the Cluster Distribution `HelmChart` driver.
#[must_use]
pub(crate) fn longhorn_default_values_json() -> serde_json::Value {
    serde_json::json!({
        "persistence": {
            "defaultClass": false
        },
        "defaultSettings": {
            "defaultDataPath": LONGHORN_DATA_PATH,
            "createDefaultDiskLabeledNodes": false,
            "defaultReplicaCount": 2,
            "defaultDataLocality": "best-effort",
            "replicaSoftAntiAffinity": false,
            "replicaZoneSoftAntiAffinity": true,
            "storageOverProvisioningPercentage": 100,
            "storageMinimalAvailablePercentage": 5,
            "deletingConfirmationFlag": false,
            "nodeDrainPolicy": "allow-if-replica-is-stopped",
            "nodeDownPodDeletionPolicy": NODE_DOWN_POLICY
        },
        "csi": {
            "kubeletRootDir": "/var/lib/kubelet",
            "attacherReplicaCount": 1,
            "provisionerReplicaCount": 1,
            "resizerReplicaCount": 1,
            "snapshotterReplicaCount": 1
        },
        "longhornUI": {
            "replicas": 1
        }
    })
}

/// Renders the k3s `helm.cattle.io/v1` `HelmChart` manifest deploying Longhorn
/// at a specific chart `version`.
///
/// Uses `failurePolicy: abort` with `deletingConfirmationFlag: false` so a
/// failed or interrupted Longhorn chart upgrade can NEVER trigger an
/// automatic `helm uninstall` that wipes cluster volumes, and sets
/// `nodeDrainPolicy: allow-if-replica-is-stopped` so coordinated security
/// reboots and drained upgrades are not deadlocked by 1-copy `scratch`
/// volumes.
#[must_use]
pub fn render_longhorn_helmchart_yaml_for_version(version: &str) -> String {
    format!(
        "apiVersion: helm.cattle.io/v1\n\
         kind: HelmChart\n\
         metadata:\n\
         \x20 name: longhorn\n\
         \x20 namespace: kube-system\n\
         spec:\n\
         \x20 chart: longhorn\n\
         \x20 repo: https://charts.longhorn.io\n\
         \x20 targetNamespace: {LONGHORN_NAMESPACE}\n\
         \x20 createNamespace: true\n\
         \x20 version: \"{version}\"\n\
         \x20 failurePolicy: abort\n\
         \x20 valuesContent: |-\n\
         \x20   persistence:\n\
         \x20     defaultClass: false\n\
         \x20   defaultSettings:\n\
         \x20     defaultDataPath: {LONGHORN_DATA_PATH}\n\
         \x20     createDefaultDiskLabeledNodes: false\n\
         \x20     defaultReplicaCount: 2\n\
         \x20     defaultDataLocality: best-effort\n\
         \x20     replicaSoftAntiAffinity: false\n\
         \x20     replicaZoneSoftAntiAffinity: true\n\
         \x20     storageOverProvisioningPercentage: 100\n\
         \x20     storageMinimalAvailablePercentage: 5\n\
         \x20     deletingConfirmationFlag: false\n\
         \x20     nodeDrainPolicy: allow-if-replica-is-stopped\n\
         \x20     nodeDownPodDeletionPolicy: {NODE_DOWN_POLICY}\n\
         \x20   csi:\n\
         \x20     kubeletRootDir: /var/lib/kubelet\n\
         \x20     attacherReplicaCount: 1\n\
         \x20     provisionerReplicaCount: 1\n\
         \x20     resizerReplicaCount: 1\n\
         \x20     snapshotterReplicaCount: 1\n\
         \x20   longhornUI:\n\
         \x20     replicas: 1\n"
    )
}

fn desired_pool_data_locality(pool: &StoragePoolRecord) -> &'static str {
    // Only use `strict-local` when every cluster node qualifies (`site = "*"`
    // and `media = any`, i.e. `scratch`). Constrained 1-copy pools (restricted
    // to a site or media tier) use `best-effort` so Kubernetes scheduling a
    // pod on another node attaches cleanly over wg0 instead of deadlocking.
    if pool.replicas == 1
        && pool.site == "*"
        && pool.media == StorageMediaFilter::Any
    {
        "strict-local"
    } else {
        "best-effort"
    }
}

/// Renders the Kubernetes `StorageClass` reconciled 1:1 from a `StoragePoolRecord`.
#[must_use]
pub fn render_pool_storage_class_yaml(
    pool: &StoragePoolRecord,
    effective_replicas: u8,
    mark_default: bool,
) -> String {
    let sc_name = pool.storage_class_name();
    let default_val = if mark_default { "true" } else { "false" };
    let replicas = effective_replicas.max(1);
    let locality = desired_pool_data_locality(pool);
    let mut params = format!(
        "  numberOfReplicas: \"{replicas}\"\n\
         \x20 staleReplicaTimeout: \"30\"\n\
         \x20 dataLocality: \"{locality}\"\n\
         \x20 fsType: \"ext4\"\n\
         \x20 fromBackup: \"\"\n"
    );
    if pool.site != "*" {
        let _ = writeln!(params, "  nodeSelector: \"site-{}\"", pool.site);
    }
    if let Some(tag) = pool.media.longhorn_disk_tag() {
        let _ = writeln!(params, "  diskSelector: \"{tag}\"");
    }

    // Longhorn enforces site/media confinement natively on initial placement
    // and rebuilds via `nodeSelector` (`site-<site>`) and `diskSelector`
    // (`media-<media>`). Do not emit `allowedTopologies` with custom node
    // labels (`ucloud.io/site`), because `driver.longhorn.io` only registers
    // `kubernetes.io/hostname` in `CSINode.spec.drivers[].topologyKeys` and
    // `csi-provisioner` rejects any `allowedTopologies` key absent from
    // `CSINode` (while pinning `kubernetes.io/hostname` would lock PVs to the
    // initial node list and block future failover).
    format!(
        "apiVersion: storage.k8s.io/v1\n\
         kind: StorageClass\n\
         metadata:\n\
         \x20 name: {sc_name}\n\
         \x20 annotations:\n\
         \x20   storageclass.kubernetes.io/is-default-class: \"{default_val}\"\n\
         \x20   ucloud.io/pool: \"{}\"\n\
         provisioner: driver.longhorn.io\n\
         allowVolumeExpansion: true\n\
         reclaimPolicy: Delete\n\
         volumeBindingMode: WaitForFirstConsumer\n\
         parameters:\n\
         {params}",
        pool.name
    )
}

async fn k8s_workload_ready_count(
    kc_path: &Path,
    kind: &str,
    name: &str,
    field: &str,
) -> u32 {
    let jsonpath = format!("jsonpath={{.status.{field}}}");
    let Ok(out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            kind,
            name,
            "-o",
            &jsonpath,
            "--request-timeout=3s",
        ])
        .output()
        .await
    else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .unwrap_or(0)
}

async fn k8s_label_pod_ready(kc_path: &Path, label_selector: &str) -> bool {
    let Ok(out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            "pods",
            "-l",
            label_selector,
            "-o",
            "jsonpath={.items[*].status.conditions[?(@.type=='Ready')].status}",
            "--request-timeout=3s",
        ])
        .output()
        .await
    else {
        return false;
    };
    out.status.success()
        && String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .any(|s| s == "True")
}

/// Probes whether Longhorn's manager, CSI plugin, provisioner, attacher, and
/// at least one instance-manager are all ready in k3s so we never switch the
/// default StorageClass before Longhorn can actually provision, attach, and
/// mount volumes.
pub async fn probe_longhorn_ready(kubeconfig: Option<&Path>) -> bool {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return false;
    };
    let mgr = k8s_workload_ready_count(
        kc_path,
        "daemonset",
        "longhorn-manager",
        "numberReady",
    )
    .await;
    if mgr == 0 {
        return false;
    }
    let (csi_plugin, csi_prov, csi_att, inst_mgr_ready) = tokio::join!(
        k8s_workload_ready_count(
            kc_path,
            "daemonset",
            "longhorn-csi-plugin",
            "numberReady",
        ),
        k8s_workload_ready_count(
            kc_path,
            "deployment",
            "csi-provisioner",
            "readyReplicas",
        ),
        k8s_workload_ready_count(
            kc_path,
            "deployment",
            "csi-attacher",
            "readyReplicas",
        ),
        k8s_label_pod_ready(kc_path, "longhorn.io/component=instance-manager"),
    );
    csi_plugin >= 1 && csi_prov >= 1 && csi_att >= 1 && inst_mgr_ready
}

/// Returns Longhorn readiness with a short 5s TTL cache so status/df endpoints
/// do not spawn repeated `kubectl` probes under burst reads.
pub async fn probe_longhorn_ready_cached(state: &AppState) -> bool {
    const TTL: std::time::Duration = std::time::Duration::from_secs(5);
    if let Some(cached) = state.cached_storage_engine_ready(TTL).await {
        return cached;
    }
    let ready = probe_longhorn_ready(state.kubeconfig()).await;
    state.set_storage_engine_ready(ready).await;
    ready
}

async fn load_effective_nodes(
    state: &AppState,
) -> Result<Vec<NodeRecord>, CtlError> {
    let mut nodes = state.load_merged_nodes().await?;
    let now = Utc::now();
    let self_id = state.local_node_id();
    for n in &mut nodes {
        n.state = effective_node_state(n, now, self_id);
    }
    Ok(nodes)
}

/// Returns whether a node is enrolled in the cluster (excluding revoked nodes
/// and placeholders that have not yet completed key generation/enrollment).
fn is_enrolled_node(n: &NodeRecord) -> bool {
    n.state != NodeState::Revoked && !n.wireguard_pubkey.is_empty()
}

/// Returns whether Longhorn should be activated given configured engine and
/// `auto_enable_distributed_min_nodes`.
pub fn is_longhorn_enabled_for_fleet(
    state: &AppState,
    nodes: &[NodeRecord],
) -> bool {
    if state.config().storage.distributed_block_engine != "longhorn" {
        return false;
    }
    let min_nodes = usize::from(
        state
            .config()
            .storage
            .auto_enable_distributed_min_nodes
            .max(1),
    );
    let enrolled = nodes.iter().filter(|n| is_enrolled_node(n)).count();
    enrolled >= min_nodes
}

/// Whether there is a Longhorn to look after. Once installed, it needs that
/// even when nodes leave and too few remain to have it installed.
async fn is_longhorn_installed(
    state: &AppState,
    kc_path: &Path,
) -> Result<bool, String> {
    if state.config().storage.distributed_block_engine != "longhorn" {
        return Ok(false);
    }
    Ok(probe_longhorn_manager_version(kc_path).await?.is_some())
}

/// Probes the installed `longhorn-manager` DaemonSet image version.
/// Distinguishes `NotFound` (`Ok(None)`) from transient `kubectl` failures
/// (`Err`) so an API hiccup can never misclassify an existing cluster as a
/// fresh install.
pub async fn probe_longhorn_manager_version(
    kc_path: &Path,
) -> Result<Option<(u32, u32, u32)>, String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            "daemonset",
            "longhorn-manager",
            "-o",
            "jsonpath={.spec.template.spec.containers[0].image}",
            "--request-timeout=5s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("NotFound") || stderr.contains("not found") {
            return Ok(None);
        }
        return Err(stderr.trim().to_string());
    }
    let image = String::from_utf8_lossy(&out.stdout);
    parse_image_semver(&image).map(Some).ok_or_else(|| {
        format!("unparseable longhorn-manager image tag: `{}`", image.trim())
    })
}

/// Checks that `longhorn-manager` DaemonSet rollout has fully converged across
/// all nodes that are online (preventing mid-rollout minor jumps like
/// `1.12 -> 1.13`).
pub(crate) async fn longhorn_manager_rollout_converged(
    state: &AppState,
    kc_path: &Path,
) -> bool {
    let Ok(fleet) = state.load_merged_nodes().await else {
        return false;
    };
    let Some(offline_nodes) =
        count_offline_k8s_nodes(state, &fleet, kc_path).await
    else {
        return false;
    };
    let Ok(out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            "daemonset",
            "longhorn-manager",
            "-o",
            "json",
            "--request-timeout=5s",
        ])
        .output()
        .await
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
    else {
        return false;
    };
    daemonset_rollout_converged(&val, offline_nodes)
}

/// Counts the nodes whose pods cannot become ready because the node is down.
/// Returns `None` if Kubernetes does not answer.
async fn count_offline_k8s_nodes(
    state: &AppState,
    fleet: &[NodeRecord],
    kc_path: &Path,
) -> Option<usize> {
    let silent = silent_node_ids(state, fleet, Utc::now());
    let silent_hosts: BTreeSet<&str> = fleet
        .iter()
        .filter(|n| is_enrolled_node(n) && silent.contains(&n.node_id))
        .map(|n| n.hostname.as_str())
        .collect();
    if silent_hosts.is_empty() {
        return Some(0);
    }
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["get", "nodes", "-o", "json", "--request-timeout=5s"])
        .output()
        .await
        .ok()
        .filter(|out| out.status.success())?;
    let nodes: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    Some(count_unready_hosts(&nodes, &silent_hosts))
}

/// Counts `hosts` that a Kubernetes `NodeList` reports as not ready. A host
/// missing from the list runs no pods, so it does not count.
fn count_unready_hosts(
    nodes: &serde_json::Value,
    hosts: &BTreeSet<&str>,
) -> usize {
    let is_ready = |node: &serde_json::Value| {
        node.pointer("/status/conditions")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|conditions| {
                conditions
                    .iter()
                    .any(|c| c["type"] == "Ready" && c["status"] == "True")
            })
    };
    nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|node| {
            node.pointer("/metadata/name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|name| hosts.contains(name))
        })
        .filter(|node| !is_ready(node))
        .count()
}

/// Checks a `DaemonSet` object for a finished rollout.
///
/// Kubernetes keeps counting the pods that belong on offline nodes, so up to
/// `offline_nodes` pods may be missing.
fn daemonset_rollout_converged(
    val: &serde_json::Value,
    offline_nodes: usize,
) -> bool {
    let gen = val
        .pointer("/metadata/generation")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let obs = val
        .pointer("/status/observedGeneration")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(-1);
    let desired = val
        .pointer("/status/desiredNumberScheduled")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let updated = val
        .pointer("/status/updatedNumberScheduled")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let ready = val
        .pointer("/status/numberReady")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let offline = i64::try_from(offline_nodes).unwrap_or(i64::MAX);
    let needed = desired.saturating_sub(offline).max(1);
    gen > 0
        && obs == gen
        && desired > 0
        && updated >= needed
        && ready >= needed
}

/// Returns `true` when k3s's `helm-install-longhorn` Job is still actively
/// running in `kube-system`.
pub(crate) async fn longhorn_helm_job_active(kc_path: &Path) -> bool {
    let Ok(out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            "kube-system",
            "get",
            "job",
            "helm-install-longhorn",
            "-o",
            "jsonpath={.status.active}",
            "--request-timeout=5s",
        ])
        .output()
        .await
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .unwrap_or(0)
        > 0
}

async fn reconcile_longhorn_chart_version(
    state: &AppState,
    kc_path: &Path,
) -> Result<(), String> {
    if crate::distro::load_package_record(state, "longhorn")
        .await
        .is_ok_and(|rec| rec.held)
    {
        return Ok(());
    }
    let target_ver = longhorn_chart_version();
    if state.longhorn_chart_applied_version().await.as_deref()
        == Some(target_ver)
    {
        return Ok(());
    }
    let installed_mgr = probe_longhorn_manager_version(kc_path).await?;
    let Some(k8s_ver) = probe_k8s_server_version(Some(kc_path)).await else {
        return Ok(());
    };
    // Never trigger a Day-2 Longhorn chart upgrade while a rolling binary
    // upgrade phase is actively running across nodes (allow during
    // `WaitingAddons` so multi-phase upgrades converge add-ons cleanly!).
    if installed_mgr.is_some() {
        let active_plan = get_json::<ucloud_api::ClusterUpgradePlan>(
            state.store(),
            ACTIVE_UPGRADE_KEY,
        )
        .await
        .ok()
        .flatten();
        if crate::upgrade::upgrade_plan_blocks_addon_reconcile(
            active_plan.as_ref(),
        ) {
            return Ok(());
        }
    }
    let Some(desired) = select_longhorn_chart_version(installed_mgr, k8s_ver)
    else {
        state.mark_longhorn_chart_applied(target_ver).await;
        return Ok(());
    };
    if let Some(cur) = installed_mgr {
        let cur_str = format!("{}.{}.{}", cur.0, cur.1, cur.2);
        if cur_str != desired
            && (!probe_longhorn_ready(Some(kc_path)).await
                || !longhorn_manager_rollout_converged(state, kc_path).await
                || longhorn_helm_job_active(kc_path).await)
        {
            return Ok(());
        }
    }
    if state.longhorn_chart_applied_version().await.as_deref() != Some(desired)
    {
        info!(
            target_version = desired,
            installed = ?installed_mgr,
            k8s = ?k8s_ver,
            "applying Longhorn HelmChart version"
        );
        let chart_yaml = render_longhorn_helmchart_yaml_for_version(desired);
        apply_yaml(kc_path, &chart_yaml).await?;
        state.mark_longhorn_chart_applied(desired).await;
    }
    Ok(())
}

/// Checks whether Longhorn has converged to the expected chart version for
/// `k8s_ver` with full `longhorn-manager` DaemonSet rollout convergence and no
/// active `helm-install-longhorn` Job. Returns `Err(reason)` while waiting.
pub async fn check_longhorn_converged(
    state: &AppState,
    nodes: &[NodeRecord],
    k8s_ver: (u32, u32),
) -> Result<(), String> {
    let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) else {
        return Ok(());
    };
    if !is_longhorn_enabled_for_fleet(state, nodes) {
        return Ok(());
    }
    let installed = probe_longhorn_manager_version(kc_path)
        .await
        .map_err(|e| format!("probing longhorn-manager: {e}"))?;
    if let Some(desired) = select_longhorn_chart_version(installed, k8s_ver) {
        let desired_semver = parse_semver_triple(desired);
        if installed.zip(desired_semver).is_none_or(|(c, d)| c < d) {
            let cur_label = installed.map_or_else(
                || "not-installed".to_string(),
                |v| format!("v{}.{}.{}", v.0, v.1, v.2),
            );
            return Err(format!(
                "Longhorn {cur_label} -> v{desired} upgrade pending"
            ));
        }
    }
    if longhorn_helm_job_active(kc_path).await {
        return Err("Longhorn helm-install job still running".to_string());
    }
    if !longhorn_manager_rollout_converged(state, kc_path).await {
        return Err(
            "longhorn-manager DaemonSet rollout still converging".to_string()
        );
    }
    if !probe_longhorn_ready(Some(kc_path)).await {
        return Err("Longhorn storage pods not yet ready".to_string());
    }
    Ok(())
}

/// Full single-flight storage reconciliation loop invoked on startup and
/// periodic background timer (and asynchronously after mutations).
pub async fn reconcile_cluster_storage(
    state: &AppState,
) -> Result<(), String> {
    let _guard = state.lock_storage_reconcile().await;
    let pools = ensure_auto_storage_pools(state, true)
        .await
        .map_err(|e| e.to_string())?;
    let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) else {
        return Ok(());
    };
    let nodes = load_effective_nodes(state)
        .await
        .map_err(|e| e.to_string())?;
    if !is_longhorn_enabled_for_fleet(state, &nodes)
        && !is_longhorn_installed(state, kc_path).await?
    {
        return Ok(());
    }

    // 1. Ensure the Longhorn HelmChart is applied in kube-system, stepping
    //    one minor version at a time on existing clusters (`1.11 -> 1.12 ->
    //    1.13`) and gating `1.13.1` on Kubernetes `>= 1.34`.
    reconcile_longhorn_chart_version(state, kc_path).await?;

    // 2. Wait until Longhorn manager + CSI driver + instance-manager are ready
    //    before switching default StorageClass away from `local-path`.
    let lh_ready = probe_longhorn_ready(Some(kc_path)).await;
    state.set_storage_engine_ready(lh_ready).await;
    if !lh_ready {
        return Ok(());
    }

    // 3. Reconcile Longhorn node tags (`site-<site>`), default disk tags
    //    (`media-<media>`), and clamped reserves on every active node.
    for node in nodes.iter().filter(|n| is_enrolled_node(n)) {
        if let Err(err) = reconcile_longhorn_node(kc_path, node).await {
            warn!(
                node = %node.hostname,
                error = %err,
                "failed reconciling Longhorn node settings"
            );
        }
    }

    longhorn::follow_fleet(state, kc_path, &nodes).await;

    // 4. Reconcile each StoragePool 1:1 into its Kubernetes StorageClass FIRST
    //    (counting enrolled nodes including rebooting `Pending` nodes so
    //    coordinated reboots never recreate StorageClasses), and promote
    //    existing 1-copy volumes ONLY when at least 2 matching nodes are
    //    actually `Ready`.
    let counted = staying_nodes(state, nodes)
        .await
        .map_err(|e| e.to_string())?;
    let mut default_class_applied = false;
    for pool in &pools {
        let enrolled = counted
            .iter()
            .filter(|n| is_enrolled_node(n) && pool.matches_node(n))
            .count();
        let ready = counted
            .iter()
            .filter(|n| n.state == NodeState::Ready && pool.matches_node(n))
            .count();
        let sc_eff = effective_replicas_for_pool(pool, enrolled);
        reconcile_pool_storage_class(kc_path, pool, sc_eff).await?;
        if pool.is_default {
            default_class_applied = true;
        }
        if pool.replicas >= 2 && ready >= 2 {
            let promote_eff = effective_replicas_for_pool(pool, ready);
            if promote_eff >= 2 {
                auto_promote_pool_volumes(kc_path, pool, promote_eff).await;
            }
        }
    }
    if default_class_applied && !state.builtin_defaults_unmarked() {
        unmark_builtin_default_classes(kc_path).await;
        state.mark_builtin_defaults_unmarked();
    }
    prune_orphaned_ucloud_storage_classes(kc_path, &pools).await;
    Ok(())
}

/// Fast, bounded inline Kubernetes StorageClass sync for pool CRUD mutations
/// so large clusters never exceed CLI HTTP timeouts waiting on O(N) node
/// reconciles, while accurately reporting whether Kubernetes was updated or
/// deferred.
async fn sync_pool_classes_inline(
    state: &AppState,
    pools_to_sync: &[StoragePoolRecord],
) -> (bool, Option<String>) {
    let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) else {
        return (
            false,
            Some(
                "k3s kubeconfig not yet available; will sync automatically"
                    .into(),
            ),
        );
    };
    let Ok(nodes) = load_effective_nodes(state).await else {
        return (false, Some("failed loading nodes for k8s sync".into()));
    };
    if !is_longhorn_enabled_for_fleet(state, &nodes) {
        return (
            false,
            Some(
                "Longhorn is not active for the current engine/min-node \
                 configuration"
                    .into(),
            ),
        );
    }
    if !probe_longhorn_ready_cached(state).await {
        return (
            false,
            Some(
                "Longhorn is still initializing; StorageClass will sync once \
                 ready"
                    .into(),
            ),
        );
    }
    let Ok(counted) = staying_nodes(state, nodes).await else {
        return (false, Some("failed loading nodes for k8s sync".into()));
    };
    for pool in pools_to_sync {
        let enrolled = counted
            .iter()
            .filter(|n| is_enrolled_node(n) && pool.matches_node(n))
            .count();
        let sc_eff = effective_replicas_for_pool(pool, enrolled);
        if let Err(err) =
            reconcile_pool_storage_class(kc_path, pool, sc_eff).await
        {
            return (false, Some(err));
        }
    }
    let bg = state.clone();
    tokio::spawn(async move {
        if let Err(err) = reconcile_cluster_storage(&bg).await {
            warn!(error = %err, "background storage reconcile failed");
        }
    });
    (true, None)
}

async fn unmark_builtin_default_classes(kc_path: &Path) {
    let patch = r#"{"metadata":{"annotations":{"storageclass.kubernetes.io/is-default-class":"false"}}}"#;
    for sc in ["local-path", "longhorn"] {
        let _ = Command::new(kubectl_bin())
            .env("KUBECONFIG", kc_path)
            .args([
                "patch",
                "storageclass",
                sc,
                "--type=merge",
                "-p",
                patch,
                "--request-timeout=5s",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
}

async fn reconcile_pool_storage_class(
    kc_path: &Path,
    pool: &StoragePoolRecord,
    effective_replicas: u8,
) -> Result<(), String> {
    let sc_name = pool.storage_class_name();
    let desired_yaml = render_pool_storage_class_yaml(
        pool,
        effective_replicas,
        pool.is_default,
    );

    // StorageClass.parameters and allowedTopologies are immutable in k8s;
    // detect drift and recreate cleanly (existing PVs/PVCs are unaffected).
    if let Ok(out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "get",
            "storageclass",
            &sc_name,
            "-o",
            "json",
            "--request-timeout=5s",
        ])
        .output()
        .await
    {
        if out.status.success() {
            if let Ok(val) =
                serde_json::from_slice::<serde_json::Value>(&out.stdout)
            {
                let cur_replicas = val
                    .pointer("/parameters/numberOfReplicas")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let want_replicas = effective_replicas.max(1).to_string();
                let cur_locality = val
                    .pointer("/parameters/dataLocality")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let want_locality = desired_pool_data_locality(pool);
                let cur_disk = val
                    .pointer("/parameters/diskSelector")
                    .and_then(serde_json::Value::as_str);
                let want_disk = pool.media.longhorn_disk_tag();
                let cur_node = val
                    .pointer("/parameters/nodeSelector")
                    .and_then(serde_json::Value::as_str);
                let want_node =
                    (pool.site != "*").then(|| format!("site-{}", pool.site));
                let has_legacy_topo = val
                    .get("allowedTopologies")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let cur_def = val
                    .pointer("/metadata/annotations/storageclass.kubernetes.io~1is-default-class")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("false");
                let want_def = if pool.is_default { "true" } else { "false" };

                let immutable_drift = cur_replicas != want_replicas
                    || cur_locality != want_locality
                    || cur_disk != want_disk
                    || cur_node != want_node.as_deref()
                    || has_legacy_topo;
                if !immutable_drift && cur_def == want_def {
                    return Ok(());
                }
                if immutable_drift {
                    let _ = Command::new(kubectl_bin())
                        .env("KUBECONFIG", kc_path)
                        .args([
                            "delete",
                            "storageclass",
                            &sc_name,
                            "--ignore-not-found",
                            "--request-timeout=5s",
                        ])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await;
                }
            }
        }
    }

    apply_yaml(kc_path, &desired_yaml).await
}

fn merge_managed_tag(
    existing: Option<&serde_json::Value>,
    prefix: &str,
    desired_tag: Option<&str>,
) -> Vec<serde_json::Value> {
    let mut tags: Vec<String> = existing
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .filter(|t| !t.starts_with(prefix))
        .map(ToString::to_string)
        .collect();
    if let Some(tag) = desired_tag {
        tags.push(tag.to_string());
    }
    tags.sort();
    tags.dedup();
    tags.into_iter().map(serde_json::Value::String).collect()
}

/// A disk that Longhorn should have on a node.
struct WantedDisk {
    path: String,
    /// `None` leaves the value in Longhorn as it is.
    reserve: Option<u64>,
    media: Option<DiskMediaType>,
    origin: DiskOrigin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiskOrigin {
    /// Longhorn creates this disk by itself at `LONGHORN_DATA_PATH`.
    Main,
    /// Found by `clud` on a further filesystem.
    Extra,
}

fn wanted_disks(
    node: &NodeRecord,
    main_reserve: Option<u64>,
) -> Vec<WantedDisk> {
    let caps = &node.capabilities;
    let main = WantedDisk {
        path: LONGHORN_DATA_PATH.to_string(),
        reserve: main_reserve,
        media: caps.root_media_type(),
        origin: DiskOrigin::Main,
    };
    let extra = caps.data_filesystems.iter().map(|fs| WantedDisk {
        path: fs.volumes_path(),
        reserve: Some(fs.reserved_bytes),
        media: fs.media_type,
        origin: DiskOrigin::Extra,
    });
    std::iter::once(main).chain(extra).collect()
}

const fn media_tag(media: DiskMediaType) -> &'static str {
    match media {
        DiskMediaType::Nvme => "media-nvme",
        DiskMediaType::Ssd => "media-ssd",
        DiskMediaType::Hdd => "media-hdd",
    }
}

fn disk_path(disk: &serde_json::Value) -> &str {
    let path = disk.get("path").and_then(serde_json::Value::as_str);
    path.unwrap_or_default().trim_end_matches('/')
}

/// Computes a minimal JSON merge patch for `nodes.longhorn.io/<hostname>`,
/// preserving user-defined tags, `allowScheduling` (for cordoned/evicted
/// nodes), and any custom disks that an admin added.
///
/// Disks are never removed here. They may hold the last copy of a volume.
fn build_longhorn_node_patch(
    lh_node: &serde_json::Value,
    node: &NodeRecord,
    desired_reserve: Option<u64>,
) -> Option<serde_json::Value> {
    let spec = lh_node.get("spec").and_then(serde_json::Value::as_object)?;
    let mut spec_patch = serde_json::Map::new();

    let want_site_tag = format!("site-{}", node.site);
    let merged_node_tags =
        merge_managed_tag(spec.get("tags"), "site-", Some(&want_site_tag));
    if spec.get("tags").and_then(serde_json::Value::as_array)
        != Some(&merged_node_tags)
    {
        spec_patch.insert(
            "tags".to_string(),
            serde_json::Value::Array(merged_node_tags),
        );
    }

    let no_disks = serde_json::Map::new();
    let disks = spec
        .get("disks")
        .and_then(serde_json::Value::as_object)
        .unwrap_or(&no_disks);
    let mut disks_patch = serde_json::Map::new();
    for wanted in wanted_disks(node, desired_reserve) {
        let present: Vec<_> = disks
            .iter()
            .filter(|(_, disk)| disk_path(disk) == wanted.path)
            .collect();
        for (key, disk) in &present {
            let maximum = lh_node
                .pointer(&format!("/status/diskStatus/{key}/storageMaximum"))
                .and_then(serde_json::Value::as_u64);
            if let Some(patch) = update_disk(disk, maximum, &wanted) {
                disks_patch.insert((*key).clone(), patch);
            }
        }
        let key = disk_key(&wanted.path);
        let is_missing = present.is_empty()
            && !disks.contains_key(&key)
            && !disks
                .values()
                .any(|disk| is_on_filesystem(node, disk, &wanted));
        if is_missing && wanted.origin == DiskOrigin::Extra {
            disks_patch.insert(key, new_disk(&wanted));
        }
    }
    if !disks_patch.is_empty() {
        spec_patch.insert(
            "disks".to_string(),
            serde_json::Value::Object(disks_patch),
        );
    }

    (!spec_patch.is_empty()).then(|| serde_json::json!({ "spec": spec_patch }))
}

/// Whether an admin's own `disk` is on the filesystem that `wanted` is for.
/// Longhorn uses only one disk of each filesystem.
fn is_on_filesystem(
    node: &NodeRecord,
    disk: &serde_json::Value,
    wanted: &WantedDisk,
) -> bool {
    let caps = &node.capabilities;
    let mountpoint_of = |path: &str| {
        caps.root_fs
            .iter()
            .chain(&caps.data_filesystems)
            .map(|fs| Path::new(&fs.mountpoint))
            .filter(|at| Path::new(path).starts_with(at))
            .max_by_key(|at| at.as_os_str().len())
    };
    let at = mountpoint_of(disk_path(disk));
    at.is_some() && at == mountpoint_of(&wanted.path)
}

/// The changes that a disk known to Longhorn needs, if any.
fn update_disk(
    disk: &serde_json::Value,
    maximum: Option<u64>,
    wanted: &WantedDisk,
) -> Option<serde_json::Value> {
    let mut patch = serde_json::Map::new();
    if let Some(mut reserve) = wanted.reserve.filter(|&r| r > 0) {
        if let Some(maximum) = maximum.filter(|&m| m > 1) {
            reserve = reserve.min(maximum - 1);
        }
        let current = disk.get("storageReserved");
        if current.and_then(serde_json::Value::as_u64) != Some(reserve) {
            patch.insert("storageReserved".into(), reserve.into());
        }
    }
    // Preserve existing `media-*` disk tags when media is temporarily
    // unknown (e.g. a timed-out `lsblk` probe) instead of stripping.
    if let Some(media) = wanted.media {
        let current = disk.get("tags");
        let tags =
            merge_managed_tag(current, "media-", Some(media_tag(media)));
        if current.and_then(serde_json::Value::as_array) != Some(&tags) {
            patch.insert("tags".into(), tags.into());
        }
    }
    (!patch.is_empty()).then(|| patch.into())
}

fn new_disk(wanted: &WantedDisk) -> serde_json::Value {
    let tags: Vec<_> = wanted.media.map(media_tag).into_iter().collect();
    serde_json::json!({
        "path": wanted.path,
        "diskType": "filesystem",
        "allowScheduling": true,
        "evictionRequested": false,
        "storageReserved": wanted.reserve.unwrap_or(0),
        "tags": tags,
    })
}

/// A stable name for the disk in Longhorn that shows admins where it is.
fn disk_key(path: &str) -> String {
    format!("ucloud{}", path.replace('-', "--").replace('/', "-"))
}

async fn reconcile_longhorn_node(
    kc_path: &Path,
    node: &NodeRecord,
) -> Result<(), String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            "nodes.longhorn.io",
            &node.hostname,
            "-o",
            "json",
            "--request-timeout=5s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Ok(());
    }
    let lh_node: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    // Only set storageReserved once the node has reported honest `root_fs`
    // telemetry so N-1 nodes with extra data disks are never over-reserved.
    let desired_reserve = node
        .capabilities
        .root_fs
        .as_ref()
        .map(|fs| fs.reserved_bytes);
    let Some(patch_val) =
        build_longhorn_node_patch(&lh_node, node, desired_reserve)
    else {
        return Ok(());
    };

    let patch_body = patch_val.to_string();
    let patch_out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "patch",
            "nodes.longhorn.io",
            &node.hostname,
            "--type=merge",
            "-p",
            &patch_body,
            "--request-timeout=5s",
        ])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !patch_out.status.success() {
        return Err(String::from_utf8_lossy(&patch_out.stderr)
            .trim()
            .to_string());
    }
    info!(
        node = %node.hostname,
        site = %node.site,
        reserved_bytes = desired_reserve.unwrap_or(0),
        "reconciled Longhorn node tags and storage reserve"
    );
    Ok(())
}

/// Whether Longhorn should move its copies off a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LonghornEviction {
    On,
    Off,
}

/// Asks Longhorn to move its copies off `hostname`, or to use it again.
pub(crate) async fn set_longhorn_eviction(
    state: &AppState,
    hostname: &str,
    eviction: LonghornEviction,
) -> Result<(), String> {
    let Some(kc_path) = state.kubeconfig() else {
        return Ok(());
    };
    if !kc_path.exists() {
        return Err("Kubernetes is not available yet".into());
    }
    let evict = eviction == LonghornEviction::On;
    let patch = serde_json::json!({
        "spec": { "allowScheduling": !evict, "evictionRequested": evict },
    });
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["-n", LONGHORN_NAMESPACE, "patch", "nodes.longhorn.io"])
        .args([hostname, "--type=merge", "-p", &patch.to_string()])
        .arg("--request-timeout=10s")
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    // Without Longhorn, or before it knows the node, there is nothing to move.
    if err.contains("NotFound") || err.contains("doesn't have a resource type")
    {
        return Ok(());
    }
    Err(err)
}

async fn find_pool_longhorn_handles(
    kc_path: &Path,
    storage_class: &str,
) -> BTreeSet<String> {
    let mut handles = BTreeSet::new();
    let Ok(pv_out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["get", "pv", "-o", "json", "--request-timeout=5s"])
        .output()
        .await
    else {
        return handles;
    };
    if !pv_out.status.success() {
        return handles;
    }
    let Ok(pv_json) =
        serde_json::from_slice::<serde_json::Value>(&pv_out.stdout)
    else {
        return handles;
    };
    for item in pv_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let sc_match = item
            .pointer("/spec/storageClassName")
            .and_then(serde_json::Value::as_str)
            == Some(storage_class);
        let driver_match = item
            .pointer("/spec/csi/driver")
            .and_then(serde_json::Value::as_str)
            == Some("driver.longhorn.io");
        if sc_match && driver_match {
            if let Some(handle) = item
                .pointer("/spec/csi/volumeHandle")
                .and_then(serde_json::Value::as_str)
            {
                handles.insert(handle.to_string());
            }
        }
    }
    handles
}

async fn patch_longhorn_volume_replicas(
    kc_path: &Path,
    pool_name: &str,
    name: &str,
    cur: u64,
    target_replicas: u8,
    cur_locality: &str,
) {
    let patch = if cur_locality == "strict-local" {
        format!(
            "{{\"spec\":{{\"numberOfReplicas\":{target_replicas},\
             \"dataLocality\":\"best-effort\"}}}}"
        )
    } else {
        format!("{{\"spec\":{{\"numberOfReplicas\":{target_replicas}}}}}")
    };
    let res = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "patch",
            "volumes.longhorn.io",
            name,
            "--type=merge",
            "-p",
            &patch,
            "--request-timeout=5s",
        ])
        .output()
        .await;
    match res {
        Ok(r) if r.status.success() => {
            info!(
                volume = name,
                pool = pool_name,
                from = cur,
                to = target_replicas,
                "auto-promoted Longhorn volume replicas after pool expansion"
            );
        }
        Ok(r) => {
            warn!(
                volume = name,
                pool = pool_name,
                error = %String::from_utf8_lossy(&r.stderr).trim(),
                "failed to auto-promote Longhorn volume replicas"
            );
        }
        Err(err) => {
            warn!(
                volume = name,
                pool = pool_name,
                error = %err,
                "failed to invoke kubectl while auto-promoting volume"
            );
        }
    }
}

/// Automatically promotes existing 1-copy volumes belonging to a 2+-copy pool
/// once the pool grows from 1 ready node to >=2 ready nodes.
async fn auto_promote_pool_volumes(
    kc_path: &Path,
    pool: &StoragePoolRecord,
    target_replicas: u8,
) {
    let candidate_pvs =
        find_pool_longhorn_handles(kc_path, &pool.storage_class_name()).await;
    if candidate_pvs.is_empty() {
        return;
    }

    let Ok(vol_out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            "volumes.longhorn.io",
            "-o",
            "json",
            "--request-timeout=5s",
        ])
        .output()
        .await
    else {
        return;
    };
    if !vol_out.status.success() {
        return;
    }
    let Ok(vol_json) =
        serde_json::from_slice::<serde_json::Value>(&vol_out.stdout)
    else {
        return;
    };
    for vol in vol_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = vol
            .pointer("/metadata/name")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        if !candidate_pvs.contains(name) {
            continue;
        }
        let cur = vol
            .pointer("/spec/numberOfReplicas")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if cur > 0 && cur < u64::from(target_replicas) {
            let cur_locality = vol
                .pointer("/spec/dataLocality")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            patch_longhorn_volume_replicas(
                kc_path,
                &pool.name,
                name,
                cur,
                target_replicas,
                cur_locality,
            )
            .await;
        }
    }
}

/// Lists Kubernetes PVCs enriched with live Longhorn replica/health telemetry.
pub async fn inspect_k8s_volumes(
    kubeconfig: Option<&Path>,
    pools: &[StoragePoolRecord],
    namespace_filter: Option<&str>,
) -> Vec<VolumeSummary> {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return Vec::new();
    };
    let mut pvc_args =
        vec!["get", "pvc", "-o", "json", "--request-timeout=5s"];
    if let Some(ns) = namespace_filter {
        pvc_args.push("-n");
        pvc_args.push(ns);
    } else {
        pvc_args.push("-A");
    }
    let Ok(pvc_out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(&pvc_args)
        .output()
        .await
    else {
        return Vec::new();
    };
    if !pvc_out.status.success() {
        return Vec::new();
    }
    let Ok(pvc_json) =
        serde_json::from_slice::<serde_json::Value>(&pvc_out.stdout)
    else {
        return Vec::new();
    };

    let lh_vols = fetch_longhorn_volume_map(kc_path).await;
    let sc_to_pool: BTreeMap<String, String> = pools
        .iter()
        .map(|p| (p.storage_class_name(), p.name.clone()))
        .collect();

    let mut out = Vec::new();
    for item in pvc_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let ns = item
            .pointer("/metadata/namespace")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let name = item
            .pointer("/metadata/name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let sc = item
            .pointer("/spec/storageClassName")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let pv = item
            .pointer("/spec/volumeName")
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string);
        let phase = item
            .pointer("/status/phase")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Pending")
            .to_string();
        let size_str = item
            .pointer("/status/capacity/storage")
            .or_else(|| item.pointer("/spec/resources/requests/storage"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("0");
        let size_bytes = parse_k8s_memory_bytes(size_str)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        let access_modes: Vec<String> = item
            .pointer("/spec/accessModes")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let lh = pv.as_deref().and_then(|pv_name| lh_vols.get(pv_name));
        out.push(VolumeSummary {
            namespace: ns,
            pvc_name: name,
            pv_name: pv,
            pool_name: sc_to_pool.get(&sc).cloned(),
            storage_class: sc,
            size_bytes,
            phase,
            requested_replicas: lh.and_then(|v| v.requested_replicas),
            healthy_replicas: lh.and_then(|v| v.healthy_replicas),
            robustness: lh.and_then(|v| v.robustness.clone()),
            attached_node: lh.and_then(|v| v.attached_node.clone()),
            access_modes,
        });
    }
    out
}

struct LonghornVolInfo {
    requested_replicas: Option<u8>,
    healthy_replicas: Option<u8>,
    robustness: Option<String>,
    attached_node: Option<String>,
}

async fn fetch_healthy_replica_counts(kc_path: &Path) -> BTreeMap<String, u8> {
    let mut healthy_counts: BTreeMap<String, u8> = BTreeMap::new();
    let Ok(rep_out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            "replicas.longhorn.io",
            "-o",
            "json",
            "--request-timeout=5s",
        ])
        .output()
        .await
    else {
        return healthy_counts;
    };
    if !rep_out.status.success() {
        return healthy_counts;
    }
    let Ok(rep_json) =
        serde_json::from_slice::<serde_json::Value>(&rep_out.stdout)
    else {
        return healthy_counts;
    };
    for rep in rep_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let vol = rep
            .pointer("/spec/volumeName")
            .and_then(serde_json::Value::as_str);
        let healthy = rep
            .pointer("/spec/healthyAt")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty())
            && rep
                .pointer("/spec/failedAt")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .is_empty();
        if let (Some(v), true) = (vol, healthy) {
            let c = healthy_counts.entry(v.to_string()).or_insert(0);
            *c = c.saturating_add(1);
        }
    }
    healthy_counts
}

fn normalize_longhorn_robustness(
    robustness: Option<&str>,
    vol_state: Option<&str>,
) -> Option<String> {
    let rob = robustness.filter(|s| !s.is_empty());
    if vol_state == Some("detached") && matches!(rob, None | Some("unknown")) {
        return Some("detached".to_string());
    }
    rob.map(ToString::to_string)
}

async fn fetch_longhorn_volume_map(
    kc_path: &Path,
) -> BTreeMap<String, LonghornVolInfo> {
    let mut map = BTreeMap::new();
    let Ok(vol_out) = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            "volumes.longhorn.io",
            "-o",
            "json",
            "--request-timeout=5s",
        ])
        .output()
        .await
    else {
        return map;
    };
    if !vol_out.status.success() {
        return map;
    }
    let Ok(vol_json) =
        serde_json::from_slice::<serde_json::Value>(&vol_out.stdout)
    else {
        return map;
    };

    let healthy_counts = fetch_healthy_replica_counts(kc_path).await;

    for vol in vol_json
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = vol
            .pointer("/metadata/name")
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let requested_replicas = vol
            .pointer("/spec/numberOfReplicas")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u8::try_from(v).ok());
        let robustness = normalize_longhorn_robustness(
            vol.pointer("/status/robustness")
                .and_then(serde_json::Value::as_str),
            vol.pointer("/status/state")
                .and_then(serde_json::Value::as_str),
        );
        let attached_node = vol
            .pointer("/status/currentNodeID")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let healthy_replicas =
            healthy_counts.get(name).copied().or_else(|| {
                if robustness.as_deref() == Some("healthy") {
                    requested_replicas
                } else {
                    None
                }
            });
        map.insert(
            name.to_string(),
            LonghornVolInfo {
                requested_replicas,
                healthy_replicas,
                robustness,
                attached_node,
            },
        );
    }
    map
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

pub async fn get_storage_df(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<StorageDfResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let nodes = load_effective_nodes(&state).await?;
    let pools = load_storage_pools_readonly(&state, &nodes).await?;
    let all_volumes =
        inspect_k8s_volumes(state.kubeconfig(), &pools, None).await;
    let counted = staying_nodes(&state, nodes.clone()).await?;
    let pool_statuses: Vec<StoragePoolStatus> = pools
        .iter()
        .map(|p| compute_pool_status(p, &counted, &all_volumes))
        .collect();
    let volumes = if caller.role >= Role::Operator
        || caller.elevation_lease_id.is_some()
    {
        all_volumes
    } else {
        let user_ns = format!("u-{}", caller.username);
        all_volumes
            .into_iter()
            .filter(|v| v.namespace == user_ns)
            .collect()
    };

    let node_summaries: Vec<NodeStorageSummary> = nodes
        .iter()
        .filter(|n| n.state != NodeState::Revoked)
        .map(|n| {
            let matching_pools: Vec<String> = pools
                .iter()
                .filter(|p| p.matches_node(n))
                .map(|p| p.name.clone())
                .collect();
            let space = node_space(&n.capabilities);
            NodeStorageSummary {
                node_id: n.node_id.clone(),
                hostname: n.hostname.clone(),
                role: n.role,
                state: n.state,
                site: n.site.clone(),
                media: n.capabilities.root_media_type(),
                fs_total_bytes: space.total,
                fs_used_bytes: space.used,
                fs_available_bytes: space.available,
                reserved_bytes: space.reserved,
                pool_available_bytes: space.pool_available,
                pools: matching_pools,
            }
        })
        .collect();

    let engine = if is_longhorn_enabled_for_fleet(&state, &nodes) {
        state.config().storage.distributed_block_engine.clone()
    } else if state.config().storage.distributed_block_engine == "longhorn" {
        "local-path".to_string()
    } else {
        state.config().storage.distributed_block_engine.clone()
    };
    let engine_ready = if engine == "longhorn" {
        probe_longhorn_ready_cached(&state).await
    } else {
        true
    };

    Ok(Json(StorageDfResponse {
        engine,
        engine_ready,
        pools: pool_statuses,
        nodes: node_summaries,
        volumes,
    }))
}

#[derive(Default)]
struct NodeSpace {
    total: u64,
    used: u64,
    available: u64,
    reserved: u64,
    pool_available: u64,
}

/// Adds up the filesystems of a node, or its raw disks if it reports none.
fn node_space(caps: &NodeCapabilities) -> NodeSpace {
    if caps.root_fs.is_none() {
        let sizes = caps.disks.iter().map(|d| d.size_bytes);
        let total = sizes.fold(0u64, u64::saturating_add);
        let reserved = compute_storage_reserve_bytes(total);
        return NodeSpace {
            total,
            used: 0,
            available: total,
            reserved,
            pool_available: total.saturating_sub(reserved),
        };
    }
    let mut sum = NodeSpace::default();
    for fs in caps.filesystems_for(StorageMediaFilter::Any) {
        sum.total = sum.total.saturating_add(fs.total_bytes);
        sum.used = sum.used.saturating_add(fs.used_bytes);
        sum.available = sum.available.saturating_add(fs.available_bytes);
        sum.reserved = sum.reserved.saturating_add(fs.reserved_bytes);
        sum.pool_available =
            sum.pool_available.saturating_add(fs.pool_available_bytes());
    }
    sum
}

pub async fn list_storage_pools(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<Vec<StoragePoolStatus>>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let nodes = load_effective_nodes(&state).await?;
    let pools = load_storage_pools_readonly(&state, &nodes).await?;
    let volumes = inspect_k8s_volumes(state.kubeconfig(), &pools, None).await;
    let counted = staying_nodes(&state, nodes).await?;
    Ok(Json(
        pools
            .iter()
            .map(|p| compute_pool_status(p, &counted, &volumes))
            .collect(),
    ))
}

pub async fn get_storage_pool(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<StoragePoolStatus>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let nodes = load_effective_nodes(&state).await?;
    let pools = load_storage_pools_readonly(&state, &nodes).await?;
    let pool = pools
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| CtlError::NotFound(format!("storage pool `{name}`")))?;
    let volumes = inspect_k8s_volumes(state.kubeconfig(), &pools, None).await;
    let counted = staying_nodes(&state, nodes).await?;
    Ok(Json(compute_pool_status(pool, &counted, &volumes)))
}

pub async fn create_storage_pool(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<CreateStoragePoolRequest>,
) -> Result<Json<StoragePoolMutationResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageStorage)?;

    validate_pool_name(&req.name)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    if req.site != "*" {
        validate_site_name(&req.site)
            .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    } else if req.replicas != 1 {
        return Err(CtlError::BadRequest(
            "site-agnostic pools (`site = \"*\"`) must use `replicas = 1` to \
             prevent cross-WAN synchronous replication"
                .to_string(),
        ));
    }
    if !(1..=3).contains(&req.replicas) {
        return Err(CtlError::BadRequest(
            "storage pool `replicas` must be 1, 2, or 3".to_string(),
        ));
    }
    let (rec, to_sync) = {
        let _pool_guard = state.lock_storage_pool().await;
        let existing_pools =
            ensure_auto_storage_pools_locked(&state, false).await?;
        let nodes = state.load_merged_nodes().await?;
        let name_matches_other_site = nodes.iter().any(|n| {
            n.state != NodeState::Revoked
                && n.site == req.name
                && req.site != req.name
        });
        if name_matches_other_site {
            return Err(CtlError::BadRequest(format!(
                "pool name `{}` is already used as a node site; pick a \
                 distinct pool name or target `--site {}`",
                req.name, req.name
            )));
        }
        if get_json::<StoragePoolRecord>(state.store(), &pool_key(&req.name))
            .await?
            .is_some()
        {
            return Err(CtlError::Conflict(format!(
                "storage pool `{}` already exists",
                req.name
            )));
        }
        let prev_default = if req.set_default {
            existing_pools.into_iter().find(|p| p.is_default)
        } else {
            None
        };
        let rec = StoragePoolRecord {
            name: req.name,
            site: req.site,
            media: req.media,
            replicas: req.replicas,
            is_default: req.set_default,
            auto_managed: false,
            created_at: Utc::now(),
        };
        put_json(state.store(), &pool_key(&rec.name), &rec).await?;
        if req.set_default {
            cas_set_default_pool(&state, &rec.name).await?;
        }
        let mut sync_list = vec![rec.clone()];
        if let Some(mut prev) = prev_default {
            prev.is_default = false;
            sync_list.push(prev);
        }
        (rec, sync_list)
    };

    let (k8s_applied, k8s_error) =
        sync_pool_classes_inline(&state, &to_sync).await;
    Ok(Json(StoragePoolMutationResponse {
        storage_class: rec.storage_class_name(),
        pool: rec,
        k8s_applied,
        k8s_error,
    }))
}

pub async fn update_storage_pool(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<UpdateStoragePoolRequest>,
) -> Result<Json<StoragePoolMutationResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageStorage)?;

    let (rec, to_sync) = {
        let _pool_guard = state.lock_storage_pool().await;
        let existing_pools =
            ensure_auto_storage_pools_locked(&state, false).await?;
        let mut rec: StoragePoolRecord =
            get_json(state.store(), &pool_key(&name))
                .await?
                .ok_or_else(|| {
                    CtlError::NotFound(format!("storage pool `{name}`"))
                })?;

        if let Some(media) = req.media {
            rec.media = media;
        }
        if let Some(replicas) = req.replicas {
            if !(1..=3).contains(&replicas) {
                return Err(CtlError::BadRequest(
                    "storage pool `replicas` must be 1, 2, or 3".to_string(),
                ));
            }
            if rec.site == "*" && replicas != 1 {
                return Err(CtlError::BadRequest(
                    "site-agnostic pools (`site = \"*\"`) must use \
                     `replicas = 1`"
                        .to_string(),
                ));
            }
            rec.replicas = replicas;
        }
        let prev_default = if req.set_default == Some(true) {
            existing_pools
                .into_iter()
                .find(|p| p.is_default && p.name != rec.name)
        } else {
            None
        };
        if req.set_default == Some(true) {
            rec.is_default = true;
        } else {
            let cur_def =
                get_json::<String>(state.store(), STORAGE_DEFAULT_POOL_KEY)
                    .await?;
            rec.is_default = cur_def.as_deref() == Some(rec.name.as_str());
        }
        rec.auto_managed = false;
        put_json(state.store(), &pool_key(&rec.name), &rec).await?;
        if req.set_default == Some(true) {
            cas_set_default_pool(&state, &rec.name).await?;
        }
        let mut sync_list = vec![rec.clone()];
        if let Some(mut prev) = prev_default {
            prev.is_default = false;
            sync_list.push(prev);
        }
        (rec, sync_list)
    };

    let (k8s_applied, k8s_error) =
        sync_pool_classes_inline(&state, &to_sync).await;
    Ok(Json(StoragePoolMutationResponse {
        storage_class: rec.storage_class_name(),
        pool: rec,
        k8s_applied,
        k8s_error,
    }))
}

pub async fn set_default_storage_pool(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<StoragePoolMutationResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageStorage)?;

    let (rec, to_sync) = {
        let _pool_guard = state.lock_storage_pool().await;
        let existing_pools =
            ensure_auto_storage_pools_locked(&state, false).await?;
        let mut rec: StoragePoolRecord =
            get_json(state.store(), &pool_key(&name))
                .await?
                .ok_or_else(|| {
                    CtlError::NotFound(format!("storage pool `{name}`"))
                })?;
        let prev_default = existing_pools
            .into_iter()
            .find(|p| p.is_default && p.name != rec.name);
        cas_set_default_pool(&state, &rec.name).await?;
        rec.is_default = true;
        let mut sync_list = vec![rec.clone()];
        if let Some(mut prev) = prev_default {
            prev.is_default = false;
            sync_list.push(prev);
        }
        (rec, sync_list)
    };

    let (k8s_applied, k8s_error) =
        sync_pool_classes_inline(&state, &to_sync).await;
    Ok(Json(StoragePoolMutationResponse {
        storage_class: rec.storage_class_name(),
        pool: rec,
        k8s_applied,
        k8s_error,
    }))
}

pub async fn delete_storage_pool(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<serde_json::Value>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageStorage)?;

    let (sc_name, k8s_applied, k8s_error) = {
        let _pool_guard = state.lock_storage_pool().await;
        let pools = ensure_auto_storage_pools_locked(&state, false).await?;
        let rec = pools.iter().find(|p| p.name == name).cloned().ok_or_else(
            || CtlError::NotFound(format!("storage pool `{name}`")),
        )?;
        if rec.is_default {
            return Err(CtlError::BadRequest(format!(
                "cannot delete default storage pool `{name}`; set another \
                 pool as default first (`clu sudo clu storage pool \
                 set-default <pool>`)"
            )));
        }
        if rec.name == SCRATCH_POOL_NAME {
            return Err(CtlError::BadRequest(
                "cannot delete built-in `scratch` pool".to_string(),
            ));
        }
        if rec.auto_managed && rec.site != "*" {
            let nodes = state.load_merged_nodes().await?;
            let active_in_site = nodes
                .iter()
                .filter(|n| {
                    n.state != NodeState::Revoked && n.site == rec.site
                })
                .count();
            if active_in_site > 0 {
                return Err(CtlError::BadRequest(format!(
                    "cannot delete auto-managed site pool `{name}` while \
                     {active_in_site} active node(s) remain in site `{}`; \
                     move or revoke those nodes first (`clu sudo clu node \
                     set-site <node> <site>`)",
                    rec.site
                )));
            }
        }
        let sc = rec.storage_class_name();
        // Fail closed when k8s is configured so a slow/unreachable API server
        // never bypasses the active-PVC protection guard.
        if let Some(kc_path) = state.kubeconfig() {
            if !kc_path.exists() {
                return Err(CtlError::Internal(
                    "k3s kubeconfig is not yet available; cannot verify \
                     active PVCs before deleting pool"
                        .to_string(),
                ));
            }
            let active_classes = fetch_active_pvc_storage_classes(kc_path)
                .await
                .map_err(CtlError::Internal)?;
            if active_classes.contains(&sc) {
                return Err(CtlError::Conflict(format!(
                    "cannot delete storage pool `{name}`: active PVC(s) still \
                     reference StorageClass `{sc}`"
                )));
            }
            if let Err(err) = delete_k8s_storage_class(kc_path, &sc).await {
                return Err(CtlError::Internal(format!(
                    "failed to delete Kubernetes StorageClass `{sc}`: {err}"
                )));
            }
        }
        state.store().delete(&pool_key(&name)).await?;
        (sc, true, None::<String>)
    };

    Ok(Json(serde_json::json!({
        "deleted": name,
        "storage_class": sc_name,
        "k8s_applied": k8s_applied,
        "k8s_error": k8s_error,
    })))
}

/// Lists volumes whose only usable copy is on `hostname`.
///
/// `others` are the nodes that are up. A copy on a node that is down does not
/// count, since that node may be gone too.
pub(crate) async fn only_copies_on(
    state: &AppState,
    hostname: &str,
    others: &[&str],
) -> Result<Vec<String>, String> {
    let Some(kc_path) = state.kubeconfig() else {
        return Ok(Vec::new());
    };
    if !kc_path.exists() {
        return Err("Kubernetes is not available yet".into());
    }
    let (volumes, replicas) = tokio::join!(
        kubectl_list(kc_path, &["get", "pv"]),
        kubectl_list(
            kc_path,
            &["-n", LONGHORN_NAMESPACE, "get", "replicas.longhorn.io"]
        ),
    );
    Ok(find_only_copies(&volumes?, &replicas?, hostname, others))
}

/// Returns the `items` of a list, or nothing if the resource type does not
/// exist because its operator was never installed.
pub(crate) async fn kubectl_list(
    kc_path: &Path,
    args: &[&str],
) -> Result<Vec<serde_json::Value>, String> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(args)
        .args(["-o", "json", "--request-timeout=5s"])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if err.contains("doesn't have a resource type") {
            return Ok(Vec::new());
        }
        return Err(err);
    }
    let mut list: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    match list.get_mut("items").map(serde_json::Value::take) {
        Some(serde_json::Value::Array(items)) => Ok(items),
        _ => Err("kubectl returned no list".into()),
    }
}

fn find_only_copies(
    volumes: &[serde_json::Value],
    replicas: &[serde_json::Value],
    hostname: &str,
    others: &[&str],
) -> Vec<String> {
    let text = |v: &serde_json::Value, path: &str| {
        v.pointer(path)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let claim_of = |volume: &serde_json::Value| {
        let name = text(volume, "/spec/claimRef/name");
        if name.is_empty() {
            text(volume, "/metadata/name")
        } else {
            format!("{}/{name}", text(volume, "/spec/claimRef/namespace"))
        }
    };

    // Longhorn volumes, by the nodes that hold a copy.
    let copies_on = |host: &str| -> BTreeSet<String> {
        replicas
            .iter()
            .filter(|r| text(r, "/spec/nodeID") == host)
            .map(|r| text(r, "/spec/volumeName"))
            .collect()
    };
    let safe: BTreeSet<String> = replicas
        .iter()
        .filter(|r| others.contains(&text(r, "/spec/nodeID").as_str()))
        .filter(|r| !text(r, "/spec/healthyAt").is_empty())
        .filter(|r| text(r, "/spec/failedAt").is_empty())
        .map(|r| text(r, "/spec/volumeName"))
        .collect();
    let mut at_risk: BTreeSet<String> = copies_on(hostname)
        .difference(&safe)
        .map(|handle| {
            volumes
                .iter()
                .find(|v| text(v, "/spec/csi/volumeHandle") == *handle)
                .map_or_else(|| handle.clone(), claim_of)
        })
        .collect();

    // Node-local volumes never have a second copy.
    at_risk.extend(
        volumes
            .iter()
            .filter(|v| is_pinned_to_host(v, hostname))
            .map(claim_of),
    );
    at_risk.into_iter().collect()
}

/// Checks whether a volume can be used on `hostname` only.
fn is_pinned_to_host(volume: &serde_json::Value, hostname: &str) -> bool {
    let terms = volume
        .pointer("/spec/nodeAffinity/required/nodeSelectorTerms")
        .and_then(serde_json::Value::as_array);
    terms
        .into_iter()
        .flatten()
        .filter_map(|t| t.get("matchExpressions")?.as_array())
        .flatten()
        .any(|e| {
            e["key"] == "kubernetes.io/hostname"
                && e["values"] == serde_json::json!([hostname])
        })
}

/// Checks whether any Longhorn volume pinned to `site-<old_site>` currently
/// holds a replica on `hostname`, so moving a node to a new site never
/// strands existing volumes with an unsatisfiable `nodeSelector`.
async fn find_node_site_pinned_volumes(
    kc_path: &Path,
    hostname: &str,
    old_site: &str,
) -> Result<Vec<String>, String> {
    let want_tag = format!("site-{old_site}");
    let (vol_out, rep_out) = tokio::join!(
        Command::new(kubectl_bin())
            .env("KUBECONFIG", kc_path)
            .args([
                "-n",
                LONGHORN_NAMESPACE,
                "get",
                "volumes.longhorn.io",
                "-o",
                "json",
                "--request-timeout=5s",
            ])
            .output(),
        Command::new(kubectl_bin())
            .env("KUBECONFIG", kc_path)
            .args([
                "-n",
                LONGHORN_NAMESPACE,
                "get",
                "replicas.longhorn.io",
                "-o",
                "json",
                "--request-timeout=5s",
            ])
            .output(),
    );
    let vol_out = vol_out.map_err(|e| e.to_string())?;
    let rep_out = rep_out.map_err(|e| e.to_string())?;
    if !vol_out.status.success() || !rep_out.status.success() {
        // Longhorn CRDs not installed yet -> no volumes can be stranded.
        let v_err = String::from_utf8_lossy(&vol_out.stderr);
        if v_err.contains("doesn't have a resource type")
            || v_err.contains("NotFound")
        {
            return Ok(Vec::new());
        }
        return Err(format!(
            "failed querying Longhorn volumes/replicas before site move: {}",
            v_err.trim()
        ));
    }
    let vols: serde_json::Value =
        serde_json::from_slice(&vol_out.stdout).map_err(|e| e.to_string())?;
    let reps: serde_json::Value =
        serde_json::from_slice(&rep_out.stdout).map_err(|e| e.to_string())?;
    let pinned_vols: BTreeSet<String> = vols
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|v| {
            v.pointer("/spec/nodeSelector")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .any(|t| t == want_tag)
                })
        })
        .filter_map(|v| {
            v.pointer("/metadata/name")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string)
        })
        .collect();
    if pinned_vols.is_empty() {
        return Ok(Vec::new());
    }
    let stranded: BTreeSet<String> = reps
        .get("items")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| {
            r.pointer("/spec/nodeID")
                .and_then(serde_json::Value::as_str)
                == Some(hostname)
        })
        .filter_map(|r| {
            r.pointer("/spec/volumeName")
                .and_then(serde_json::Value::as_str)
        })
        .filter(|v| pinned_vols.contains(*v))
        .map(ToString::to_string)
        .collect();
    Ok(stranded.into_iter().collect())
}

pub(crate) async fn ensure_node_site_move_safe(
    state: &AppState,
    key: &str,
    new_site: &str,
) -> Result<(), CtlError> {
    let Some(current) = get_json::<NodeRecord>(state.store(), key).await?
    else {
        return Ok(());
    };
    if current.state == NodeState::Revoked || current.site == new_site {
        return Ok(());
    }
    let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) else {
        return Ok(());
    };
    let stranded = find_node_site_pinned_volumes(
        kc_path,
        &current.hostname,
        &current.site,
    )
    .await
    .map_err(CtlError::Internal)?;
    if !stranded.is_empty() {
        return Err(CtlError::Conflict(format!(
            "cannot move node `{}` from site `{}` to `{new_site}`: {} \
             volume(s) pinned to `site-{}` still have replicas on this node \
             ({}); migrate or delete those volumes first",
            current.hostname,
            current.site,
            stranded.len(),
            current.site,
            stranded.join(", ")
        )));
    }
    Ok(())
}

pub async fn set_node_site(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(node_id_str): AxumPath<String>,
    Json(req): Json<SetNodeSiteRequest>,
) -> Result<Json<NodeRecord>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageNodes)?;

    validate_site_name(&req.site)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    let node_id = NodeId::parse(&node_id_str)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    let key = format!("/ucloud/nodes/{node_id}");

    // Refuse moving a node to another site while Longhorn volumes pinned to
    // its old site still hold replicas on it, preventing stranded volumes.
    ensure_node_site_move_safe(&state, &key, &req.site).await?;

    let mut updated_node = None;
    for _ in 0..8 {
        let Some((mut node, rev)) =
            get_json_with_rev::<NodeRecord>(state.store(), &key).await?
        else {
            return Err(CtlError::NotFound(format!("node `{node_id}`")));
        };
        if node.state == NodeState::Revoked {
            return Err(CtlError::BadRequest(format!(
                "cannot update site of revoked node `{}`",
                node.hostname
            )));
        }
        node.site.clone_from(&req.site);
        node.site_settled = true;
        if compare_and_put_json(state.store(), &key, rev, &node).await? {
            updated_node = Some(node);
            break;
        }
    }
    let node = updated_node.ok_or_else(|| {
        CtlError::Conflict(
            "node record was modified concurrently; retry".to_string(),
        )
    })?;

    // Persist new site pools / default transfer in etcd immediately (pruning
    // empty auto pools inline only when no k8s is configured; otherwise the
    // background reconcile handles StorageClass deletion cleanly).
    let _ =
        ensure_auto_storage_pools(&state, state.kubeconfig().is_none()).await;

    // Sync ONLY this node's Kubernetes `ucloud.io/site` label and Longhorn
    // node tag inline so `set-site` stays fast on large clusters, then trigger
    // full StorageClass reconciliation asynchronously.
    let merged = state
        .load_merged_nodes()
        .await?
        .into_iter()
        .find(|n| n.node_id == node_id)
        .unwrap_or_else(|| node.clone());
    state.clear_node_label_backoff(&node_id).await;
    state
        .maybe_reconcile_node_labels(
            &merged.node_id,
            &merged.hostname,
            &merged.site,
            &merged.capabilities,
        )
        .await;
    if let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) {
        if probe_longhorn_ready_cached(&state).await {
            if let Err(err) = reconcile_longhorn_node(kc_path, &merged).await {
                warn!(
                    node = %merged.hostname,
                    error = %err,
                    "inline Longhorn node site tag sync failed; background \
                     reconciler will retry"
                );
            }
        }
        let bg = state.clone();
        tokio::spawn(async move {
            if let Err(err) = reconcile_cluster_storage(&bg).await {
                warn!(
                    error = %err,
                    "background storage reconcile after node set-site failed"
                );
            }
        });
    }

    Ok(Json(merged))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn longhorn_volume(name: &str) -> serde_json::Value {
        serde_json::json!({
            "metadata": { "name": format!("pv-{name}") },
            "spec": {
                "claimRef": { "namespace": "u-bob", "name": name },
                "csi": { "volumeHandle": format!("pv-{name}") },
            },
        })
    }

    fn replica(
        volume: &str,
        node: &str,
        failed_at: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "spec": {
                "volumeName": format!("pv-{volume}"),
                "nodeID": node,
                "healthyAt": "2027-01-01T00:00:00Z",
                "failedAt": failed_at,
            },
        })
    }

    #[test]
    fn only_copies_ignore_failed_copies_and_nodes_that_are_down() {
        let names = ["safe", "alone", "failed", "down", "elsewhere"];
        let mut volumes: Vec<_> =
            names.iter().map(|n| longhorn_volume(n)).collect();
        volumes.push(serde_json::json!({
            "metadata": { "name": "pvc-local" },
            "spec": {
                "claimRef": { "namespace": "u-bob", "name": "local" },
                "nodeAffinity": { "required": { "nodeSelectorTerms": [{
                    "matchExpressions": [{
                        "key": "kubernetes.io/hostname",
                        "operator": "In",
                        "values": ["gone"],
                    }],
                }]}},
            },
        }));
        let replicas = [
            replica("safe", "gone", "2027-01-02T00:00:00Z"),
            replica("safe", "up", ""),
            replica("alone", "gone", ""),
            replica("failed", "gone", ""),
            replica("failed", "up", "2027-01-02T00:00:00Z"),
            replica("down", "gone", ""),
            replica("down", "also-gone", ""),
            replica("elsewhere", "up", ""),
        ];

        let lost = find_only_copies(&volumes, &replicas, "gone", &["up"]);
        assert_eq!(
            lost,
            ["u-bob/alone", "u-bob/down", "u-bob/failed", "u-bob/local"]
        );
        let other = find_only_copies(&volumes, &replicas, "up", &["gone"]);
        assert_eq!(other, ["u-bob/elsewhere", "u-bob/safe"]);
    }

    fn daemonset(desired: i64, updated: i64, ready: i64) -> serde_json::Value {
        serde_json::json!({
            "metadata": { "generation": 3 },
            "status": {
                "observedGeneration": 3,
                "desiredNumberScheduled": desired,
                "updatedNumberScheduled": updated,
                "numberReady": ready,
            },
        })
    }

    #[test]
    fn only_silent_hosts_that_kubernetes_lost_count_as_offline() {
        let node = |name: &str, ready: &str| {
            serde_json::json!({
                "metadata": { "name": name },
                "status": {
                    "conditions": [{ "type": "Ready", "status": ready }],
                },
            })
        };
        let nodes = serde_json::json!({ "items": [
            node("down", "Unknown"),
            node("only-clud-down", "True"),
            node("heartbeating-but-unready", "False"),
        ]});
        let silent =
            BTreeSet::from(["down", "only-clud-down", "never-joined"]);
        assert_eq!(count_unready_hosts(&nodes, &silent), 1);
    }

    #[test]
    fn rollout_converges_without_the_pods_of_offline_nodes() {
        // Kubernetes still counts the pods that belong on offline nodes.
        assert!(daemonset_rollout_converged(&daemonset(9, 7, 7), 2));
        assert!(!daemonset_rollout_converged(&daemonset(9, 7, 7), 0));
        assert!(!daemonset_rollout_converged(&daemonset(9, 7, 6), 2));
        assert!(!daemonset_rollout_converged(&daemonset(9, 6, 7), 2));
        assert!(
            !daemonset_rollout_converged(&daemonset(2, 0, 0), 2),
            "no pod is running anywhere"
        );
    }

    #[test]
    fn renders_site_confined_and_scratch_longhorn_storage_classes() {
        let us_pool = StoragePoolRecord {
            name: "us".to_string(),
            site: "us".to_string(),
            media: StorageMediaFilter::Any,
            replicas: 2,
            is_default: true,
            auto_managed: true,
            created_at: Utc::now(),
        };
        let yaml = render_pool_storage_class_yaml(&us_pool, 2, true);
        assert!(yaml.contains("name: ucloud-us\n"));
        assert!(yaml.contains(
            "storageclass.kubernetes.io/is-default-class: \"true\""
        ));
        assert!(yaml.contains("numberOfReplicas: \"2\""));
        assert!(yaml.contains("dataLocality: \"best-effort\""));
        assert!(yaml.contains("nodeSelector: \"site-us\""));
        assert!(!yaml.contains("diskSelector:"));
        assert!(!yaml.contains("allowedTopologies:"));
        assert!(yaml.contains("volumeBindingMode: WaitForFirstConsumer"));

        let fast_nvme = StoragePoolRecord {
            name: "fast".to_string(),
            site: "us".to_string(),
            media: StorageMediaFilter::Nvme,
            replicas: 2,
            is_default: false,
            auto_managed: false,
            created_at: Utc::now(),
        };
        let fast_yaml = render_pool_storage_class_yaml(&fast_nvme, 2, false);
        assert!(fast_yaml.contains("name: ucloud-fast\n"));
        assert!(fast_yaml.contains("diskSelector: \"media-nvme\""));

        let scratch = StoragePoolRecord {
            name: "scratch".to_string(),
            site: "*".to_string(),
            media: StorageMediaFilter::Any,
            replicas: 1,
            is_default: false,
            auto_managed: true,
            created_at: Utc::now(),
        };
        let sc_yaml = render_pool_storage_class_yaml(&scratch, 1, false);
        assert!(sc_yaml.contains("name: ucloud-scratch\n"));
        assert!(sc_yaml.contains("numberOfReplicas: \"1\""));
        assert!(sc_yaml.contains("dataLocality: \"strict-local\""));
        assert!(!sc_yaml.contains("nodeSelector:"));
        assert!(!sc_yaml.contains("allowedTopologies:"));

        let local_nvme = StoragePoolRecord {
            name: "local-nvme".to_string(),
            site: "*".to_string(),
            media: StorageMediaFilter::Nvme,
            replicas: 1,
            is_default: false,
            auto_managed: false,
            created_at: Utc::now(),
        };
        let ln_yaml = render_pool_storage_class_yaml(&local_nvme, 1, false);
        // Constrained 1-copy pools (media != any) use `best-effort` so pods
        // scheduled on non-matching nodes attach over wg0 instead of hanging.
        assert!(ln_yaml.contains("dataLocality: \"best-effort\""));
        assert!(ln_yaml.contains("diskSelector: \"media-nvme\""));
        assert!(!ln_yaml.contains("allowedTopologies:"));

        let chart = render_longhorn_helmchart_yaml();
        let target_ver = longhorn_chart_version();
        let step_1_12 = longhorn_step_1_12_version();
        assert!(chart.contains("kind: HelmChart"));
        assert!(chart.contains(target_ver));
        assert!(chart.contains("defaultDataPath: /var/lib/ucloud/storage"));
        assert!(chart.contains("defaultClass: false"));
        assert!(chart.contains("failurePolicy: abort"));
        assert!(chart.contains("deletingConfirmationFlag: false"));
        assert!(chart.contains("nodeDrainPolicy: allow-if-replica-is-stopped"));
        assert!(chart.contains(NODE_DOWN_POLICY));
        assert!(chart.contains("kubeletRootDir: /var/lib/kubelet"));

        // Stepped Longhorn version selection:
        // - Fresh k8s >= 1.34 goes straight to 1.13.1.
        assert_eq!(
            select_longhorn_chart_version(None, (1, 37)),
            Some(target_ver)
        );
        // - Fresh k8s < 1.34 falls back to 1.12.2.
        assert_eq!(
            select_longhorn_chart_version(None, (1, 31)),
            Some(step_1_12)
        );
        // - Existing 1.11.3 MUST step through 1.12.2 even on k8s 1.37.
        assert_eq!(
            select_longhorn_chart_version(Some((1, 11, 3)), (1, 37)),
            Some(step_1_12)
        );
        // - Existing 1.12.2 holds on k8s < 1.34 and advances once k8s >= 1.34.
        assert_eq!(
            select_longhorn_chart_version(Some((1, 12, 2)), (1, 33)),
            Some(step_1_12)
        );
        assert_eq!(
            select_longhorn_chart_version(Some((1, 12, 2)), (1, 34)),
            Some(target_ver)
        );
        // - Already on 1.13.1 or newer never re-applies or downgrades.
        assert_eq!(
            select_longhorn_chart_version(Some((1, 13, 1)), (1, 37)),
            None
        );
        assert_eq!(
            select_longhorn_chart_version(Some((1, 13, 2)), (1, 37)),
            None
        );
    }

    #[test]
    fn max_replicated_capacity_bounds_heterogeneous_nodes_accurately() {
        // 400 GiB + 3600 GiB @ 2x can hold at most 400 GiB of 2-copy data.
        assert_eq!(max_replicated_capacity(&[400, 3600], 2), 400);
        // 400 + 400 + 3600 @ 2x -> 800 GiB (pairs 400+400 with 800 on node 3).
        assert_eq!(max_replicated_capacity(&[400, 400, 3600], 2), 800);
        // 3 equal 1000 GiB nodes @ 2x -> 1500 GiB.
        assert_eq!(max_replicated_capacity(&[1000, 1000, 1000], 2), 1500);
        // 1x sums all nodes.
        assert_eq!(max_replicated_capacity(&[400, 3600], 1), 4000);
        // Fewer nodes than replicas -> 0.
        assert_eq!(max_replicated_capacity(&[1000], 2), 0);
    }

    #[tokio::test]
    async fn pools_count_every_filesystem_of_their_media() {
        const TIB: u64 = 1 << 40;
        let filesystem = |tib: u64, media| ucloud_core::RootFilesystemStats {
            mountpoint: "/".into(),
            total_bytes: tib * TIB,
            used_bytes: 0,
            available_bytes: tib * TIB,
            reserved_bytes: 0,
            media_type: Some(media),
        };
        let state = crate::testing::single_node_state().await;
        let mut node =
            crate::testing::add_worker(&state, 11, Utc::now()).await;
        node.capabilities.root_fs = Some(filesystem(1, DiskMediaType::Nvme));
        node.capabilities.data_filesystems = vec![
            filesystem(8, DiskMediaType::Hdd),
            filesystem(4, DiskMediaType::Hdd),
        ];

        for (media, tib, nodes) in [
            (StorageMediaFilter::Any, 13, 1),
            (StorageMediaFilter::Nvme, 1, 1),
            (StorageMediaFilter::Hdd, 12, 1),
            (StorageMediaFilter::Ssd, 0, 0),
        ] {
            let pool = StoragePoolRecord {
                name: "test".into(),
                site: node.site.clone(),
                media,
                replicas: 1,
                is_default: false,
                auto_managed: false,
                created_at: Utc::now(),
            };
            let st = compute_pool_status(&pool, &[node.clone()], &[]);
            assert_eq!(st.raw_capacity_bytes, tib * TIB, "{media:?}");
            assert_eq!(st.eligible_nodes, nodes, "{media:?}");
        }
    }

    #[test]
    fn compute_pool_status_keeps_usable_used_and_avail_consistent() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let make_node = |name: &str, with_fs: bool| {
            let mut n = NodeRecord {
                node_id: NodeId::new(),
                cluster_id: ucloud_core::ClusterId::new(),
                hostname: name.to_string(),
                role: ucloud_core::NodeRole::Worker,
                state: NodeState::Ready,
                site: "east".to_string(),
                site_settled: false,
                wireguard_ip: std::net::Ipv4Addr::new(10, 80, 0, 2),
                wireguard_pubkey: "pub".to_string(),
                endpoint: None,
                capabilities: ucloud_core::NodeCapabilities {
                    root_fs: with_fs.then(|| {
                        ucloud_core::RootFilesystemStats {
                            mountpoint: "/".to_string(),
                            total_bytes: 100 * GIB,
                            used_bytes: 10 * GIB,
                            available_bytes: 90 * GIB,
                            reserved_bytes: 15 * GIB,
                            media_type: Some(DiskMediaType::Nvme),
                        }
                    }),
                    disks: vec![ucloud_core::DiskDevice {
                        path: "/dev/nvme0n1".to_string(),
                        size_bytes: 100 * GIB,
                        rotational: false,
                        mounted: true,
                        media_type: Some(DiskMediaType::Nvme),
                        model: None,
                        mountpoints: vec!["/".to_string()],
                        os_disk: true,
                        has_data: true,
                    }],
                    ..ucloud_core::NodeCapabilities::default()
                },
                enrolled_at: Utc::now(),
                last_seen: Utc::now(),
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
                cordoned: false,
                reboot_requested_at: None,
                reboot_force: false,
            };
            n.site = "east".to_string();
            n
        };

        let pool = StoragePoolRecord {
            name: "east".to_string(),
            site: "east".to_string(),
            media: StorageMediaFilter::Any,
            replicas: 2,
            is_default: true,
            auto_managed: true,
            created_at: Utc::now(),
        };
        let st = compute_pool_status(
            &pool,
            &[make_node("east-1", true), make_node("east-2", true)],
            &[],
        );
        assert_eq!(st.raw_capacity_bytes, 170 * GIB);
        assert_eq!(st.usable_capacity_bytes, 85 * GIB);
        assert_eq!(st.available_bytes, 75 * GIB);
        assert_eq!(st.used_bytes, 10 * GIB);
        assert!(st.available_bytes <= st.usable_capacity_bytes);
        assert!(st.used_bytes <= st.usable_capacity_bytes);

        // The space of an offline node cannot be used.
        let mut offline = make_node("east-2", true);
        offline.state = NodeState::Offline;
        let reduced = compute_pool_status(
            &pool,
            &[make_node("east-1", true), offline],
            &[],
        );
        assert_eq!((reduced.ready_nodes, reduced.eligible_nodes), (1, 2));
        assert_eq!(reduced.raw_capacity_bytes, 85 * GIB);
        assert_eq!(reduced.usable_capacity_bytes, 85 * GIB);
        assert_eq!(reduced.available_bytes, 75 * GIB);

        // N-1 fallback (root_fs == None) must populate available_bytes too.
        let fb =
            compute_pool_status(&pool, &[make_node("east-1", false)], &[]);
        assert_eq!(fb.usable_capacity_bytes, 85 * GIB);
        assert_eq!(fb.available_bytes, 85 * GIB);
        assert_eq!(fb.used_bytes, 0);
    }

    #[test]
    fn build_longhorn_node_patch_is_surgical_and_preserves_custom_state() {
        let mut node = NodeRecord {
            node_id: NodeId::new(),
            cluster_id: ucloud_core::ClusterId::new(),
            hostname: "east-1".to_string(),
            role: ucloud_core::NodeRole::Worker,
            state: NodeState::Ready,
            site: "east".to_string(),
            site_settled: false,
            wireguard_ip: std::net::Ipv4Addr::new(10, 80, 0, 2),
            wireguard_pubkey: "pub".to_string(),
            endpoint: None,
            capabilities: ucloud_core::NodeCapabilities {
                root_fs: Some(ucloud_core::RootFilesystemStats {
                    mountpoint: "/".to_string(),
                    total_bytes: 500_000_000_000,
                    used_bytes: 20_000_000_000,
                    available_bytes: 480_000_000_000,
                    reserved_bytes: 75_000_000_000,
                    media_type: Some(DiskMediaType::Nvme),
                }),
                ..ucloud_core::NodeCapabilities::default()
            },
            enrolled_at: Utc::now(),
            last_seen: Utc::now(),
            boot_id: None,
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            cordoned: true,
            reboot_requested_at: None,
            reboot_force: false,
        };

        let lh = serde_json::json!({
            "spec": {
                "allowScheduling": false,
                "tags": ["custom-rack-a", "site-old"],
                "disks": {
                    "default-disk": {
                        "path": LONGHORN_DATA_PATH,
                        "allowScheduling": false,
                        "storageReserved": 0,
                        "tags": ["custom-tier", "media-hdd"]
                    },
                    "extra-disk": {
                        "path": "/mnt/extra",
                        "allowScheduling": false,
                        "storageReserved": 1024,
                        "tags": ["extra-only"]
                    }
                }
            },
            "status": {
                "diskStatus": {
                    "default-disk": { "storageMaximum": 50_000_000_000u64 }
                }
            }
        });

        let patch =
            build_longhorn_node_patch(&lh, &node, Some(75_000_000_000))
                .expect("should emit patch");
        // Must NOT touch allowScheduling or extra-disk.
        assert!(patch.pointer("/spec/allowScheduling").is_none());
        assert!(patch.pointer("/spec/disks/extra-disk").is_none());
        // Preserves custom tags while replacing site-* / media-*.
        assert_eq!(
            patch.pointer("/spec/tags"),
            Some(&serde_json::json!(["custom-rack-a", "site-east"]))
        );
        assert_eq!(
            patch.pointer("/spec/disks/default-disk/tags"),
            Some(&serde_json::json!(["custom-tier", "media-nvme"]))
        );
        // Clamps reserve to storageMaximum - 1.
        assert_eq!(
            patch.pointer("/spec/disks/default-disk/storageReserved"),
            Some(&serde_json::json!(49_999_999_999u64))
        );

        // When root_fs is None (N-1 node) and disks are empty (unknown media),
        // both storageReserved and existing disk media-* tags are preserved.
        node.capabilities.root_fs = None;
        let patch_n1 =
            build_longhorn_node_patch(&lh, &node, None).expect("tags patch");
        assert!(patch_n1
            .pointer("/spec/disks/default-disk/storageReserved")
            .is_none());
        assert!(patch_n1.pointer("/spec/disks/default-disk/tags").is_none());
    }

    #[tokio::test]
    async fn further_filesystems_become_longhorn_disks() {
        let state = crate::testing::single_node_state().await;
        let mut node =
            crate::testing::add_worker(&state, 11, Utc::now()).await;
        node.capabilities.data_filesystems =
            vec![ucloud_core::RootFilesystemStats {
                mountpoint: "/data".into(),
                total_bytes: 1000,
                used_bytes: 0,
                available_bytes: 1000,
                reserved_bytes: 50,
                media_type: Some(DiskMediaType::Hdd),
            }];
        let mut lh = serde_json::json!({ "spec": {
            "tags": [format!("site-{}", node.site)],
            "disks": {
                "by-admin": { "path": "/mnt/own", "tags": [] },
            },
        }});

        let patch = build_longhorn_node_patch(&lh, &node, None).unwrap();
        let added = patch.pointer("/spec/disks").unwrap().as_object().unwrap();
        assert_eq!(added.len(), 1, "only the new disk changes: {added:?}");
        let (key, disk) = added.iter().next().unwrap();
        assert_eq!(disk["path"], "/data/ucloud-storage");
        assert_eq!(disk["allowScheduling"], true);
        assert_eq!(disk["storageReserved"], 50);
        assert_eq!(disk["tags"], serde_json::json!(["media-hdd"]));

        // Once Longhorn has the disk, nothing changes any more, not even if
        // an admin stops its use.
        let mut known = disk.clone();
        known["allowScheduling"] = false.into();
        lh["spec"]["disks"][key] = known;
        assert!(build_longhorn_node_patch(&lh, &node, None).is_none());

        // An admin's own disk already uses this filesystem.
        let mut own = lh.clone();
        own["spec"]["disks"] = serde_json::json!({
            "by-admin": { "path": "/data", "tags": [] },
        });
        assert!(build_longhorn_node_patch(&own, &node, None).is_none());

        // A disk that went missing stays, since it may hold the last copy.
        node.capabilities.data_filesystems.clear();
        assert!(build_longhorn_node_patch(&lh, &node, None).is_none());
    }

    #[test]
    fn default_pool_selection_handles_empty_custom_default_and_site_collision()
    {
        // Customized default pool (`auto_managed = false`) whose site emptied
        // must still transfer default to the live primary site (#17).
        let pools = vec![
            StoragePoolRecord {
                name: "default".to_string(),
                site: "default".to_string(),
                media: StorageMediaFilter::Any,
                replicas: 3,
                is_default: true,
                auto_managed: false,
                created_at: Utc::now(),
            },
            StoragePoolRecord {
                name: "west".to_string(),
                site: "east".to_string(),
                media: StorageMediaFilter::Any,
                replicas: 2,
                is_default: false,
                auto_managed: false,
                created_at: Utc::now(),
            },
            StoragePoolRecord {
                name: "site-west".to_string(),
                site: "west".to_string(),
                media: StorageMediaFilter::Any,
                replicas: 2,
                is_default: false,
                auto_managed: true,
                created_at: Utc::now(),
            },
        ];
        let active: BTreeSet<String> =
            ["west".to_string()].into_iter().collect();
        // Must pick `site-west` (site == "west"), NEVER `west` (site == "east") (#18).
        assert_eq!(
            pick_default_pool_name(&pools, &active, "west", Some("default")),
            Some("site-west".to_string())
        );
    }

    #[test]
    fn normalize_longhorn_robustness_displays_detached_instead_of_unknown() {
        assert_eq!(
            normalize_longhorn_robustness(Some("unknown"), Some("detached")),
            Some("detached".to_string())
        );
        assert_eq!(
            normalize_longhorn_robustness(None, Some("detached")),
            Some("detached".to_string())
        );
        assert_eq!(
            normalize_longhorn_robustness(Some("faulted"), Some("detached")),
            Some("faulted".to_string())
        );
        assert_eq!(
            normalize_longhorn_robustness(Some("healthy"), Some("attached")),
            Some("healthy".to_string())
        );
        assert_eq!(
            normalize_longhorn_robustness(Some("degraded"), Some("attached")),
            Some("degraded".to_string())
        );
    }
}
