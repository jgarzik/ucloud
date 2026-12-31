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
    validate_pool_name, validate_site_name, Action, DiskMediaType, NodeId,
    NodeRecord, NodeState, Role, StorageMediaFilter, StoragePoolRecord,
    DEFAULT_NODE_SITE,
};

use crate::k8s::{apply_yaml, kubectl_bin};
use crate::server::{
    authenticate_caller, effective_node_state, PeerClientCert,
};
use crate::state::AppState;
use crate::store::{
    compare_and_put_json, get_json, get_json_with_rev, list_json, put_json,
};
use crate::CtlError;

pub const STORAGE_POOL_PREFIX: &str = "/ucloud/storage/pools/";
pub const LONGHORN_CHART_VERSION: &str = "1.11.3";
pub const LONGHORN_DATA_PATH: &str = "/var/lib/ucloud/storage";
pub const LONGHORN_NAMESPACE: &str = "longhorn-system";
pub const SCRATCH_POOL_NAME: &str = "scratch";

fn pool_key(name: &str) -> String {
    format!("{STORAGE_POOL_PREFIX}{name}")
}

/// Ensures auto-managed site pools and the cluster-wide 1-copy `scratch` pool
/// exist in `ucloud-etcd`, and guarantees exactly one valid default pool is
/// selected.
pub async fn ensure_auto_storage_pools(
    state: &AppState,
) -> Result<Vec<StoragePoolRecord>, CtlError> {
    let _pool_guard = state.lock_storage_pool().await;
    ensure_auto_storage_pools_locked(state).await
}

async fn ensure_auto_storage_pools_locked(
    state: &AppState,
) -> Result<Vec<StoragePoolRecord>, CtlError> {
    let nodes = state.load_merged_nodes().await?;
    let active_nodes: Vec<&NodeRecord> = nodes
        .iter()
        .filter(|n| n.state != NodeState::Revoked)
        .collect();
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

    // Ensure one 2-copy pool per active site (zero config by default).
    for site in &active_sites {
        if !pools.iter().any(|p| p.name == *site) {
            let rec = StoragePoolRecord {
                name: site.clone(),
                site: site.clone(),
                media: StorageMediaFilter::Any,
                replicas: 2,
                is_default: false,
                auto_managed: true,
                created_at: Utc::now(),
            };
            put_json(state.store(), &pool_key(&rec.name), &rec).await?;
            pools.push(rec);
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
        put_json(state.store(), &pool_key(&scratch.name), &scratch).await?;
        pools.push(scratch);
    }

    // Ensure exactly one live default pool exists. If an auto-managed default
    // pool has zero active nodes (e.g. nodes migrated away from `default`),
    // transfer default to the primary controller's site pool. Also heal any
    // duplicate default flags.
    let default_count = pools.iter().filter(|p| p.is_default).count();
    let current_default_idx = pools.iter().position(|p| p.is_default);
    let default_is_empty_auto = current_default_idx.is_some_and(|idx| {
        let p = &pools[idx];
        p.auto_managed
            && p.site != "*"
            && !active_sites.contains(&p.site)
            && pools.iter().any(|q| q.name == primary_site)
    });
    if default_count != 1 || default_is_empty_auto {
        let target_name = if default_count > 1 {
            // Prefer an explicit custom default over auto-managed defaults.
            pools
                .iter()
                .find(|p| p.is_default && !p.auto_managed)
                .or_else(|| pools.iter().find(|p| p.name == primary_site))
                .map_or_else(|| pools[0].name.clone(), |p| p.name.clone())
        } else if pools.iter().any(|p| p.name == primary_site) {
            primary_site
        } else {
            pools[0].name.clone()
        };
        for p in &mut pools {
            let want = p.name == target_name;
            if p.is_default != want {
                p.is_default = want;
                put_json(state.store(), &pool_key(&p.name), p).await?;
            }
        }
    }

    prune_empty_auto_pools(state, &active_sites, &mut pools).await?;

    pools.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(pools)
}

/// Auto-prunes empty, non-default auto-managed site pools (e.g. `default`
/// after all nodes move to explicit sites like `us`/`sgp`) once zero PVCs
/// reference their `StorageClass`, avoiding stale `0 B / 0 nodes` rows.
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
    let active_pvc_classes = match state.kubeconfig().filter(|p| p.exists()) {
        Some(kc_path) => fetch_active_pvc_storage_classes(kc_path).await,
        None => Ok(BTreeSet::new()),
    };
    let Ok(in_use_classes) = active_pvc_classes else {
        return Ok(());
    };
    let mut pruned = BTreeSet::new();
    for (name, sc) in stale_candidates {
        if in_use_classes.contains(&sc) {
            continue;
        }
        state.store().delete(&pool_key(&name)).await?;
        pruned.insert(name.clone());
        if let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) {
            let _ = Command::new(kubectl_bin())
                .env("KUBECONFIG", kc_path)
                .args([
                    "delete",
                    "storageclass",
                    &sc,
                    "--ignore-not-found",
                    "--request-timeout=5s",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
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

async fn fetch_active_pvc_storage_classes(
    kc_path: &Path,
) -> Result<BTreeSet<String>, ()> {
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args(["get", "pvc", "-A", "-o", "json", "--request-timeout=5s"])
        .output()
        .await
        .map_err(|_| ())?;
    if !out.status.success() {
        return Err(());
    }
    let val: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|_| ())?;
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

/// Aggregates honest filesystem capacity for one pool across matching nodes.
#[must_use]
pub fn compute_pool_status(
    pool: &StoragePoolRecord,
    nodes: &[NodeRecord],
    volumes: &[VolumeSummary],
) -> StoragePoolStatus {
    let matched: Vec<&NodeRecord> =
        nodes.iter().filter(|n| pool.matches_node(n)).collect();
    let eligible_nodes = matched.len();
    let ready_nodes = matched
        .iter()
        .filter(|n| n.state == NodeState::Ready)
        .count();
    let effective_replicas = effective_replicas_for_pool(pool, ready_nodes);

    let mut raw_capacity_bytes = 0u64;
    let mut raw_available_bytes = 0u64;
    for node in &matched {
        if let Some(fs) = &node.capabilities.root_fs {
            raw_capacity_bytes =
                raw_capacity_bytes.saturating_add(fs.pool_capacity_bytes());
            raw_available_bytes =
                raw_available_bytes.saturating_add(fs.pool_available_bytes());
        } else {
            let fallback: u64 = node
                .capabilities
                .disks
                .iter()
                .map(|d| d.size_bytes)
                .fold(0u64, u64::saturating_add);
            let reserve = compute_storage_reserve_bytes(fallback);
            let pool_cap = fallback.saturating_sub(reserve);
            raw_capacity_bytes = raw_capacity_bytes.saturating_add(pool_cap);
            raw_available_bytes = raw_available_bytes.saturating_add(pool_cap);
        }
    }
    let div = u64::from(effective_replicas.max(1));
    let raw_used_bytes =
        raw_capacity_bytes.saturating_sub(raw_available_bytes);
    let usable_capacity_bytes = raw_capacity_bytes / div;
    let used_bytes = raw_used_bytes / div;
    let available_bytes = raw_available_bytes / div;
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
#[must_use]
pub fn render_longhorn_helmchart_yaml() -> String {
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
         \x20 version: \"{LONGHORN_CHART_VERSION}\"\n\
         \x20 failurePolicy: reinstall\n\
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
         \x20     deletingConfirmationFlag: true\n\
         \x20   csi:\n\
         \x20     attacherReplicaCount: 1\n\
         \x20     provisionerReplicaCount: 1\n\
         \x20     resizerReplicaCount: 1\n\
         \x20     snapshotterReplicaCount: 1\n\
         \x20   longhornUI:\n\
         \x20     replicas: 1\n"
    )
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
    let locality = if pool.replicas == 1 {
        "strict-local"
    } else {
        "best-effort"
    };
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

/// Full single-flight storage reconciliation loop invoked on startup, periodic
/// timer, node site updates, and pool CRUD mutations.
pub async fn reconcile_cluster_storage(
    state: &AppState,
) -> Result<(), String> {
    let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) else {
        let _ = ensure_auto_storage_pools(state)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    };
    if state.config().storage.distributed_block_engine != "longhorn" {
        let _ = ensure_auto_storage_pools(state)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let _guard = state.lock_storage_reconcile().await;
    let pools = ensure_auto_storage_pools(state)
        .await
        .map_err(|e| e.to_string())?;

    // 1. Ensure the Longhorn HelmChart is applied in kube-system (skip
    //    redundant re-applies once the current chart version has been applied).
    if state.longhorn_chart_applied_version().await.as_deref()
        != Some(LONGHORN_CHART_VERSION)
    {
        let chart_yaml = render_longhorn_helmchart_yaml();
        apply_yaml(kc_path, &chart_yaml).await?;
        state
            .mark_longhorn_chart_applied(LONGHORN_CHART_VERSION)
            .await;
    }

    // 2. Wait until Longhorn manager + CSI driver are ready before switching
    //    default StorageClass away from `local-path` or patching Longhorn CRs.
    let lh_ready = probe_longhorn_ready(Some(kc_path)).await;
    state.set_storage_engine_ready(lh_ready).await;
    if !lh_ready {
        return Ok(());
    }

    let nodes = load_effective_nodes(state)
        .await
        .map_err(|e| e.to_string())?;

    // 3. Reconcile Longhorn node tags (`site-<site>`), default disk tags
    //    (`media-<media>`), and clamped reserves on every active node.
    for node in nodes.iter().filter(|n| n.state != NodeState::Revoked) {
        if let Err(err) = reconcile_longhorn_node(kc_path, node).await {
            warn!(
                node = %node.hostname,
                error = %err,
                "failed reconciling Longhorn node settings"
            );
        }
    }

    // 4. Reconcile each StoragePool 1:1 into its Kubernetes StorageClass FIRST
    //    (using joined members so node reboots do not thrash StorageClasses),
    //    then unmark legacy `local-path` / `longhorn` as default once our
    //    default pool class is confirmed applied.
    let mut default_class_applied = false;
    for pool in &pools {
        let joined = nodes
            .iter()
            .filter(|n| {
                !matches!(n.state, NodeState::Revoked | NodeState::Pending)
                    && pool.matches_node(n)
            })
            .count();
        let ready = nodes
            .iter()
            .filter(|n| n.state == NodeState::Ready && pool.matches_node(n))
            .count();
        let sc_eff = effective_replicas_for_pool(pool, joined);
        reconcile_pool_storage_class(kc_path, pool, sc_eff).await?;
        if pool.is_default {
            default_class_applied = true;
        }
        let promote_eff = effective_replicas_for_pool(pool, ready);
        if pool.replicas >= 2 && promote_eff >= 2 {
            auto_promote_pool_volumes(kc_path, pool, promote_eff).await;
        }
    }
    if default_class_applied && !state.builtin_defaults_unmarked() {
        unmark_builtin_default_classes(kc_path).await;
        state.mark_builtin_defaults_unmarked();
    }
    Ok(())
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
                let want_locality = if pool.replicas == 1 {
                    "strict-local"
                } else {
                    "best-effort"
                };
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

/// Computes a minimal JSON merge patch for `nodes.longhorn.io/<hostname>`,
/// preserving user-defined tags, `allowScheduling` (for cordoned/evicted
/// nodes), and any custom disks outside `LONGHORN_DATA_PATH`.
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

    let want_media_tag = match node.capabilities.root_media_type() {
        Some(DiskMediaType::Nvme) => Some("media-nvme"),
        Some(DiskMediaType::Ssd) => Some("media-ssd"),
        Some(DiskMediaType::Hdd) => Some("media-hdd"),
        None => None,
    };

    if let Some(disks) =
        spec.get("disks").and_then(serde_json::Value::as_object)
    {
        let mut disks_patch = serde_json::Map::new();
        for (disk_key, disk_val) in disks {
            let Some(disk_obj) = disk_val.as_object() else {
                continue;
            };
            if disk_obj.get("path").and_then(serde_json::Value::as_str)
                != Some(LONGHORN_DATA_PATH)
            {
                continue;
            }
            let mut one_disk_patch = serde_json::Map::new();
            if let Some(mut reserve) = desired_reserve.filter(|&r| r > 0) {
                let max_bytes = lh_node
                    .pointer(&format!(
                        "/status/diskStatus/{disk_key}/storageMaximum"
                    ))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                if max_bytes > 1 {
                    reserve = reserve.min(max_bytes.saturating_sub(1));
                }
                if disk_obj
                    .get("storageReserved")
                    .and_then(serde_json::Value::as_u64)
                    != Some(reserve)
                {
                    one_disk_patch.insert(
                        "storageReserved".to_string(),
                        serde_json::json!(reserve),
                    );
                }
            }
            let merged_disk_tags = merge_managed_tag(
                disk_obj.get("tags"),
                "media-",
                want_media_tag,
            );
            if disk_obj.get("tags").and_then(serde_json::Value::as_array)
                != Some(&merged_disk_tags)
            {
                one_disk_patch.insert(
                    "tags".to_string(),
                    serde_json::Value::Array(merged_disk_tags),
                );
            }
            if !one_disk_patch.is_empty() {
                disks_patch.insert(
                    disk_key.clone(),
                    serde_json::Value::Object(one_disk_patch),
                );
            }
        }
        if !disks_patch.is_empty() {
            spec_patch.insert(
                "disks".to_string(),
                serde_json::Value::Object(disks_patch),
            );
        }
    }

    if spec_patch.is_empty() {
        None
    } else {
        Some(serde_json::json!({ "spec": spec_patch }))
    }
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

    let pools = ensure_auto_storage_pools(&state).await?;
    let nodes = load_effective_nodes(&state).await?;
    let all_volumes =
        inspect_k8s_volumes(state.kubeconfig(), &pools, None).await;
    let pool_statuses: Vec<StoragePoolStatus> = pools
        .iter()
        .map(|p| compute_pool_status(p, &nodes, &all_volumes))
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
            let (total, used, avail, reserved, pool_avail) =
                if let Some(fs) = &n.capabilities.root_fs {
                    (
                        fs.total_bytes,
                        fs.used_bytes,
                        fs.available_bytes,
                        fs.reserved_bytes,
                        fs.pool_available_bytes(),
                    )
                } else {
                    let sum: u64 = n
                        .capabilities
                        .disks
                        .iter()
                        .map(|d| d.size_bytes)
                        .fold(0u64, u64::saturating_add);
                    let res = compute_storage_reserve_bytes(sum);
                    (sum, 0, sum, res, sum.saturating_sub(res))
                };
            NodeStorageSummary {
                node_id: n.node_id.clone(),
                hostname: n.hostname.clone(),
                role: n.role,
                state: n.state,
                site: n.site.clone(),
                media: n.capabilities.root_media_type(),
                fs_total_bytes: total,
                fs_used_bytes: used,
                fs_available_bytes: avail,
                reserved_bytes: reserved,
                pool_available_bytes: pool_avail,
                pools: matching_pools,
            }
        })
        .collect();

    let engine = state.config().storage.distributed_block_engine.clone();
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

pub async fn list_storage_pools(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<Vec<StoragePoolStatus>>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let pools = ensure_auto_storage_pools(&state).await?;
    let nodes = load_effective_nodes(&state).await?;
    let volumes = inspect_k8s_volumes(state.kubeconfig(), &pools, None).await;
    Ok(Json(
        pools
            .iter()
            .map(|p| compute_pool_status(p, &nodes, &volumes))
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

    let pools = ensure_auto_storage_pools(&state).await?;
    let pool = pools
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| CtlError::NotFound(format!("storage pool `{name}`")))?;
    let nodes = load_effective_nodes(&state).await?;
    let volumes = inspect_k8s_volumes(state.kubeconfig(), &pools, None).await;
    Ok(Json(compute_pool_status(pool, &nodes, &volumes)))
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
    let rec = {
        let _pool_guard = state.lock_storage_pool().await;
        let _ = ensure_auto_storage_pools_locked(&state).await?;
        if get_json::<StoragePoolRecord>(state.store(), &pool_key(&req.name))
            .await?
            .is_some()
        {
            return Err(CtlError::Conflict(format!(
                "storage pool `{}` already exists",
                req.name
            )));
        }
        if req.set_default {
            clear_default_flag(&state).await?;
        }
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
        rec
    };

    let (k8s_applied, k8s_error) =
        match reconcile_cluster_storage(&state).await {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        };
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

    let rec = {
        let _pool_guard = state.lock_storage_pool().await;
        let _ = ensure_auto_storage_pools_locked(&state).await?;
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
        if req.set_default == Some(true) {
            clear_default_flag(&state).await?;
            rec.is_default = true;
        }
        rec.auto_managed = false;
        put_json(state.store(), &pool_key(&rec.name), &rec).await?;
        rec
    };

    let (k8s_applied, k8s_error) =
        match reconcile_cluster_storage(&state).await {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        };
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

    let rec = {
        let _pool_guard = state.lock_storage_pool().await;
        let _ = ensure_auto_storage_pools_locked(&state).await?;
        let mut rec: StoragePoolRecord =
            get_json(state.store(), &pool_key(&name))
                .await?
                .ok_or_else(|| {
                    CtlError::NotFound(format!("storage pool `{name}`"))
                })?;
        clear_default_flag(&state).await?;
        rec.is_default = true;
        put_json(state.store(), &pool_key(&rec.name), &rec).await?;
        rec
    };

    let (k8s_applied, k8s_error) =
        match reconcile_cluster_storage(&state).await {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err)),
        };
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

    // Acquire reconcile lock outer, pool lock inner so an in-flight background
    // reconcile can never resurrect a deleted StorageClass.
    let _reconcile_guard = state.lock_storage_reconcile().await;
    let sc_name = {
        let _pool_guard = state.lock_storage_pool().await;
        let pools = ensure_auto_storage_pools_locked(&state).await?;
        let rec: StoragePoolRecord = get_json(state.store(), &pool_key(&name))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!("storage pool `{name}`"))
            })?;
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
        let vols = inspect_k8s_volumes(state.kubeconfig(), &pools, None).await;
        let in_use = vols.iter().filter(|v| v.storage_class == sc).count();
        if in_use > 0 {
            return Err(CtlError::Conflict(format!(
                "cannot delete storage pool `{name}`: {in_use} PVC(s) still \
                 reference StorageClass `{sc}`"
            )));
        }
        state.store().delete(&pool_key(&name)).await?;
        sc
    };

    let (k8s_applied, k8s_error) = if let Some(kc_path) =
        state.kubeconfig().filter(|p| p.exists())
    {
        match Command::new(kubectl_bin())
            .env("KUBECONFIG", kc_path)
            .args([
                "delete",
                "storageclass",
                &sc_name,
                "--ignore-not-found",
                "--request-timeout=5s",
            ])
            .output()
            .await
        {
            Ok(out) if out.status.success() => (true, None),
            Ok(out) => (
                false,
                Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
            ),
            Err(err) => (false, Some(err.to_string())),
        }
    } else {
        (true, None)
    };

    Ok(Json(serde_json::json!({
        "deleted": name,
        "storage_class": sc_name,
        "k8s_applied": k8s_applied,
        "k8s_error": k8s_error,
    })))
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

    // Sync Kubernetes `ucloud.io/site` label immediately (bypassing heartbeat
    // retry backoff) and reconcile Longhorn pool topology.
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
    if let Err(err) = reconcile_cluster_storage(&state).await {
        warn!(
            node = %merged.hostname,
            site = %merged.site,
            error = %err,
            "storage reconciliation after node set-site failed; background \
             reconciler will retry"
        );
    }

    Ok(Json(merged))
}

async fn clear_default_flag(state: &AppState) -> Result<(), CtlError> {
    let pools: Vec<StoragePoolRecord> =
        list_json(state.store(), STORAGE_POOL_PREFIX).await?;
    for mut p in pools {
        if p.is_default {
            p.is_default = false;
            put_json(state.store(), &pool_key(&p.name), &p).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(ln_yaml.contains("dataLocality: \"strict-local\""));
        assert!(ln_yaml.contains("diskSelector: \"media-nvme\""));
        assert!(!ln_yaml.contains("allowedTopologies:"));

        let chart = render_longhorn_helmchart_yaml();
        assert!(chart.contains("kind: HelmChart"));
        assert!(chart.contains(LONGHORN_CHART_VERSION));
        assert!(chart.contains("defaultDataPath: /var/lib/ucloud/storage"));
        assert!(chart.contains("defaultClass: false"));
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

        // When root_fs is None (N-1 node), storageReserved is left untouched.
        node.capabilities.root_fs = None;
        let patch_n1 =
            build_longhorn_node_patch(&lh, &node, None).expect("tags patch");
        assert!(patch_n1
            .pointer("/spec/disks/default-disk/storageReserved")
            .is_none());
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
