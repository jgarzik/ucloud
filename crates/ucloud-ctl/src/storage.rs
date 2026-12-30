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
use crate::server::{authenticate_caller, PeerClientCert};
use crate::state::AppState;
use crate::store::{get_json, list_json, put_json};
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
/// exist in `ucloud-etcd`, and guarantees a valid default pool is selected.
pub async fn ensure_auto_storage_pools(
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

    // Ensure a live default pool exists. If an auto-managed default pool now
    // has zero active nodes (e.g. nodes migrated from `default` to `us`/`sgp`),
    // automatically transfer default to the primary controller's site pool.
    let current_default_idx = pools.iter().position(|p| p.is_default);
    let default_is_empty_auto = current_default_idx.is_some_and(|idx| {
        let p = &pools[idx];
        p.auto_managed
            && p.site != "*"
            && !active_sites.contains(&p.site)
            && pools.iter().any(|q| q.name == primary_site)
    });
    if current_default_idx.is_none() || default_is_empty_auto {
        let target_name = if pools.iter().any(|p| p.name == primary_site) {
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

    pools.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(pools)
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
    let mut used_bytes = 0u64;
    let mut available_bytes = 0u64;
    for node in &matched {
        if let Some(fs) = &node.capabilities.root_fs {
            raw_capacity_bytes =
                raw_capacity_bytes.saturating_add(fs.pool_capacity_bytes());
            used_bytes = used_bytes.saturating_add(fs.used_bytes);
            available_bytes =
                available_bytes.saturating_add(fs.pool_available_bytes());
        } else {
            let fallback: u64 =
                node.capabilities.disks.iter().map(|d| d.size_bytes).sum();
            let reserve = compute_storage_reserve_bytes(fallback);
            raw_capacity_bytes = raw_capacity_bytes
                .saturating_add(fallback.saturating_sub(reserve));
        }
    }
    let div = u64::from(effective_replicas.max(1));
    let usable_capacity_bytes = raw_capacity_bytes / div;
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
        let _ = writeln!(params, "  nodeSelector: \"site:{}\"", pool.site);
    }
    if let Some(tag) = pool.media.longhorn_disk_tag() {
        let _ = writeln!(params, "  diskSelector: \"{tag}\"");
    }
    let topo = if pool.site == "*" {
        String::new()
    } else {
        format!(
            "allowedTopologies:\n\
             \x20 - matchLabelExpressions:\n\
             \x20     - key: ucloud.io/site\n\
             \x20       values:\n\
             \x20         - \"{}\"\n",
            pool.site
        )
    };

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
         {params}\
         {topo}",
        pool.name
    )
}

/// Probes whether Longhorn's CSI driver and node CRDs are ready in k3s.
pub async fn probe_longhorn_ready(kubeconfig: Option<&Path>) -> bool {
    let Some(kc_path) = kubeconfig.filter(|p| p.exists()) else {
        return false;
    };
    let out = Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "-n",
            LONGHORN_NAMESPACE,
            "get",
            "daemonset",
            "longhorn-manager",
            "-o",
            "jsonpath={.status.numberReady}",
            "--request-timeout=3s",
        ])
        .output()
        .await;
    let Ok(out) = out else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let mgr_ready = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .unwrap_or(0)
        >= 1;
    if !mgr_ready {
        return false;
    }
    Command::new(kubectl_bin())
        .env("KUBECONFIG", kc_path)
        .args([
            "get",
            "csidriver",
            "driver.longhorn.io",
            "--request-timeout=3s",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// Full single-flight storage reconciliation loop invoked on startup, periodic
/// timer, node site updates, and pool CRUD mutations.
pub async fn reconcile_cluster_storage(
    state: &AppState,
) -> Result<(), String> {
    let pools = ensure_auto_storage_pools(state)
        .await
        .map_err(|e| e.to_string())?;
    let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) else {
        return Ok(());
    };
    if state.config().storage.distributed_block_engine != "longhorn" {
        return Ok(());
    }
    let _guard = state.lock_storage_reconcile().await;

    // 1. Ensure the Longhorn HelmChart is applied in kube-system.
    let chart_yaml = render_longhorn_helmchart_yaml();
    apply_yaml(kc_path, &chart_yaml).await?;

    // 2. Wait until Longhorn manager + CSI driver are ready before switching
    //    default StorageClass away from `local-path` or patching Longhorn CRs.
    if !probe_longhorn_ready(Some(kc_path)).await {
        return Ok(());
    }

    let nodes = state.load_merged_nodes().await.map_err(|e| e.to_string())?;

    // 3. Reconcile Longhorn node tags (`site:<site>`), disk tags
    //    (`media:<media>`), and clamped reserves on every active node.
    for node in nodes.iter().filter(|n| n.state != NodeState::Revoked) {
        if let Err(err) = reconcile_longhorn_node(kc_path, node).await {
            warn!(
                node = %node.hostname,
                error = %err,
                "failed reconciling Longhorn node settings"
            );
        }
    }

    // 4. Reconcile each StoragePool 1:1 into its Kubernetes StorageClass and
    //    unmark legacy `local-path` / `longhorn` classes as default.
    unmark_builtin_default_classes(kc_path).await;
    for pool in &pools {
        let ready = nodes
            .iter()
            .filter(|n| n.state == NodeState::Ready && pool.matches_node(n))
            .count();
        let eff = effective_replicas_for_pool(pool, ready);
        reconcile_pool_storage_class(kc_path, pool, eff).await?;
        if pool.replicas >= 2 && eff >= 2 {
            auto_promote_pool_volumes(kc_path, pool, eff).await;
        }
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
                let cur_disk = val
                    .pointer("/parameters/diskSelector")
                    .and_then(serde_json::Value::as_str);
                let want_disk = pool.media.longhorn_disk_tag();
                let cur_node = val
                    .pointer("/parameters/nodeSelector")
                    .and_then(serde_json::Value::as_str);
                let want_node =
                    (pool.site != "*").then(|| format!("site:{}", pool.site));
                let cur_def = val
                    .pointer("/metadata/annotations/storageclass.kubernetes.io~1is-default-class")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("false");
                let want_def = if pool.is_default { "true" } else { "false" };

                if cur_replicas == want_replicas
                    && cur_disk == want_disk
                    && cur_node == want_node.as_deref()
                    && cur_def == want_def
                {
                    return Ok(());
                }
                if cur_replicas != want_replicas
                    || cur_disk != want_disk
                    || cur_node != want_node.as_deref()
                {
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

fn update_longhorn_node_spec(
    spec: &mut serde_json::Map<String, serde_json::Value>,
    node: &NodeRecord,
    desired_reserve: u64,
) -> bool {
    let desired_node_tags =
        vec![serde_json::json!(format!("site:{}", node.site))];
    let desired_disk_tags: Vec<serde_json::Value> =
        match node.capabilities.root_media_type() {
            Some(DiskMediaType::Nvme) => vec![serde_json::json!("media:nvme")],
            Some(DiskMediaType::Ssd) => vec![serde_json::json!("media:ssd")],
            Some(DiskMediaType::Hdd) => vec![serde_json::json!("media:hdd")],
            None => Vec::new(),
        };

    let mut changed = false;
    if spec
        .get("allowScheduling")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        spec.insert("allowScheduling".to_string(), serde_json::json!(true));
        changed = true;
    }
    if spec.get("tags").and_then(serde_json::Value::as_array)
        != Some(&desired_node_tags)
    {
        spec.insert(
            "tags".to_string(),
            serde_json::Value::Array(desired_node_tags),
        );
        changed = true;
    }
    if let Some(disks) = spec
        .get_mut("disks")
        .and_then(serde_json::Value::as_object_mut)
    {
        for disk_val in disks.values_mut() {
            let Some(disk_obj) = disk_val.as_object_mut() else {
                continue;
            };
            if disk_obj
                .get("allowScheduling")
                .and_then(serde_json::Value::as_bool)
                != Some(true)
            {
                disk_obj.insert(
                    "allowScheduling".to_string(),
                    serde_json::json!(true),
                );
                changed = true;
            }
            if desired_reserve > 0
                && disk_obj
                    .get("storageReserved")
                    .and_then(serde_json::Value::as_u64)
                    != Some(desired_reserve)
            {
                disk_obj.insert(
                    "storageReserved".to_string(),
                    serde_json::json!(desired_reserve),
                );
                changed = true;
            }
            if disk_obj.get("tags").and_then(serde_json::Value::as_array)
                != Some(&desired_disk_tags)
            {
                disk_obj.insert(
                    "tags".to_string(),
                    serde_json::Value::Array(desired_disk_tags.clone()),
                );
                changed = true;
            }
        }
    }
    changed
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
    let mut lh_node: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    let desired_reserve = node.capabilities.root_fs.as_ref().map_or_else(
        || {
            let sum: u64 =
                node.capabilities.disks.iter().map(|d| d.size_bytes).sum();
            compute_storage_reserve_bytes(sum)
        },
        |fs| fs.reserved_bytes,
    );
    let Some(spec) = lh_node
        .get_mut("spec")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Ok(());
    };
    if !update_longhorn_node_spec(spec, node, desired_reserve) {
        return Ok(());
    }

    let patch_body = serde_json::json!({ "spec": spec }).to_string();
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
        reserved_bytes = desired_reserve,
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
            let patch = format!(
                "{{\"spec\":{{\"numberOfReplicas\":{target_replicas}}}}}"
            );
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
            if let Ok(r) = res {
                if r.status.success() {
                    info!(
                        volume = name,
                        pool = %pool.name,
                        from = cur,
                        to = target_replicas,
                        "auto-promoted Longhorn volume replicas after pool expansion"
                    );
                }
            }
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
        let robustness = vol
            .pointer("/status/robustness")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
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
    let nodes = state.load_merged_nodes().await?;
    let ns_filter = if caller.role >= Role::Operator
        || caller.elevation_lease_id.is_some()
    {
        None
    } else {
        Some(format!("u-{}", caller.username))
    };
    let volumes =
        inspect_k8s_volumes(state.kubeconfig(), &pools, ns_filter.as_deref())
            .await;

    let pool_statuses: Vec<StoragePoolStatus> = pools
        .iter()
        .map(|p| compute_pool_status(p, &nodes, &volumes))
        .collect();

    let node_summaries: Vec<NodeStorageSummary> = nodes
        .iter()
        .filter(|n| n.state != NodeState::Revoked)
        .map(|n| {
            let matching_pools: Vec<String> = pools
                .iter()
                .filter(|p| p.matches_node(n))
                .map(|p| p.name.clone())
                .collect();
            let (total, used, avail, reserved, pool_avail) = if let Some(fs) =
                &n.capabilities.root_fs
            {
                (
                    fs.total_bytes,
                    fs.used_bytes,
                    fs.available_bytes,
                    fs.reserved_bytes,
                    fs.pool_available_bytes(),
                )
            } else {
                let sum: u64 =
                    n.capabilities.disks.iter().map(|d| d.size_bytes).sum();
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
        probe_longhorn_ready(state.kubeconfig()).await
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
    let nodes = state.load_merged_nodes().await?;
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
    let nodes = state.load_merged_nodes().await?;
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
    let _ = ensure_auto_storage_pools(&state).await?;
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

    let _ = ensure_auto_storage_pools(&state).await?;
    let mut rec: StoragePoolRecord = get_json(state.store(), &pool_key(&name))
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("storage pool `{name}`")))?;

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
                "site-agnostic pools (`site = \"*\"`) must use `replicas = 1`"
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

    let _ = ensure_auto_storage_pools(&state).await?;
    let mut rec: StoragePoolRecord = get_json(state.store(), &pool_key(&name))
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("storage pool `{name}`")))?;
    clear_default_flag(&state).await?;
    rec.is_default = true;
    put_json(state.store(), &pool_key(&rec.name), &rec).await?;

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

    let _ = ensure_auto_storage_pools(&state).await?;
    let rec: StoragePoolRecord = get_json(state.store(), &pool_key(&name))
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("storage pool `{name}`")))?;
    if rec.is_default {
        return Err(CtlError::BadRequest(format!(
            "cannot delete default storage pool `{name}`; set another pool as \
             default first (`clu sudo clu storage pool set-default <pool>`)"
        )));
    }
    if rec.name == SCRATCH_POOL_NAME {
        return Err(CtlError::BadRequest(
            "cannot delete built-in `scratch` pool".to_string(),
        ));
    }

    let sc_name = rec.storage_class_name();
    state.store().delete(&pool_key(&name)).await?;

    if let Some(kc_path) = state.kubeconfig().filter(|p| p.exists()) {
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

    Ok(Json(serde_json::json!({
        "deleted": name,
        "storage_class": sc_name,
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
    let mut node: NodeRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::BadRequest(format!(
            "cannot update site of revoked node `{}`",
            node.hostname
        )));
    }
    node.site = req.site;
    put_json(state.store(), &key, &node).await?;

    // Sync Kubernetes `ucloud.io/site` label and Longhorn pool topology.
    let merged = state
        .load_merged_nodes()
        .await?
        .into_iter()
        .find(|n| n.node_id == node_id)
        .unwrap_or_else(|| node.clone());
    state
        .maybe_reconcile_node_labels(
            &merged.node_id,
            &merged.hostname,
            &merged.site,
            &merged.capabilities,
        )
        .await;
    let _ = reconcile_cluster_storage(&state).await;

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
        assert!(yaml.contains("nodeSelector: \"site:us\""));
        assert!(!yaml.contains("diskSelector:"));
        assert!(yaml.contains("key: ucloud.io/site"));
        assert!(yaml.contains("- \"us\""));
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
        assert!(fast_yaml.contains("diskSelector: \"media:nvme\""));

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

        let chart = render_longhorn_helmchart_yaml();
        assert!(chart.contains("kind: HelmChart"));
        assert!(chart.contains(LONGHORN_CHART_VERSION));
        assert!(chart.contains("defaultDataPath: /var/lib/ucloud/storage"));
        assert!(chart.contains("defaultClass: false"));
    }
}
