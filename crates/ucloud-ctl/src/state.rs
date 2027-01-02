use std::collections::{BTreeMap, HashSet};
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use ucloud_bundle::BootstrapBundle;
use ucloud_core::{
    compute_auto_user_quotas, ClusterConfig, ClusterId, ClusterSshPolicy,
    NodeCapabilities, NodeId, NodeRecord, NodeRole, NodeState,
    NodeStatusRecord, OrgId, PolicyConstraints, PrincipalKind,
    PrincipalRecord, Role, UserQuotaDefaults, WgDeviceRecord,
};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::{
    cert_needs_renewal, issue_infra_cert, parse_cert_info, CaMaterial,
    InfraCertRequest, IssuedCertBundle,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::absence::without_lost;
use crate::store::{
    compare_and_put_json, create_json_if_absent, get_json, get_json_with_rev,
    list_json, put_json, StateStore,
};
use crate::CtlError;

/// Runtime CA and controller key material loaded from disk by `ucloud-ctl`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ControllerKeys {
    pub identity_ca: CaMaterial,
    pub infra_ca: CaMaterial,
    pub controller_cert: IssuedCertBundle,
    pub root_ca_cert_pem: String,
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<AppStateInner>,
}

/// ACME External Account Binding (RFC 8555) secret stored in `ucloud-etcd`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AcmeEabCredentials {
    pub kid: String,
    pub hmac_key_b64url: String,
}

struct AppStateInner {
    started_at: DateTime<Utc>,
    store: Arc<dyn StateStore>,
    identity_ca: CaMaterial,
    infra_ca: CaMaterial,
    root_ca_cert_pem: String,
    controller_cert: RwLock<IssuedCertBundle>,
    keys_path: RwLock<Option<PathBuf>>,
    config: ClusterConfig,
    org_id: OrgId,
    cluster0_id: ClusterId,
    node0_wg_ip: Ipv4Addr,
    local_node_id: Option<NodeId>,
    local_wg_ip: Ipv4Addr,
    kubeconfig: Option<PathBuf>,
    maintenance_guard: tokio::sync::Mutex<()>,
    active_drains: tokio::sync::Mutex<HashSet<NodeId>>,
    elevation_locks:
        tokio::sync::Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    synced_node_labels: tokio::sync::Mutex<BTreeMap<NodeId, Vec<String>>>,
    label_sync_in_flight: tokio::sync::Mutex<HashSet<NodeId>>,
    label_sync_backoff_until:
        tokio::sync::Mutex<BTreeMap<NodeId, std::time::Instant>>,
    quota_reconcile_lock: tokio::sync::Mutex<()>,
    storage_reconcile_lock: tokio::sync::Mutex<()>,
    storage_pool_lock: tokio::sync::Mutex<()>,
    longhorn_chart_applied_version: tokio::sync::Mutex<Option<String>>,
    cert_manager_reconciled_version: tokio::sync::Mutex<Option<String>>,
    builtin_defaults_unmarked: std::sync::atomic::AtomicBool,
    storage_engine_ready_cache:
        tokio::sync::Mutex<Option<(std::time::Instant, bool)>>,
    dirty_quota_users: tokio::sync::Mutex<HashSet<String>>,
    synced_default_quota: tokio::sync::Mutex<Option<UserQuotaDefaults>>,
}

impl AppState {
    pub async fn seed_from_bundle(
        store: Arc<dyn StateStore>,
        bundle: &BootstrapBundle,
        kubeconfig: Option<PathBuf>,
    ) -> Result<Self, CtlError> {
        let org_id = bundle.manifest.authoritative.org_id.clone();
        let cluster0_id = bundle.manifest.authoritative.cluster0_id.clone();

        if get_json::<GlobalManifest>(store.as_ref(), "/ucloud/manifest")
            .await?
            .is_none()
        {
            seed_initial_store(store.as_ref(), bundle, &cluster0_id).await?;
        }

        Ok(Self {
            inner: Arc::new(AppStateInner {
                started_at: Utc::now(),
                store,
                identity_ca: bundle.identity_ca.clone(),
                infra_ca: bundle.infra_ca.clone(),
                root_ca_cert_pem: bundle
                    .manifest
                    .authoritative
                    .root_ca_cert_pem
                    .clone(),
                controller_cert: RwLock::new(bundle.controller_cert.clone()),
                keys_path: RwLock::new(None),
                config: bundle.config.clone(),
                org_id,
                cluster0_id,
                node0_wg_ip: bundle.node0_wg_ip,
                local_node_id: Some(bundle.node0_id.clone()),
                local_wg_ip: bundle.node0_wg_ip,
                kubeconfig,
                maintenance_guard: tokio::sync::Mutex::new(()),
                active_drains: tokio::sync::Mutex::new(HashSet::new()),
                elevation_locks: tokio::sync::Mutex::new(BTreeMap::new()),
                synced_node_labels: tokio::sync::Mutex::new(BTreeMap::new()),
                label_sync_in_flight: tokio::sync::Mutex::new(HashSet::new()),
                label_sync_backoff_until: tokio::sync::Mutex::new(
                    BTreeMap::new(),
                ),
                quota_reconcile_lock: tokio::sync::Mutex::new(()),
                storage_reconcile_lock: tokio::sync::Mutex::new(()),
                storage_pool_lock: tokio::sync::Mutex::new(()),
                longhorn_chart_applied_version: tokio::sync::Mutex::new(None),
                cert_manager_reconciled_version: tokio::sync::Mutex::new(None),
                builtin_defaults_unmarked: std::sync::atomic::AtomicBool::new(
                    false,
                ),
                storage_engine_ready_cache: tokio::sync::Mutex::new(None),
                dirty_quota_users: tokio::sync::Mutex::new(HashSet::new()),
                synced_default_quota: tokio::sync::Mutex::new(None),
            }),
        })
    }

    pub async fn load_existing(
        store: Arc<dyn StateStore>,
        keys: ControllerKeys,
        kubeconfig: Option<PathBuf>,
    ) -> Result<Self, CtlError> {
        let config: ClusterConfig = get_json(store.as_ref(), "/ucloud/config")
            .await?
            .ok_or_else(|| {
                CtlError::Storage(
                    "missing /ucloud/config in ucloud-etcd".into(),
                )
            })?;
        let manifest: GlobalManifest =
            get_json(store.as_ref(), "/ucloud/manifest")
                .await?
                .ok_or_else(|| {
                    CtlError::Storage(
                        "missing /ucloud/manifest in ucloud-etcd".into(),
                    )
                })?;
        let node0_wg_ip = config.node0_wireguard_ip()?;
        let org_id = manifest.authoritative.org_id;
        let local_node_id = resolve_local_controller_id(
            &org_id,
            &keys.controller_cert.cert_pem,
        );
        let local_wg_ip = match &local_node_id {
            Some(id) => get_json::<NodeRecord>(
                store.as_ref(),
                &format!("/ucloud/nodes/{id}"),
            )
            .await?
            .map_or(node0_wg_ip, |n| n.wireguard_ip),
            None => node0_wg_ip,
        };

        Ok(Self {
            inner: Arc::new(AppStateInner {
                started_at: Utc::now(),
                store,
                identity_ca: keys.identity_ca.clone(),
                infra_ca: keys.infra_ca.clone(),
                root_ca_cert_pem: keys.root_ca_cert_pem.clone(),
                controller_cert: RwLock::new(keys.controller_cert.clone()),
                keys_path: RwLock::new(None),
                config,
                org_id,
                cluster0_id: manifest.authoritative.cluster0_id,
                node0_wg_ip,
                local_node_id,
                local_wg_ip,
                kubeconfig,
                maintenance_guard: tokio::sync::Mutex::new(()),
                active_drains: tokio::sync::Mutex::new(HashSet::new()),
                elevation_locks: tokio::sync::Mutex::new(BTreeMap::new()),
                synced_node_labels: tokio::sync::Mutex::new(BTreeMap::new()),
                label_sync_in_flight: tokio::sync::Mutex::new(HashSet::new()),
                label_sync_backoff_until: tokio::sync::Mutex::new(
                    BTreeMap::new(),
                ),
                quota_reconcile_lock: tokio::sync::Mutex::new(()),
                storage_reconcile_lock: tokio::sync::Mutex::new(()),
                storage_pool_lock: tokio::sync::Mutex::new(()),
                longhorn_chart_applied_version: tokio::sync::Mutex::new(None),
                cert_manager_reconciled_version: tokio::sync::Mutex::new(None),
                builtin_defaults_unmarked: std::sync::atomic::AtomicBool::new(
                    false,
                ),
                storage_engine_ready_cache: tokio::sync::Mutex::new(None),
                dirty_quota_users: tokio::sync::Mutex::new(HashSet::new()),
                synced_default_quota: tokio::sync::Mutex::new(None),
            }),
        })
    }

    pub fn store(&self) -> &dyn StateStore {
        self.inner.store.as_ref()
    }

    pub fn config(&self) -> &ClusterConfig {
        &self.inner.config
    }

    pub fn org_id(&self) -> &OrgId {
        &self.inner.org_id
    }

    pub fn cluster0_id(&self) -> &ClusterId {
        &self.inner.cluster0_id
    }

    pub fn node0_wg_ip(&self) -> Ipv4Addr {
        self.inner.node0_wg_ip
    }

    /// When this controller process started listening for heartbeats.
    pub fn started_at(&self) -> DateTime<Utc> {
        self.inner.started_at
    }

    pub fn local_node_id(&self) -> Option<&NodeId> {
        self.inner.local_node_id.as_ref()
    }

    pub fn local_wg_ip(&self) -> Ipv4Addr {
        self.inner.local_wg_ip
    }

    /// Returns a per-username async mutex serializing step-up verification
    /// attempts so concurrent guesses cannot race past brute-force lockout.
    pub async fn elevation_user_lock(
        &self,
        username: &str,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.inner.elevation_locks.lock().await;
        Arc::clone(
            guard
                .entry(username.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Computes the active cluster default user quota (auto-scaled from
    /// non-revoked nodes when `user_quotas.mode == Auto`, or static when
    /// `Fixed`).
    pub async fn effective_default_user_quota(
        &self,
    ) -> Result<UserQuotaDefaults, CtlError> {
        let nodes =
            without_lost(self, self.load_merged_nodes().await?).await?;
        Ok(compute_auto_user_quotas(&nodes, &self.config().user_quotas))
    }

    /// Returns `(effective_quota, is_override, cluster_default)` for a
    /// principal.
    pub async fn effective_quota_for_principal(
        &self,
        principal: &PrincipalRecord,
    ) -> Result<(UserQuotaDefaults, bool, UserQuotaDefaults), CtlError> {
        let cluster_default = self.effective_default_user_quota().await?;
        if let Some(override_q) = &principal.quota_override {
            Ok((override_q.clone(), true, cluster_default))
        } else {
            Ok((cluster_default.clone(), false, cluster_default))
        }
    }

    /// Serializes user quota writes, user revocations, and background quota
    /// reconciliation so stale snapshots can never clobber a newly set cap.
    pub async fn lock_quota_reconcile(
        &self,
    ) -> tokio::sync::MutexGuard<'_, ()> {
        self.inner.quota_reconcile_lock.lock().await
    }

    /// Serializes storage pool / Longhorn Kubernetes reconciliation.
    pub async fn lock_storage_reconcile(
        &self,
    ) -> tokio::sync::MutexGuard<'_, ()> {
        self.inner.storage_reconcile_lock.lock().await
    }

    /// Serializes storage pool etcd read-modify-write mutations (inner lock;
    /// never held while acquiring `storage_reconcile_lock`).
    pub async fn lock_storage_pool(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.inner.storage_pool_lock.lock().await
    }

    pub async fn longhorn_chart_applied_version(&self) -> Option<String> {
        self.inner
            .longhorn_chart_applied_version
            .lock()
            .await
            .clone()
    }

    pub async fn mark_longhorn_chart_applied(&self, version: &str) {
        *self.inner.longhorn_chart_applied_version.lock().await =
            Some(version.to_string());
    }

    pub async fn cert_manager_reconciled_version(&self) -> Option<String> {
        self.inner
            .cert_manager_reconciled_version
            .lock()
            .await
            .clone()
    }

    pub async fn mark_cert_manager_reconciled(&self, version: &str) {
        *self.inner.cert_manager_reconciled_version.lock().await =
            Some(version.to_string());
    }

    #[must_use]
    pub fn builtin_defaults_unmarked(&self) -> bool {
        self.inner
            .builtin_defaults_unmarked
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn mark_builtin_defaults_unmarked(&self) {
        self.inner
            .builtin_defaults_unmarked
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub async fn cached_storage_engine_ready(
        &self,
        ttl: std::time::Duration,
    ) -> Option<bool> {
        let guard = self.inner.storage_engine_ready_cache.lock().await;
        guard
            .as_ref()
            .filter(|(at, _)| at.elapsed() < ttl)
            .map(|(_, ready)| *ready)
    }

    pub async fn set_storage_engine_ready(&self, ready: bool) {
        *self.inner.storage_engine_ready_cache.lock().await =
            Some((std::time::Instant::now(), ready));
    }

    /// Clears any heartbeat label-sync backoff for `node_id` so explicit admin
    /// updates (e.g. `node set-site`) reconcile immediately.
    pub async fn clear_node_label_backoff(&self, node_id: &NodeId) {
        self.inner
            .label_sync_backoff_until
            .lock()
            .await
            .remove(node_id);
    }

    /// Marks a user whose Kubernetes quota reconcile failed so the background
    /// reconciler retries them on subsequent heartbeats.
    pub async fn mark_quota_user_dirty(&self, username: &str) {
        self.inner
            .dirty_quota_users
            .lock()
            .await
            .insert(username.to_string());
    }

    /// Clears a user from the dirty-quota retry set after successful apply.
    pub async fn clear_quota_user_dirty(&self, username: &str) {
        self.inner.dirty_quota_users.lock().await.remove(username);
    }

    /// Reconciles `ucloud.io/*` hardware capability labels on a Kubernetes
    /// node only when the rendered label set has changed since the last
    /// successful sync, bounded to at most one in-flight `kubectl label` call
    /// per node with retry backoff on failure.
    pub async fn maybe_reconcile_node_labels(
        &self,
        node_id: &NodeId,
        hostname: &str,
        site: &str,
        caps: &NodeCapabilities,
    ) {
        const LABEL_RETRY_BACKOFF: std::time::Duration =
            std::time::Duration::from_secs(30);
        if self.kubeconfig().is_none() || caps.cpu_cores == 0 {
            return;
        }
        let desired = crate::k8s::render_node_capability_labels(site, caps);
        {
            let guard = self.inner.synced_node_labels.lock().await;
            if guard.get(node_id) == Some(&desired) {
                return;
            }
        }
        {
            let now = std::time::Instant::now();
            let backoff = self.inner.label_sync_backoff_until.lock().await;
            if backoff.get(node_id).is_some_and(|until| *until > now) {
                return;
            }
        }
        {
            let mut in_flight = self.inner.label_sync_in_flight.lock().await;
            if !in_flight.insert(node_id.clone()) {
                return;
            }
        }
        let ok = crate::k8s::reconcile_node_labels(
            self.kubeconfig(),
            hostname,
            site,
            caps,
        )
        .await;
        self.inner.label_sync_in_flight.lock().await.remove(node_id);
        if ok {
            self.inner
                .synced_node_labels
                .lock()
                .await
                .insert(node_id.clone(), desired);
            self.inner
                .label_sync_backoff_until
                .lock()
                .await
                .remove(node_id);
        } else {
            self.inner.label_sync_backoff_until.lock().await.insert(
                node_id.clone(),
                std::time::Instant::now() + LABEL_RETRY_BACKOFF,
            );
        }
    }

    /// Single-flight background quota reconciler: retries any overridden users
    /// whose prior `kubectl apply` failed and updates non-override users when
    /// the cluster default changes. Re-reads each principal fresh from etcd
    /// inside `quota_reconcile_lock` so concurrent `set_user_quota` calls are
    /// never clobbered, and marks the default synced ONLY when every user
    /// succeeded.
    pub async fn maybe_reconcile_default_user_quotas(&self) {
        if self.kubeconfig().is_none() {
            return;
        }
        let Ok(_guard) = self.inner.quota_reconcile_lock.try_lock() else {
            return;
        };
        let Ok(next_default) = self.effective_default_user_quota().await
        else {
            return;
        };
        let default_changed =
            self.inner.synced_default_quota.lock().await.as_ref()
                != Some(&next_default);
        let dirty_snapshot: Vec<String> = self
            .inner
            .dirty_quota_users
            .lock()
            .await
            .iter()
            .cloned()
            .collect();
        if !default_changed && dirty_snapshot.is_empty() {
            return;
        }

        let target_usernames: Vec<String> = if default_changed {
            let Ok(principals) = list_json::<PrincipalRecord>(
                self.store(),
                "/ucloud/principals/",
            )
            .await
            else {
                return;
            };
            principals.into_iter().map(|p| p.username).collect()
        } else {
            dirty_snapshot
        };

        let mut all_default_ok = true;
        for username in target_usernames {
            let key = format!("/ucloud/principals/{username}");
            let Ok(Some(fresh)) =
                get_json::<PrincipalRecord>(self.store(), &key).await
            else {
                self.clear_quota_user_dirty(&username).await;
                continue;
            };
            if fresh.revoked {
                self.clear_quota_user_dirty(&username).await;
                continue;
            }
            let is_dirty = self
                .inner
                .dirty_quota_users
                .lock()
                .await
                .contains(&username);
            if !default_changed && !is_dirty {
                continue;
            }
            if fresh.quota_override.is_some() && !is_dirty {
                continue;
            }
            let effective =
                fresh.quota_override.as_ref().unwrap_or(&next_default);
            match crate::k8s::reconcile_user_namespace(
                self.kubeconfig(),
                &fresh,
                effective,
            )
            .await
            {
                Ok(()) => self.clear_quota_user_dirty(&username).await,
                Err(_) => {
                    if fresh.quota_override.is_some() {
                        self.mark_quota_user_dirty(&username).await;
                    } else {
                        all_default_ok = false;
                    }
                }
            }
        }
        if default_changed && all_default_ok {
            *self.inner.synced_default_quota.lock().await = Some(next_default);
        }
    }

    pub fn set_keys_path(&self, path: PathBuf) {
        if let Ok(mut guard) = self.inner.keys_path.write() {
            *guard = Some(path);
        }
    }

    /// Directory on disk storing content-addressed staged upgrade artifacts
    /// (`<state_dir>/upgrades`, or an org-scoped temp dir in memory-only tests).
    pub fn upgrade_artifacts_dir(&self) -> PathBuf {
        if let Ok(guard) = self.inner.keys_path.read() {
            if let Some(parent) =
                guard.as_deref().and_then(std::path::Path::parent)
            {
                return parent.join("upgrades");
            }
        }
        std::env::temp_dir()
            .join(format!("ucloud-ctl-upgrades-{}", self.org_id()))
    }

    /// Directory on disk storing verified pull-through Cluster Distribution
    /// artifacts (`<state_dir>/distro-cache`, or an org-scoped temp dir in
    /// memory-only tests).
    pub fn distro_cache_dir(&self) -> PathBuf {
        if let Ok(guard) = self.inner.keys_path.read() {
            if let Some(parent) =
                guard.as_deref().and_then(std::path::Path::parent)
            {
                return parent.join("distro-cache");
            }
        }
        std::env::temp_dir()
            .join(format!("ucloud-ctl-distro-cache-{}", self.org_id()))
    }

    pub fn identity_ca(&self) -> &CaMaterial {
        &self.inner.identity_ca
    }

    pub fn infra_ca(&self) -> &CaMaterial {
        &self.inner.infra_ca
    }

    pub fn controller_cert(&self) -> IssuedCertBundle {
        self.inner
            .controller_cert
            .read()
            .expect("controller_cert lock poisoned")
            .clone()
    }

    /// Proactively rotates this controller's own TLS server certificate at
    /// half-lifetime using its local Infrastructure CA, persisting the new
    /// cert/key atomically to `controller-keys.json` if configured.
    pub fn rotate_controller_cert_if_needed(&self) -> Result<bool, CtlError> {
        let current = self.controller_cert();
        if !cert_needs_renewal(&current.cert_pem, Utc::now()) {
            return Ok(false);
        }
        let _ = self.rotate_controller_cert()?;
        Ok(true)
    }

    /// Unconditionally rotates the controller's TLS server certificate,
    /// preserving its CN, SPIFFE URI, DNS SANs, and IP SANs.
    pub fn rotate_controller_cert(
        &self,
    ) -> Result<IssuedCertBundle, CtlError> {
        let current = self.controller_cert();
        let info = parse_cert_info(&current.cert_pem)?;
        let spiffe_prefix = format!("spiffe://{}/", self.org_id());
        let spiffe_path = info
            .spiffe_uri
            .as_deref()
            .and_then(|u| u.strip_prefix(&spiffe_prefix))
            .unwrap_or("controller/cluster-0");
        let fresh = issue_infra_cert(
            self.infra_ca(),
            self.root_ca_cert_pem(),
            &InfraCertRequest {
                org_id: self.org_id(),
                common_name: &info.common_name,
                spiffe_path,
                dns_names: &info.dns_names,
                ip_addrs: &info.ip_addrs,
                ttl_days: self.config().pki.node_cert_ttl_days,
                client_auth: true,
            },
        )?;
        {
            let mut guard = self
                .inner
                .controller_cert
                .write()
                .expect("controller_cert lock poisoned");
            *guard = fresh.clone();
        }
        if let Some(path) =
            self.inner.keys_path.read().ok().and_then(|g| g.clone())
        {
            let persisted = ControllerKeys {
                identity_ca: self.identity_ca().clone(),
                infra_ca: self.infra_ca().clone(),
                controller_cert: fresh.clone(),
                root_ca_cert_pem: self.root_ca_cert_pem().to_string(),
            };
            let json = serde_json::to_string_pretty(&persisted)
                .map_err(|e| CtlError::Internal(e.to_string()))?;
            persist_atomic_0600(&path, &json)?;
        }
        Ok(fresh)
    }

    pub fn root_ca_cert_pem(&self) -> &str {
        &self.inner.root_ca_cert_pem
    }

    pub fn kubeconfig(&self) -> Option<&std::path::Path> {
        self.inner.kubeconfig.as_deref()
    }

    pub fn maintenance_guard(&self) -> &tokio::sync::Mutex<()> {
        &self.inner.maintenance_guard
    }

    pub fn active_drains(&self) -> &tokio::sync::Mutex<HashSet<NodeId>> {
        &self.inner.active_drains
    }

    pub async fn current_manifest(&self) -> Result<GlobalManifest, CtlError> {
        get_json(self.store(), "/ucloud/manifest")
            .await?
            .ok_or_else(|| {
                CtlError::Storage("Global Manifest missing from store".into())
            })
    }

    pub async fn current_manifest_with_rev(
        &self,
    ) -> Result<(GlobalManifest, i64), CtlError> {
        get_json_with_rev(self.store(), "/ucloud/manifest")
            .await?
            .ok_or_else(|| {
                CtlError::Storage("Global Manifest missing from store".into())
            })
    }

    /// Loads all nodes from `/ucloud/nodes/` merged with live telemetry from
    /// `/ucloud/node-status/` so heartbeats never race with revocations.
    pub async fn load_merged_nodes(
        &self,
    ) -> Result<Vec<NodeRecord>, CtlError> {
        let mut nodes: Vec<NodeRecord> =
            list_json(self.store(), "/ucloud/nodes/").await?;
        let statuses: Vec<NodeStatusRecord> =
            list_json(self.store(), "/ucloud/node-status/").await?;
        let by_id: BTreeMap<NodeId, NodeStatusRecord> = statuses
            .into_iter()
            .map(|s| (s.node_id.clone(), s))
            .collect();
        for node in &mut nodes {
            if let Some(st) = by_id.get(&node.node_id) {
                merge_node_status(node, st);
            }
        }
        Ok(nodes)
    }

    /// Atomically allocates and reserves the next unused WireGuard IP inside
    /// `wireguard_cidr` via `/ucloud/wg-ips/{ip}` CAS so concurrent node,
    /// controller, and workstation registrations can never collide.
    pub async fn allocate_wireguard_ip(
        &self,
        owner: &str,
    ) -> Result<Ipv4Addr, CtlError> {
        let nodes: Vec<NodeRecord> =
            list_json(self.store(), "/ucloud/nodes/").await?;
        let devices: Vec<WgDeviceRecord> =
            list_json(self.store(), "/ucloud/wg-devices/").await?;
        let mut used: Vec<Ipv4Addr> = nodes
            .into_iter()
            .filter(|n| n.state != NodeState::Revoked)
            .map(|n| n.wireguard_ip)
            .collect();
        for d in devices {
            if !d.revoked {
                used.push(d.wireguard_ip);
            }
        }
        used.push(self.node0_wg_ip());

        for ip in self.config().network.wireguard_cidr.hosts() {
            if used.contains(&ip) {
                continue;
            }
            let key = format!("/ucloud/wg-ips/{ip}");
            if create_json_if_absent(self.store(), &key, &owner.to_string())
                .await?
            {
                return Ok(ip);
            }
        }
        Err(CtlError::Conflict(
            "wireguard_cidr address pool exhausted".into(),
        ))
    }

    /// Releases a previously reserved WireGuard IP key on revocation/rollback.
    pub async fn release_wireguard_ip(
        &self,
        ip: Ipv4Addr,
    ) -> Result<(), CtlError> {
        self.store().delete(&format!("/ucloud/wg-ips/{ip}")).await
    }

    /// Persists a symmetric WireGuard preshared key for both directions of a
    /// peer pair so either node retrieves it via heartbeat or join response.
    pub async fn store_peer_psk(
        &self,
        a: &NodeId,
        b: &NodeId,
        psk_b64: &str,
    ) -> Result<(), CtlError> {
        put_json(
            self.store(),
            &format!("/ucloud/psks/{a}/{b}"),
            &psk_b64.to_string(),
        )
        .await?;
        put_json(
            self.store(),
            &format!("/ucloud/psks/{b}/{a}"),
            &psk_b64.to_string(),
        )
        .await
    }

    /// Loads all WireGuard preshared keys assigned to `node_id`.
    pub async fn load_peer_psks(
        &self,
        node_id: &str,
    ) -> Result<BTreeMap<NodeId, String>, CtlError> {
        let prefix = format!("/ucloud/psks/{node_id}/");
        let rows = self.store().list_prefix(&prefix).await?;
        let mut psks = BTreeMap::new();
        for (key, val) in rows {
            let Some(peer_raw) = key.strip_prefix(&prefix) else {
                continue;
            };
            if let (Ok(peer_id), Ok(psk)) = (
                peer_raw.parse::<NodeId>(),
                serde_json::from_slice::<String>(&val),
            ) {
                psks.insert(peer_id, psk);
            }
        }
        Ok(psks)
    }

    /// Deletes all stored WireGuard preshared keys referencing `peer_id`
    /// (both outgoing `/ucloud/psks/<peer_id>/*` and incoming `/*/<peer_id>`).
    pub async fn delete_peer_psks_for_peer(
        &self,
        peer_id: &NodeId,
    ) -> Result<(), CtlError> {
        let rows = self.store().list_prefix("/ucloud/psks/").await?;
        let needle_out = format!("/ucloud/psks/{peer_id}/");
        let needle_in = format!("/{peer_id}");
        for (key, _) in rows {
            if key.starts_with(&needle_out) || key.ends_with(&needle_in) {
                self.store().delete(&key).await?;
            }
        }
        Ok(())
    }

    /// Refreshes and re-signs the Global Manifest Bootstrap Cache with the
    /// latest active WireGuard peers and controller API endpoints using
    /// optimistic etcd CAS so concurrent updates never clobber each other.
    pub async fn refresh_manifest_cache(
        &self,
    ) -> Result<GlobalManifest, CtlError> {
        let ctl_cert = self.controller_cert();
        let ctl_key = ctl_cert.key_pem.as_deref().ok_or_else(|| {
            CtlError::Internal("missing controller key".into())
        })?;
        for _ in 0..8 {
            let (current, rev) = self.current_manifest_with_rev().await?;
            let next_cache = self.build_bootstrap_cache(&current).await?;
            let updated = current.refresh_bootstrap_cache(
                next_cache,
                ctl_key,
                &ctl_cert.cert_pem,
            )?;
            if compare_and_put_json(
                self.store(),
                "/ucloud/manifest",
                rev,
                &updated,
            )
            .await?
            {
                return Ok(updated);
            }
        }
        Err(CtlError::Conflict(
            "concurrent manifest updates exceeded CAS retry budget".into(),
        ))
    }

    async fn build_bootstrap_cache(
        &self,
        current: &GlobalManifest,
    ) -> Result<ucloud_manifest::BootstrapCacheSection, CtlError> {
        let nodes: Vec<NodeRecord> =
            list_json(self.store(), "/ucloud/nodes/").await?;

        let api_port = self.config().network.api_port;
        let expose_ext = self.config().network.expose_external_api;
        let mut endpoints: Vec<String> = Vec::new();
        let mut push_ep = |ep: String| {
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        };

        for n in &nodes {
            if n.role == NodeRole::Controller && n.state != NodeState::Revoked
            {
                push_ep(format!("https://{}:{api_port}", n.wireguard_ip));
                if expose_ext {
                    if let Some(raw_ep) = &n.endpoint {
                        let host = strip_wg_port(raw_ep);
                        if !host.is_empty() {
                            push_ep(format!("https://{host}:{api_port}"));
                        }
                    }
                }
            }
        }
        if endpoints.is_empty() {
            endpoints = current.bootstrap_cache.cluster0_endpoints.clone();
        }

        let mut peers: Vec<ucloud_core::WireGuardPeer> = nodes
            .into_iter()
            .filter(|n| {
                n.state != NodeState::Revoked && !n.wireguard_pubkey.is_empty()
            })
            .map(|n| ucloud_core::WireGuardPeer {
                node_id: n.node_id,
                hostname: n.hostname,
                public_key: n.wireguard_pubkey,
                preshared_key_id: None,
                wireguard_ip: n.wireguard_ip,
                endpoint: n.endpoint,
                is_relay: n.role == NodeRole::Controller,
                is_workstation: false,
            })
            .collect();

        let devices: Vec<WgDeviceRecord> =
            list_json(self.store(), "/ucloud/wg-devices/").await?;
        for d in devices {
            if !d.revoked && !d.wireguard_pubkey.is_empty() {
                peers.push(ucloud_core::WireGuardPeer {
                    node_id: d.device_id,
                    hostname: format!(
                        "{}-{}",
                        d.owner_username, d.device_name
                    ),
                    public_key: d.wireguard_pubkey,
                    preshared_key_id: None,
                    wireguard_ip: d.wireguard_ip,
                    endpoint: None,
                    is_relay: false,
                    is_workstation: true,
                });
            }
        }

        let ssh_policy: ClusterSshPolicy =
            get_json(self.store(), "/ucloud/ssh_policy")
                .await?
                .unwrap_or_default();
        let now = Utc::now();
        let active_unseal = ssh_policy
            .unsealed_until
            .filter(|until| ssh_policy.sealed && *until > now);

        let mut next_cache = current.bootstrap_cache.clone();
        next_cache.revision += 1;
        next_cache.updated_at = now;
        next_cache.expires_at =
            ucloud_manifest::BootstrapCacheSection::default_expires_at(now);
        next_cache.cluster0_endpoints = endpoints;
        next_cache.wireguard_peers = peers;
        next_cache.ssh_sealed = ssh_policy.sealed;
        next_cache.ssh_unsealed_until = active_unseal;
        Ok(next_cache)
    }
}

pub fn merge_node_status(node: &mut NodeRecord, st: &NodeStatusRecord) {
    node.capabilities.clone_from(&st.capabilities);
    node.last_seen = st.last_seen;
    node.boot_id.clone_from(&st.boot_id);
    node.reboot_required = st.reboot_required;
    node.reboot_required_pkgs
        .clone_from(&st.reboot_required_pkgs);
    if node.state == NodeState::Ready && !st.k3s_ready {
        node.state = NodeState::Pending;
    } else if node.state == NodeState::Pending && st.k3s_ready {
        node.state = NodeState::Ready;
    }
}

async fn seed_initial_store(
    store: &dyn StateStore,
    bundle: &BootstrapBundle,
    cluster0_id: &ClusterId,
) -> Result<(), CtlError> {
    put_json(store, "/ucloud/config", &bundle.config).await?;
    put_json(store, "/ucloud/k3s_token", &bundle.k3s_token).await?;
    let agent_tok = if bundle.k3s_agent_token.is_empty() {
        let raw: [u8; 32] = rand::rng().random();
        hex::encode(raw)
    } else {
        bundle.k3s_agent_token.clone()
    };
    put_json(store, "/ucloud/k3s_agent_token", &agent_tok).await?;

    let eab_kid = if bundle.acme_eab_kid.is_empty() {
        format!("ucloud-eab-{}", bundle.manifest.authoritative.org_id)
    } else {
        bundle.acme_eab_kid.clone()
    };
    let eab_key = if bundle.acme_eab_hmac_key_b64url.is_empty() {
        let raw: [u8; 32] = rand::rng().random();
        URL_SAFE_NO_PAD.encode(raw)
    } else {
        bundle.acme_eab_hmac_key_b64url.clone()
    };
    put_json(
        store,
        "/ucloud/acme/eab",
        &AcmeEabCredentials {
            kid: eab_kid,
            hmac_key_b64url: eab_key,
        },
    )
    .await?;

    let admin_pid = bundle.admin_principal_id.clone().unwrap_or_default();
    let admin = PrincipalRecord {
        principal_id: admin_pid,
        username: bundle.config.admin_username.clone(),
        email: bundle.config.admin_email.clone(),
        kind: PrincipalKind::Human,
        role: Role::OrgAdmin,
        k8s_namespace: format!("u-{}", bundle.config.admin_username),
        constraints: PolicyConstraints::default(),
        revoked: false,
        created_at: Utc::now(),
        revoked_at: None,
        quota_override: None,
    };
    put_json(
        store,
        &format!("/ucloud/principals/{}", admin.username),
        &admin,
    )
    .await?;

    let node0 = NodeRecord {
        node_id: bundle.node0_id.clone(),
        cluster_id: cluster0_id.clone(),
        hostname: bundle.config.node0.hostname.clone(),
        role: NodeRole::Controller,
        state: NodeState::Ready,
        site: bundle.config.node0.site.clone(),
        site_settled: false,
        wireguard_ip: bundle.node0_wg_ip,
        wireguard_pubkey: bundle.node0_wg_public_key.clone(),
        endpoint: Some(format!(
            "{}:{}",
            bundle.config.node0.endpoint, bundle.config.network.wireguard_port
        )),
        capabilities: NodeCapabilities::default(),
        enrolled_at: Utc::now(),
        last_seen: Utc::now(),
        boot_id: None,
        reboot_required: false,
        reboot_required_pkgs: Vec::new(),
        cordoned: false,
        reboot_requested_at: None,
        reboot_force: false,
    };
    put_json(store, &format!("/ucloud/nodes/{}", node0.node_id), &node0)
        .await?;
    let _ = create_json_if_absent(
        store,
        &format!("/ucloud/wg-ips/{}", node0.wireguard_ip),
        &format!("node:{}", node0.node_id),
    )
    .await?;
    // Write `/ucloud/manifest` LAST as the atomic seed-complete marker
    // so a partial first-boot failure can safely retry without locking
    // out the founding admin.
    put_json(store, "/ucloud/manifest", &bundle.manifest).await
}

fn persist_atomic_0600(
    path: &std::path::Path,
    content: &str,
) -> Result<(), CtlError> {
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("controller-keys.json");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp =
        parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| CtlError::Internal(e.to_string()))?;
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(CtlError::Internal(err.to_string()));
    }
    drop(file);
    let _ =
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    std::fs::rename(&tmp, path)
        .map_err(|e| CtlError::Internal(e.to_string()))?;
    Ok(())
}

fn strip_wg_port(endpoint: &str) -> &str {
    if let Some(bracketed) = endpoint.strip_prefix('[') {
        if let Some(end) = bracketed.find(']') {
            return &endpoint[..=end + 1];
        }
    }
    endpoint.rsplit_once(':').map_or(endpoint, |(host, _)| host)
}

fn resolve_local_controller_id(
    org_id: &OrgId,
    cert_pem: &str,
) -> Option<NodeId> {
    let info = ucloud_pki::parse_cert_info(cert_pem).ok()?;
    let spiffe = info.spiffe_uri?;
    let raw_id =
        spiffe.strip_prefix(&format!("spiffe://{org_id}/controller/"))?;
    raw_id.parse::<NodeId>().ok()
}
