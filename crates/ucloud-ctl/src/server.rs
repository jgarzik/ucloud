use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{Duration, Utc};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use rand::RngExt;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{info, warn};
use ucloud_api::{
    build_server_tls_config, AdminRecoveryPayload, AdminRecoveryRequest,
    AllocateControllerIpRequest, AllocateControllerIpResponse,
    BeginTotpEnrollResponse, CertRenewRequest, ClusterSshPolicyResponse,
    CreateElevationLeaseRequest, CreateElevationLeaseResponse,
    CreateNodeRequest, CreateNodeResponse, CreateUserRequest,
    CreateUserResponse, ElevationAuthStatusResponse, EnableHaResponse,
    EnrollElevationFactorRequest, HealthResponse, IssueServiceCertRequest,
    KubeconfigResponse, ListElevationLeasesResponse,
    MaintenanceStatusResponse, NodeHeartbeatRequest, NodeHeartbeatResponse,
    NodeJoinRequest, NodeJoinResponse, NodeRebootRequest, NodeRebootResponse,
    PauseMaintenanceRequest, RegisterControllerRequest,
    RegisterControllerResponse, RegisterWgDeviceRequest,
    RegisterWgDeviceResponse, ResumeMaintenanceRequest,
    RevokeControllerRequest, RevokeResponse, SealClusterSshRequest,
    SetUserQuotaRequest, UnsealClusterSshRequest, UpdateManifestRequest,
    UserEnrollRequest, UserEnrollResponse, UserQuotaResponse,
    DEFAULT_ELEVATION_SHELL_TTL_SECS, DEFAULT_SSH_UNSEAL_TTL_SECS,
    MAX_ELEVATION_TTL_SECS, MAX_SSH_UNSEAL_TTL_SECS,
};
use ucloud_bundle::{
    generate_secret_token, hash_token_sha384, NodeJoinBundle, UserInviteBundle,
};
use ucloud_core::{
    authorize, compute_auto_user_quotas, validate_dns_label,
    validate_k8s_cpu_quantity, validate_k8s_memory_quantity,
    validate_wg_endpoint, Action, CallerIdentity, ClusterSshPolicy,
    ClusterStatus, ElevationFactorKind, ElevationLeaseRecord,
    EnrollmentTokenRecord, HaMode, IssuedCertRecord, MaintenanceState,
    NodeCapabilities, NodeId, NodeRecord, NodeRole, NodeState,
    NodeStatusRecord, PolicyConstraints, PrincipalId, PrincipalKind,
    PrincipalRecord, Role, TokenPurpose, UserQuotaMode, WgDeviceRecord,
};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::{
    encapsulate_wg_psk, parse_cert_info, sign_elevated_user_csr,
    sign_infra_csr, sign_user_csr, verify_cert_signed_by, verify_dual_cms,
    ElevatedUserCertRequest, InfraCertRequest, IssuedCertBundle,
    UserCertRequest,
};
use uuid::Uuid;

use crate::absence::{
    absence_notices, get_node_absence, set_absence_policy,
    spawn_node_lifecycle_task, without_lost,
};
use crate::acme;
use crate::distro::{distro_routes, spawn_distro_refresh_task};
use crate::distro_tx::{
    distro_tx_blocks_legacy_reconcilers, evaluate_distro_tx_for_heartbeat,
    spawn_distro_tx_orchestrator_task,
};
use crate::elevation::{
    generate_totp_enrollment, hash_elevation_passphrase_async,
    verify_elevation_async, verify_totp_b32_code, StoredElevationAuth,
    StoredTotpSecret, VerifyOutcome,
};
use crate::isolation::spawn_isolation_reconcile_task;
use crate::k8s::{
    cert_manager_version, delete_k8s_node, elevated_lease_k8s_name,
    issue_elevated_kubeconfig_token, issue_user_kubeconfig_token,
    probe_cert_manager_version, probe_k8s_health,
    reconcile_acme_service_endpoints, reconcile_cert_manager,
    reconcile_user_namespace, render_kubeconfig_yaml,
    revoke_elevated_k8s_lease, revoke_user_k8s_access,
    sweep_legacy_standing_admin_bindings, sweep_orphaned_k8s_elevation_leases,
    uncordon_k8s_node, ELEVATION_K8S_NAMESPACE,
};
use crate::maintenance::{
    evaluate_reboot_for_heartbeat, list_reboot_locks, load_maintenance_state,
    lock_key, DEFAULT_REBOOT_TIMEOUT_SECS, MAINTENANCE_STATE_KEY,
};
use crate::private_dns::{private_dns, spawn_private_dns_reconcile_task};
use crate::promote::{
    begin_node_promote, commit_node_promote, download_promotion_ctl_binary,
    get_node_promote_status, load_heartbeat_promotion_directive,
    report_promotion_result, submit_promotion_csrs,
};
use crate::state::{merge_node_status, AppState};
use crate::storage::{
    create_storage_pool, delete_storage_pool, get_storage_df,
    get_storage_pool, is_longhorn_enabled_for_fleet, list_storage_pools,
    load_storage_pools_readonly, reconcile_cluster_storage,
    set_default_storage_pool, set_node_site, update_storage_pool,
};
use crate::store::{
    compare_and_put_json, create_json_if_absent, get_json, get_json_with_rev,
    list_json, put_json,
};
use crate::upgrade::{
    abort_upgrade_plan, create_upgrade_plan, download_upgrade_artifact,
    evaluate_upgrade_for_heartbeat, get_upgrade_bom, get_upgrade_status,
    report_upgrade_result, retry_upgrade_plan, stage_upgrade_artifact,
    tick_upgrade_orchestrator, ACTIVE_UPGRADE_KEY, MAX_STAGE_ARTIFACT_BYTES,
};
use crate::CtlError;

/// Verified X.509 client certificate PEM extracted from the TLS session.
#[derive(Clone, Default)]
pub struct PeerClientCert(pub Option<String>);

/// Remote peer socket address injected per TLS connection.
#[derive(Clone, Copy)]
pub struct PeerSocketAddr(pub SocketAddr);

fn node_absence_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/node-absence", get(get_node_absence))
        .route("/v1/node-absence/policy", put(set_absence_policy))
}

fn storage_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/nodes/{node_id}/site", put(set_node_site))
        .route("/v1/storage/df", get(get_storage_df))
        .route(
            "/v1/storage/pools",
            get(list_storage_pools).post(create_storage_pool),
        )
        .route(
            "/v1/storage/pools/{name}",
            get(get_storage_pool)
                .put(update_storage_pool)
                .delete(delete_storage_pool),
        )
        .route(
            "/v1/storage/pools/{name}/default",
            post(set_default_storage_pool),
        )
}

/// Builds the full `ucloud-ctl` Axum router (API + ACME v2 issuer).
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .merge(storage_routes())
        .merge(node_absence_routes())
        .route("/v1/health", get(health))
        .route("/v1/manifest", get(get_manifest))
        .route("/v1/status", get(get_status))
        .route("/v1/cluster/enable-ha", post(enable_ha))
        .route("/v1/cluster/seal", post(seal_cluster_ssh))
        .route("/v1/cluster/unseal", post(unseal_cluster_ssh))
        .route("/v1/controllers/allocate-ip", post(allocate_controller_ip))
        .route("/v1/controllers/register", post(register_controller))
        .route("/v1/controllers/{node_id}/revoke", post(revoke_controller))
        .route("/v1/enroll/user", post(enroll_user))
        .route("/v1/recovery/admin-cert", post(recover_admin_cert))
        .route("/v1/certs/renew", post(renew_self_cert))
        .route("/v1/users", get(list_users).post(create_user))
        .route("/v1/users/{username}/invite", post(reinvite_user))
        .route("/v1/users/{username}/revoke", post(revoke_user))
        .route(
            "/v1/users/{username}/quota",
            get(get_user_quota).put(set_user_quota),
        )
        .route(
            "/v1/wg/devices",
            get(list_wg_devices).post(register_wg_device),
        )
        .route("/v1/wg/devices/{device_id}/revoke", post(revoke_wg_device))
        .route("/v1/kubeconfig", post(issue_kubeconfig))
        .route("/v1/nodes", get(list_nodes).post(create_node))
        .route("/v1/nodes/join", post(join_node))
        .route("/v1/nodes/{node_id}/heartbeat", post(node_heartbeat))
        .route("/v1/nodes/{node_id}/renew", post(renew_node_cert))
        .route("/v1/nodes/{node_id}/reboot", post(request_node_reboot))
        .route("/v1/nodes/{node_id}/revoke", post(revoke_node))
        .route("/v1/nodes/{node_id}/promote", get(get_node_promote_status))
        .route(
            "/v1/nodes/{node_id}/promote/begin",
            post(begin_node_promote),
        )
        .route(
            "/v1/nodes/{node_id}/promote/csrs",
            post(submit_promotion_csrs),
        )
        .route(
            "/v1/nodes/{node_id}/promote/commit",
            post(commit_node_promote),
        )
        .route(
            "/v1/nodes/{node_id}/promote/binary/ucloud-ctl",
            get(download_promotion_ctl_binary),
        )
        .route(
            "/v1/nodes/{node_id}/promote/result",
            post(report_promotion_result),
        )
        .route(
            "/v1/nodes/{node_id}/upgrade/result",
            post(report_upgrade_result),
        )
        .merge(upgrade_routes())
        .merge(distro_routes())
        .route("/v1/maintenance", get(get_maintenance_status))
        .route("/v1/maintenance/pause", post(pause_maintenance))
        .route("/v1/maintenance/resume", post(resume_maintenance))
        .route("/v1/certs", get(list_certs))
        .route("/v1/certs/service", post(issue_service_cert))
        .route("/v1/certs/{serial}/revoke", post(revoke_cert))
        .route("/v1/elevation/auth", get(get_elevation_auth_status))
        .route("/v1/elevation/auth/totp/begin", post(begin_totp_enroll))
        .route("/v1/elevation/auth/enroll", post(enroll_elevation_factor))
        .route(
            "/v1/elevation/leases",
            get(list_elevation_leases).post(create_elevation_lease),
        )
        .route(
            "/v1/elevation/leases/{lease_id}/revoke",
            post(revoke_elevation_lease),
        )
        .route("/acme/directory", get(acme::directory))
        .route(
            "/acme/new-nonce",
            get(acme::new_nonce).head(acme::new_nonce),
        )
        .route("/acme/new-account", post(acme::new_account))
        .route("/acme/acct/{id}", post(acme::get_account))
        .route("/acme/new-order", post(acme::new_order))
        .route("/acme/order/{id}", post(acme::get_order))
        .route("/acme/order/{id}/finalize", post(acme::finalize_order))
        .route("/acme/cert/{id}", post(acme::get_cert))
        .with_state(state)
}

const TLS_HANDSHAKE_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const TLS_RELOAD_POLL_INTERVAL: StdDuration = StdDuration::from_secs(300);
const LEASE_REAPER_POLL_INTERVAL: StdDuration = StdDuration::from_secs(30);
const ADMIN_RECOVERY_DOMAIN_SEP: &[u8] = b"ucloud-admin-recovery-v1:";

fn upgrade_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/upgrades/stage",
            post(stage_upgrade_artifact)
                .layer(DefaultBodyLimit::max(MAX_STAGE_ARTIFACT_BYTES)),
        )
        .route(
            "/v1/upgrades/artifacts/{artifact_id}",
            get(download_upgrade_artifact),
        )
        .route("/v1/upgrades/bom", get(get_upgrade_bom))
        .route("/v1/upgrades/plan", post(create_upgrade_plan))
        .route("/v1/upgrades/status", get(get_upgrade_status))
        .route("/v1/upgrades/abort", post(abort_upgrade_plan))
        .route("/v1/upgrades/retry", post(retry_upgrade_plan))
}

fn build_acceptor_for_state(
    state: &AppState,
    ca_bundle: &str,
) -> Result<TlsAcceptor, CtlError> {
    let cert = state.controller_cert();
    let ctl_key = cert
        .key_pem
        .as_deref()
        .ok_or_else(|| CtlError::Internal("missing controller key".into()))?;
    let tls_cfg = build_server_tls_config(&cert.chain_pem, ctl_key, ca_bundle)
        .map_err(|e| CtlError::Internal(e.to_string()))?;
    Ok(TlsAcceptor::from(tls_cfg))
}

fn spawn_tls_reload_task(
    state: AppState,
    acceptor: Arc<RwLock<TlsAcceptor>>,
    initial_ca: String,
    initial_serial: String,
) {
    tokio::spawn(async move {
        let mut last_ca = initial_ca;
        let mut last_serial = initial_serial;
        loop {
            tokio::time::sleep(TLS_RELOAD_POLL_INTERVAL).await;
            if let Err(err) = state.rotate_controller_cert_if_needed() {
                warn!(error = %err, "controller TLS cert auto-rotation failed");
            }
            let cur_serial = state.controller_cert().serial_hex.clone();
            let cur_ca = match state.current_manifest().await {
                Ok(m) => m.ca_bundle_pem(),
                Err(_) => last_ca.clone(),
            };
            if cur_serial != last_serial || cur_ca != last_ca {
                match build_acceptor_for_state(&state, &cur_ca) {
                    Ok(next) => {
                        *acceptor.write().await = next;
                        last_serial = cur_serial;
                        last_ca = cur_ca;
                        info!(
                            serial = %last_serial,
                            "hot-reloaded ucloud-ctl TLS acceptor"
                        );
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to hot-reload TLS acceptor");
                    }
                }
            }
        }
    });
}

fn spawn_lease_reaper_task(state: AppState) {
    tokio::spawn(async move {
        let mut legacy_swept = state.kubeconfig().is_none();
        loop {
            if !legacy_swept {
                match sweep_legacy_standing_admin_bindings(state.kubeconfig())
                    .await
                {
                    Ok(removed) => {
                        legacy_swept = true;
                        if removed > 0 {
                            info!(
                                removed,
                                "removed legacy standing ucloud-admin-* \
                                 ClusterRoleBindings at startup"
                            );
                        }
                    }
                    Err(err) => {
                        warn!(
                            error = %err,
                            "legacy standing admin CRB sweep failed; will retry"
                        );
                    }
                }
            }
            tokio::time::sleep(LEASE_REAPER_POLL_INTERVAL).await;
            reap_expired_elevation_leases(&state).await;
        }
    });
}

fn spawn_storage_reconcile_task(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(LEASE_REAPER_POLL_INTERVAL).await;
            if distro_tx_blocks_legacy_reconcilers(&state).await {
                continue;
            }
            if let Err(err) = reconcile_cluster_storage(&state).await {
                warn!(
                    error = %err,
                    "background storage reconciliation failed; will retry"
                );
            }
        }
    });
}

const CERT_MANAGER_LOCK_KEY: &str =
    "/ucloud/platform/cert-manager-upgrade-lock";
const CERT_MANAGER_LOCK_TTL_SECS: i64 = 300;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PlatformUpgradeLock {
    holder: String,
    expires_at: chrono::DateTime<Utc>,
}

async fn try_acquire_cert_manager_lock(state: &AppState) -> bool {
    let holder = state
        .local_node_id()
        .map_or_else(|| "local-controller".to_string(), ToString::to_string);
    let now = Utc::now();
    let existing = get_json_with_rev::<PlatformUpgradeLock>(
        state.store(),
        CERT_MANAGER_LOCK_KEY,
    )
    .await
    .ok()
    .flatten();
    let expected_rev = match existing {
        Some((lock, rev)) => {
            if lock.holder != holder && lock.expires_at > now {
                return false;
            }
            rev
        }
        None => 0,
    };
    let next = PlatformUpgradeLock {
        holder,
        expires_at: now
            + chrono::Duration::seconds(CERT_MANAGER_LOCK_TTL_SECS),
    };
    compare_and_put_json(
        state.store(),
        CERT_MANAGER_LOCK_KEY,
        expected_rev,
        &next,
    )
    .await
    .unwrap_or(false)
}

fn spawn_upgrade_orchestrator_task(state: AppState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            tick_upgrade_orchestrator(&state).await;
        }
    });
}

fn spawn_cert_manager_reconcile_task(state: AppState) {
    tokio::spawn(async move {
        let mut endpoint_slice_synced = state.kubeconfig().is_none();
        loop {
            tokio::time::sleep(LEASE_REAPER_POLL_INTERVAL).await;
            if !endpoint_slice_synced
                && probe_cert_manager_version(state.kubeconfig())
                    .await
                    .is_some()
            {
                let nodes: Vec<NodeRecord> =
                    list_json(state.store(), "/ucloud/nodes/")
                        .await
                        .unwrap_or_default();
                let ctrl_ips: Vec<std::net::Ipv4Addr> = nodes
                    .iter()
                    .filter(|n| {
                        n.role == NodeRole::Controller
                            && n.state != NodeState::Revoked
                    })
                    .map(|n| n.wireguard_ip)
                    .collect();
                if !ctrl_ips.is_empty()
                    && reconcile_acme_service_endpoints(
                        state.kubeconfig(),
                        &ctrl_ips,
                        state.config().network.api_port,
                    )
                    .await
                {
                    endpoint_slice_synced = true;
                }
            }
            if state.cert_manager_reconciled_version().await.as_deref()
                == Some(cert_manager_version())
            {
                continue;
            }
            // Never race a cert-manager rollout with an actively running
            // binary upgrade phase (allow during `WaitingAddons` so multi-
            // phase upgrades converge cert-manager cleanly).
            let active_plan = get_json::<ucloud_api::ClusterUpgradePlan>(
                state.store(),
                ACTIVE_UPGRADE_KEY,
            )
            .await
            .ok()
            .flatten();
            if crate::upgrade::upgrade_plan_blocks_addon_reconcile(
                active_plan.as_ref(),
            ) || distro_tx_blocks_legacy_reconcilers(&state).await
                || crate::distro::load_package_record(&state, "cert-manager")
                    .await
                    .is_ok_and(|rec| rec.held)
            {
                continue;
            }
            if !try_acquire_cert_manager_lock(&state).await {
                continue;
            }
            let Ok(manifest) = state.current_manifest().await else {
                let _ = state.store().delete(CERT_MANAGER_LOCK_KEY).await;
                continue;
            };
            let res = reconcile_cert_manager(
                state.kubeconfig(),
                &manifest.ca_bundle_pem(),
            )
            .await;
            let _ = state.store().delete(CERT_MANAGER_LOCK_KEY).await;
            match res {
                Ok(Some(ver)) => {
                    state.mark_cert_manager_reconciled(&ver).await;
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        error = %err,
                        "background cert-manager reconciliation failed; will retry"
                    );
                }
            }
        }
    });
}

async fn reap_expired_elevation_leases(state: &AppState) {
    let Ok(leases) = list_json::<ElevationLeaseRecord>(
        state.store(),
        "/ucloud/elevation-leases/",
    )
    .await
    else {
        return;
    };
    let now = Utc::now();
    let mut active_sa_names = std::collections::HashSet::new();
    for mut lease in leases {
        if lease.revoked_at.is_none() && now < lease.expires_at {
            if let Some(sa) = &lease.k8s_service_account {
                active_sa_names.insert(sa.clone());
            }
            continue;
        }
        let needs_revoke =
            lease.revoked_at.is_none() && now >= lease.expires_at;
        let needs_k8s_cleanup = lease.k8s_service_account.is_some();
        if !needs_revoke && !needs_k8s_cleanup {
            continue;
        }
        let lease_key = format!("/ucloud/elevation-leases/{}", lease.lease_id);
        if lease.revoked_at.is_none() {
            lease.revoked_at = Some(now);
            if let Err(err) = put_json(state.store(), &lease_key, &lease).await
            {
                warn!(
                    lease_id = %lease.lease_id,
                    error = %err,
                    "failed marking expired elevation lease revoked"
                );
                continue;
            }
        }
        if let (Some(sa), Some(ns)) = (
            lease.k8s_service_account.clone(),
            lease.k8s_namespace.clone(),
        ) {
            if let Err(err) =
                revoke_elevated_k8s_lease(state.kubeconfig(), &sa, &ns).await
            {
                warn!(
                    lease_id = %lease.lease_id,
                    error = %err,
                    "failed cleaning up k3s elevation lease SA; will retry"
                );
                continue;
            }
            lease.k8s_service_account = None;
            lease.k8s_namespace = None;
            let _ = put_json(state.store(), &lease_key, &lease).await;
        }
        info!(
            lease_id = %lease.lease_id,
            username = %lease.username,
            "reaped expired elevation lease"
        );
    }
    if let Err(err) = sweep_orphaned_k8s_elevation_leases(
        state.kubeconfig(),
        &active_sa_names,
    )
    .await
    {
        warn!(
            error = %err,
            "failed sweeping orphaned k3s elevation lease bindings"
        );
    }
}

/// Serves `ucloud-ctl` over TLS 1.3 / mTLS on `listener`, extracting each
/// peer's verified client certificate into `PeerClientCert` request extensions,
/// with automatic controller cert rotation, hot `TlsAcceptor` reload, TLS
/// handshake timeout, and transient `accept()` error resilience.
pub async fn serve_tls(
    listener: TcpListener,
    state: AppState,
) -> Result<(), CtlError> {
    let manifest = state.current_manifest().await?;
    let initial_ca = manifest.ca_bundle_pem();
    let initial_serial = state.controller_cert().serial_hex.clone();
    let acceptor =
        Arc::new(RwLock::new(build_acceptor_for_state(&state, &initial_ca)?));
    spawn_tls_reload_task(
        state.clone(),
        Arc::clone(&acceptor),
        initial_ca,
        initial_serial,
    );
    spawn_lease_reaper_task(state.clone());
    spawn_isolation_reconcile_task(state.clone());
    spawn_private_dns_reconcile_task(state.clone());
    spawn_storage_reconcile_task(state.clone());
    spawn_cert_manager_reconcile_task(state.clone());
    spawn_upgrade_orchestrator_task(state.clone());
    spawn_distro_refresh_task(state.clone());
    spawn_distro_tx_orchestrator_task(state.clone());
    spawn_node_lifecycle_task(state.clone());

    let router = build_router(state);
    let addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 8443)));
    info!(listen = %addr, "ucloud-ctl mTLS API listening");

    loop {
        let (tcp, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                warn!(
                    error = %err,
                    "transient TCP accept error; backing off 50ms"
                );
                tokio::time::sleep(StdDuration::from_millis(50)).await;
                continue;
            }
        };
        let acceptor = acceptor.read().await.clone();
        let router = router.clone();

        tokio::spawn(async move {
            let tls_stream = match tokio::time::timeout(
                TLS_HANDSHAKE_TIMEOUT,
                acceptor.accept(tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    warn!(error = %err, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    warn!(peer = %peer_addr, "TLS handshake timed out");
                    return;
                }
            };
            let peer_pem = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|c| {
                    pem::encode(&pem::Pem::new("CERTIFICATE", c.as_ref()))
                });

            let peer_ext = PeerClientCert(peer_pem);
            let addr_ext = PeerSocketAddr(peer_addr);
            let io = TokioIo::new(tls_stream);
            let service = hyper::service::service_fn(
                move |mut req: hyper::Request<Incoming>| {
                    let mut svc = router.clone();
                    let ext = peer_ext.clone();
                    async move {
                        req.extensions_mut().insert(ext);
                        req.extensions_mut().insert(addr_ext);
                        svc.call(req).await
                    }
                },
            );
            if let Err(err) = ConnBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                warn!(error = %err, "HTTP connection error");
            }
        });
    }
}

pub(crate) async fn authenticate_caller(
    state: &AppState,
    peer: &PeerClientCert,
) -> Result<CallerIdentity, CtlError> {
    let cert_pem = peer.0.as_deref().ok_or_else(|| {
        CtlError::Unauthenticated("mTLS client certificate required".into())
    })?;
    let info = parse_cert_info(cert_pem)?;

    // Reject revoked certificates immediately.
    if let Some(rec) = get_json::<IssuedCertRecord>(
        state.store(),
        &format!("/ucloud/certs/{}", info.serial_hex),
    )
    .await?
    {
        if rec.revoked_at.is_some() {
            return Err(CtlError::Unauthenticated(
                "client certificate has been revoked".into(),
            ));
        }
    }

    let manifest = state.current_manifest().await?;

    if let Some(spiffe) = &info.spiffe_uri {
        if let Some(node_id) =
            spiffe.strip_prefix(&format!("spiffe://{}/node/", state.org_id()))
        {
            return authenticate_node_caller(
                state, &manifest, cert_pem, node_id,
            )
            .await;
        }
    }

    // Human and AI agent principals MUST chain strictly to an active
    // User/Identity CA (never Infrastructure CA / service certs) and carry a
    // matching SPIFFE principal URI.
    let identity_cas = manifest.authoritative.active_identity_ca_pems();
    let valid_identity = identity_cas
        .iter()
        .any(|ca| verify_cert_signed_by(cert_pem, ca).is_ok());
    if !valid_identity {
        return Err(CtlError::Unauthenticated(
            "client certificate must be issued by an active User/Identity CA"
                .into(),
        ));
    }

    let principal: PrincipalRecord = get_json(
        state.store(),
        &format!("/ucloud/principals/{}", info.common_name),
    )
    .await?
    .ok_or_else(|| {
        CtlError::Unauthenticated(format!(
            "unknown principal `{}`",
            info.common_name
        ))
    })?;

    let expected_spiffe = format!(
        "spiffe://{}/principal/{}/{}/{}",
        state.org_id(),
        principal.kind,
        principal.principal_id,
        principal.username
    );
    if info.spiffe_uri.as_deref() != Some(expected_spiffe.as_str()) {
        return Err(CtlError::Unauthenticated(
            "principal certificate SPIFFE URI or principal_id mismatch".into(),
        ));
    }

    if principal.revoked {
        return Err(CtlError::Unauthenticated(format!(
            "principal `{}` is revoked",
            principal.username
        )));
    }

    if let Some(lease_id) = &info.lease_id {
        return authenticate_elevated_lease_caller(
            state,
            principal,
            lease_id,
            &info.serial_hex,
        )
        .await;
    }

    // Zero Standing Privileges: ALL non-node principals authenticating with a
    // standing cert (no active `ElevationLease`) receive only their standing
    // non-admin role (`developer` for admin-eligible roles).
    let effective_role = principal.standing_role();

    Ok(CallerIdentity {
        username: principal.username,
        kind: principal.kind,
        role: effective_role,
        org_domain: state.config().org_domain.clone(),
        constraints: principal.constraints,
        elevation_lease_id: None,
    })
}

async fn authenticate_elevated_lease_caller(
    state: &AppState,
    principal: PrincipalRecord,
    lease_id: &str,
    cert_serial_hex: &str,
) -> Result<CallerIdentity, CtlError> {
    let lease: ElevationLeaseRecord = get_json(
        state.store(),
        &format!("/ucloud/elevation-leases/{lease_id}"),
    )
    .await?
    .ok_or_else(|| {
        CtlError::Unauthenticated(format!(
            "elevation lease `{lease_id}` does not exist"
        ))
    })?;
    if lease.revoked_at.is_some() {
        return Err(CtlError::Unauthenticated(format!(
            "elevation lease `{lease_id}` has been revoked"
        )));
    }
    if Utc::now() >= lease.expires_at {
        return Err(CtlError::Unauthenticated(format!(
            "elevation lease `{lease_id}` has expired"
        )));
    }
    if lease.username != principal.username
        || lease.principal_id != principal.principal_id
        || lease.cert_serial_hex != cert_serial_hex
    {
        return Err(CtlError::Unauthenticated(
            "elevation lease certificate binding mismatch".into(),
        ));
    }
    if !principal.can_elevate_to(lease.elevated_role) {
        return Err(CtlError::Unauthenticated(
            "principal is no longer eligible for this elevated role".into(),
        ));
    }
    Ok(CallerIdentity {
        username: principal.username,
        kind: principal.kind,
        role: lease.elevated_role,
        org_domain: state.config().org_domain.clone(),
        constraints: principal.constraints,
        elevation_lease_id: Some(lease_id.to_string()),
    })
}

async fn authenticate_node_caller(
    state: &AppState,
    manifest: &GlobalManifest,
    cert_pem: &str,
    node_id: &str,
) -> Result<CallerIdentity, CtlError> {
    let infra_cas = manifest.authoritative.active_infra_ca_pems();
    let valid_infra = infra_cas
        .iter()
        .any(|ca| verify_cert_signed_by(cert_pem, ca).is_ok());
    if !valid_infra {
        return Err(CtlError::Unauthenticated(
            "node certificate must be issued by an active Infrastructure CA"
                .into(),
        ));
    }
    let node: NodeRecord =
        get_json(state.store(), &format!("/ucloud/nodes/{node_id}"))
            .await?
            .ok_or_else(|| {
                CtlError::Unauthenticated(format!("unknown node `{node_id}`"))
            })?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::Unauthenticated("node has been revoked".into()));
    }
    Ok(CallerIdentity {
        username: node.node_id.to_string(),
        kind: PrincipalKind::Service,
        role: Role::Node,
        org_domain: state.config().org_domain.clone(),
        constraints: PolicyConstraints::default(),
        elevation_lease_id: None,
    })
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        org_name: state.config().org_name.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

async fn get_manifest(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<GlobalManifest>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadManifest)?;
    Ok(Json(state.current_manifest().await?))
}

/// Maximum age of a `clud` heartbeat before a `Ready` node is considered
/// `Offline` (`clud` heartbeats every 5 seconds).
pub const NODE_LIVENESS_TTL_SECS: i64 = 25;

pub(crate) fn effective_node_state(
    node: &NodeRecord,
    now: chrono::DateTime<Utc>,
    self_node_id: Option<&NodeId>,
) -> NodeState {
    if node.state != NodeState::Ready {
        return node.state;
    }
    if self_node_id == Some(&node.node_id) {
        return NodeState::Ready;
    }
    if (now - node.last_seen).num_seconds() > NODE_LIVENESS_TTL_SECS {
        return NodeState::Offline;
    }
    NodeState::Ready
}

struct FleetCapacityTotals {
    cpu_cores: u64,
    memory_bytes: u64,
    storage_bytes: u64,
    unclaimed_storage_bytes: u64,
    fs_bytes: u64,
    available_fs_bytes: u64,
    gpus: u32,
}

fn aggregate_fleet_capacity(nodes: &[NodeRecord]) -> FleetCapacityTotals {
    let mut totals = FleetCapacityTotals {
        cpu_cores: 0,
        memory_bytes: 0,
        storage_bytes: 0,
        unclaimed_storage_bytes: 0,
        fs_bytes: 0,
        available_fs_bytes: 0,
        gpus: 0,
    };
    for n in nodes.iter().filter(|n| n.state != NodeState::Revoked) {
        totals.cpu_cores = totals
            .cpu_cores
            .saturating_add(u64::from(n.capabilities.cpu_cores));
        totals.memory_bytes = totals
            .memory_bytes
            .saturating_add(n.capabilities.memory_bytes);
        totals.gpus = totals
            .gpus
            .saturating_add(n.capabilities.effective_gpu_count());
        if let Some(fs) = &n.capabilities.root_fs {
            totals.fs_bytes = totals.fs_bytes.saturating_add(fs.total_bytes);
            totals.available_fs_bytes =
                totals.available_fs_bytes.saturating_add(fs.available_bytes);
        }
        for d in &n.capabilities.disks {
            totals.storage_bytes =
                totals.storage_bytes.saturating_add(d.size_bytes);
            if d.is_unclaimed() {
                totals.unclaimed_storage_bytes = totals
                    .unclaimed_storage_bytes
                    .saturating_add(d.size_bytes);
            }
        }
    }
    totals
}

async fn get_status(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<ClusterStatus>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let manifest = state.current_manifest().await?;
    let nodes = state.load_merged_nodes().await?;
    let principals: Vec<PrincipalRecord> =
        list_json(state.store(), "/ucloud/principals/").await?;
    let certs: Vec<IssuedCertRecord> =
        list_json(state.store(), "/ucloud/certs/").await?;

    let now = Utc::now();
    let self_id = state.local_node_id();
    let total_nodes = nodes
        .iter()
        .filter(|n| n.state != NodeState::Revoked)
        .count();
    let ready_nodes = nodes
        .iter()
        .filter(|n| effective_node_state(n, now, self_id) == NodeState::Ready)
        .count();
    let controller_nodes = nodes
        .iter()
        .filter(|n| {
            n.role == ucloud_core::NodeRole::Controller
                && n.state != NodeState::Revoked
        })
        .count();
    let ready_controllers = nodes
        .iter()
        .filter(|n| {
            n.role == ucloud_core::NodeRole::Controller
                && effective_node_state(n, now, self_id) == NodeState::Ready
        })
        .count();
    let active_certs = certs.iter().filter(|c| c.revoked_at.is_none()).count();
    let (k3s_healthy, cert_manager_ready) =
        probe_k8s_health(state.kubeconfig()).await;

    let ssh_unsealed_until = manifest
        .bootstrap_cache
        .ssh_unsealed_until
        .filter(|until| manifest.bootstrap_cache.ssh_sealed && *until > now);

    let counted = without_lost(&state, nodes.clone()).await?;
    let cap = aggregate_fleet_capacity(&counted);
    let pools = load_storage_pools_readonly(&state, &nodes)
        .await
        .unwrap_or_default();
    let (storage_engine, storage_engine_ready) =
        if is_longhorn_enabled_for_fleet(&state, &nodes) {
            (
                Some(state.config().storage.distributed_block_engine.clone()),
                crate::storage::probe_longhorn_ready_cached(&state).await,
            )
        } else if state.config().storage.distributed_block_engine == "longhorn"
        {
            (Some("local-path".to_string()), k3s_healthy)
        } else {
            (
                Some(state.config().storage.distributed_block_engine.clone()),
                k3s_healthy,
            )
        };
    let default_user_quota = Some(compute_auto_user_quotas(
        &counted,
        &state.config().user_quotas,
    ));

    Ok(Json(ClusterStatus {
        org_id: manifest.authoritative.org_id,
        org_name: manifest.authoritative.org_name,
        org_domain: manifest.authoritative.org_domain,
        cluster_id: manifest.authoritative.cluster0_id,
        ha_mode: manifest.authoritative.governance.ha_mode,
        controller_nodes,
        ready_controllers,
        manifest_authoritative_rev: manifest.authoritative.revision,
        manifest_cache_rev: manifest.bootstrap_cache.revision,
        total_nodes,
        ready_nodes,
        total_principals: principals.iter().filter(|p| !p.revoked).count(),
        active_certs,
        k3s_healthy,
        cert_manager_ready,
        ssh_sealed: manifest.bootstrap_cache.ssh_sealed,
        ssh_unsealed_until,
        total_cpu_cores: cap.cpu_cores,
        total_memory_bytes: cap.memory_bytes,
        total_storage_bytes: cap.storage_bytes,
        unclaimed_storage_bytes: cap.unclaimed_storage_bytes,
        total_fs_bytes: cap.fs_bytes,
        available_fs_bytes: cap.available_fs_bytes,
        storage_pool_count: pools.len(),
        storage_engine,
        storage_engine_ready,
        total_gpus: cap.gpus,
        default_user_quota,
        notices: absence_notices(&state, now).await?,
    }))
}

async fn seal_cluster_ssh(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<SealClusterSshRequest>,
) -> Result<Json<ClusterSshPolicyResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::SealClusterSsh)?;

    let policy = ClusterSshPolicy {
        sealed: true,
        unsealed_until: None,
        updated_by: Some(caller.username.clone()),
        reason: req.reason.clone(),
        updated_at: Some(Utc::now()),
    };
    put_json(state.store(), "/ucloud/ssh_policy", &policy).await?;
    let updated = state.refresh_manifest_cache().await?;
    info!(
        actor = %caller.username,
        cache_rev = updated.bootstrap_cache.revision,
        "sealed break-glass SSH cluster-wide"
    );
    Ok(Json(ClusterSshPolicyResponse {
        ssh_sealed: updated.bootstrap_cache.ssh_sealed,
        ssh_unsealed_until: updated.bootstrap_cache.ssh_unsealed_until,
        manifest_cache_rev: updated.bootstrap_cache.revision,
    }))
}

async fn unseal_cluster_ssh(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<UnsealClusterSshRequest>,
) -> Result<Json<ClusterSshPolicyResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::SealClusterSsh)?;

    let current: ClusterSshPolicy =
        get_json(state.store(), "/ucloud/ssh_policy")
            .await?
            .unwrap_or_default();
    if !current.sealed {
        return Err(CtlError::BadRequest(
            "cluster break-glass SSH is not sealed; nothing to unseal".into(),
        ));
    }

    let ttl_secs = req.ttl_secs.unwrap_or(DEFAULT_SSH_UNSEAL_TTL_SECS);
    if ttl_secs == 0 || ttl_secs > MAX_SSH_UNSEAL_TTL_SECS {
        return Err(CtlError::BadRequest(format!(
            "unseal TTL must be between 1s and {MAX_SSH_UNSEAL_TTL_SECS}s (2h)"
        )));
    }
    let now = Utc::now();
    let until =
        now + Duration::seconds(i64::try_from(ttl_secs).unwrap_or(7200));
    let policy = ClusterSshPolicy {
        sealed: true,
        unsealed_until: Some(until),
        updated_by: Some(caller.username.clone()),
        reason: req.reason.clone(),
        updated_at: Some(now),
    };
    put_json(state.store(), "/ucloud/ssh_policy", &policy).await?;
    let updated = state.refresh_manifest_cache().await?;
    info!(
        actor = %caller.username,
        unsealed_until = %until,
        cache_rev = updated.bootstrap_cache.revision,
        "temporarily unsealed break-glass SSH cluster-wide"
    );
    Ok(Json(ClusterSshPolicyResponse {
        ssh_sealed: updated.bootstrap_cache.ssh_sealed,
        ssh_unsealed_until: updated.bootstrap_cache.ssh_unsealed_until,
        manifest_cache_rev: updated.bootstrap_cache.revision,
    }))
}

async fn enable_ha(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<UpdateManifestRequest>,
) -> Result<Json<EnableHaResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::EnableHa)?;

    let (current, rev) = state.current_manifest_with_rev().await?;
    current
        .verify_update(&req.manifest)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    if req.manifest.authoritative.governance.ha_mode != HaMode::Ha {
        return Err(CtlError::BadRequest(
            "updated Global Manifest must set governance.ha_mode = ha".into(),
        ));
    }

    if !compare_and_put_json(
        state.store(),
        "/ucloud/manifest",
        rev,
        &req.manifest,
    )
    .await?
    {
        return Err(CtlError::Conflict(
            "Global Manifest was updated concurrently; retry".into(),
        ));
    }
    info!(
        rev = req.manifest.authoritative.revision,
        by = %caller.username,
        "Cluster 0 permanently switched to HA mode"
    );
    Ok(Json(EnableHaResponse {
        ha_mode: HaMode::Ha,
        authoritative_revision: req.manifest.authoritative.revision,
    }))
}

fn reject_reserved_infra_name(
    value: &str,
    field: &str,
) -> Result<(), CtlError> {
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("ucloud-etcd") || lower.starts_with("ucloud-ctl") {
        return Err(CtlError::Forbidden(format!(
            "{field} `{value}` uses a reserved Cluster 0 control-plane prefix"
        )));
    }
    Ok(())
}

fn validate_wg_pubkey(pubkey: &str) -> Result<(), CtlError> {
    if pubkey.contains(char::is_whitespace) {
        return Err(CtlError::BadRequest(
            "wireguard_pubkey must not contain whitespace".into(),
        ));
    }
    let decoded = B64.decode(pubkey).map_err(|_| {
        CtlError::BadRequest("wireguard_pubkey must be valid base64".into())
    })?;
    if decoded.len() != 32 {
        return Err(CtlError::BadRequest(
            "wireguard_pubkey must decode to 32 bytes".into(),
        ));
    }
    Ok(())
}

async fn allocate_controller_ip(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<AllocateControllerIpRequest>,
) -> Result<Json<AllocateControllerIpResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::EnableHa)?;
    validate_dns_label(&req.hostname, "hostname")?;
    let ip = state
        .allocate_wireguard_ip(&format!("controller:{}", req.hostname))
        .await?;
    Ok(Json(AllocateControllerIpResponse { wireguard_ip: ip }))
}

async fn register_controller(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<RegisterControllerRequest>,
) -> Result<Json<RegisterControllerResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::EnableHa)?;
    validate_dns_label(&req.hostname, "hostname")?;
    validate_wg_pubkey(&req.wireguard_pubkey)?;
    if let Some(ep) = &req.endpoint {
        validate_wg_endpoint(ep)?;
    }
    if let Some(site) = &req.site {
        ucloud_core::validate_site_name(site)
            .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    }

    let (existing_nodes, manifest_rev) =
        validate_controller_registration(&state, &req).await?;
    reserve_controller_wg_ip(&state, &req.hostname, req.wireguard_ip).await?;
    if !compare_and_put_json(
        state.store(),
        "/ucloud/manifest",
        manifest_rev,
        &req.updated_manifest,
    )
    .await?
    {
        return Err(CtlError::Conflict(
            "Global Manifest was updated concurrently; retry".into(),
        ));
    }

    let new_ctrl = NodeRecord {
        node_id: req.node_id.clone(),
        cluster_id: state.cluster0_id().clone(),
        hostname: req.hostname.clone(),
        role: NodeRole::Controller,
        state: NodeState::Ready,
        site: req.site.unwrap_or_else(ucloud_core::default_node_site),
        wireguard_ip: req.wireguard_ip,
        wireguard_pubkey: req.wireguard_pubkey,
        endpoint: req.endpoint,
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
    let node_key = format!("/ucloud/nodes/{}", new_ctrl.node_id);
    put_json(state.store(), &node_key, &new_ctrl).await?;

    let peer_psks =
        assign_controller_psks(&state, &existing_nodes, &new_ctrl.node_id)
            .await?;

    let all_nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    let etcd_initial_cluster = all_nodes
        .iter()
        .filter(|n| {
            n.role == NodeRole::Controller && n.state != NodeState::Revoked
        })
        .map(|n| format!("{}=https://{}:2480", n.hostname, n.wireguard_ip))
        .collect::<Vec<_>>()
        .join(",");

    let manifest = state.refresh_manifest_cache().await?;
    sync_controller_acme_endpoints(&state, &all_nodes).await;
    let k3s_token: String = get_json(state.store(), "/ucloud/k3s_token")
        .await?
        .unwrap_or_default();
    let k3s_agent_token: String =
        get_json(state.store(), "/ucloud/k3s_agent_token")
            .await?
            .filter(|s: &String| !s.is_empty())
            .unwrap_or_else(|| k3s_token.clone());
    let k3s_server_url = format!("https://{}:6443", state.local_wg_ip());

    // Add the new controller to ucloud-etcd as a non-voting Raft learner AFTER
    // all KV writes complete so a 1-node cluster never loses write quorum
    // before the new member starts and syncs its snapshot over wg0.
    let peer_url = format!("https://{}:2480", new_ctrl.wireguard_ip);
    if let Err(err) = state.store().etcd_add_member(&peer_url, true).await {
        let _ = state.store().delete(&node_key).await;
        let _ = state.delete_peer_psks_for_peer(&new_ctrl.node_id).await;
        let _ = state.release_wireguard_ip(new_ctrl.wireguard_ip).await;
        let _ = state.refresh_manifest_cache().await;
        return Err(err);
    }

    info!(
        hostname = %new_ctrl.hostname,
        wg_ip = %new_ctrl.wireguard_ip,
        "registered HA Cluster 0 controller and added ucloud-etcd Raft learner"
    );
    Ok(Json(RegisterControllerResponse {
        etcd_initial_cluster,
        k3s_server_url,
        k3s_token,
        k3s_agent_token,
        manifest,
        peer_psks,
    }))
}

pub(crate) async fn sync_controller_acme_endpoints(
    state: &AppState,
    nodes: &[NodeRecord],
) {
    let ctrl_ips: Vec<std::net::Ipv4Addr> = nodes
        .iter()
        .filter(|n| {
            n.role == NodeRole::Controller && n.state != NodeState::Revoked
        })
        .map(|n| n.wireguard_ip)
        .collect();
    reconcile_acme_service_endpoints(
        state.kubeconfig(),
        &ctrl_ips,
        state.config().network.api_port,
    )
    .await;
}

async fn reserve_controller_wg_ip(
    state: &AppState,
    hostname: &str,
    ip: std::net::Ipv4Addr,
) -> Result<(), CtlError> {
    let key = format!("/ucloud/wg-ips/{ip}");
    let owner = format!("controller:{hostname}");
    if create_json_if_absent(state.store(), &key, &owner).await? {
        return Ok(());
    }
    let existing: Option<String> = get_json(state.store(), &key).await?;
    if existing.as_deref() == Some(owner.as_str()) {
        return Ok(());
    }
    Err(CtlError::Conflict(format!(
        "WireGuard IP `{ip}` is already reserved by another node or device"
    )))
}

async fn validate_controller_registration(
    state: &AppState,
    req: &RegisterControllerRequest,
) -> Result<(Vec<NodeRecord>, i64), CtlError> {
    let (current, rev) = state.current_manifest_with_rev().await?;
    if current.authoritative.governance.ha_mode != HaMode::Ha {
        return Err(CtlError::BadRequest(
            "Cluster 0 is in single-node mode; run `clu sudo -- clu cluster \
             enable-ha` before adding HA controller nodes"
                .into(),
        ));
    }
    current
        .verify_update(&req.updated_manifest)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;

    let has_id_ca = req
        .updated_manifest
        .authoritative
        .identity_cas
        .iter()
        .any(|c| c.controller_node_id == req.node_id && !c.revoked);
    let has_infra_ca = req
        .updated_manifest
        .authoritative
        .infra_cas
        .iter()
        .any(|c| c.controller_node_id == req.node_id && !c.revoked);
    if !has_id_ca || !has_infra_ca {
        return Err(CtlError::BadRequest(
            "updated Global Manifest must include signed Identity CA and \
             Infrastructure CA entries for the new controller"
                .into(),
        ));
    }

    let existing_nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    if existing_nodes.iter().any(|n| {
        n.state != NodeState::Revoked
            && (n.hostname == req.hostname
                || n.wireguard_ip == req.wireguard_ip)
    }) {
        return Err(CtlError::Conflict(format!(
            "active node already uses hostname `{}` or WireGuard IP `{}`",
            req.hostname, req.wireguard_ip
        )));
    }
    let existing_devices: Vec<WgDeviceRecord> =
        list_json(state.store(), "/ucloud/wg-devices/").await?;
    if existing_devices
        .iter()
        .any(|d| !d.revoked && d.wireguard_ip == req.wireguard_ip)
    {
        return Err(CtlError::Conflict(format!(
            "active WireGuard workstation device already uses IP `{}`",
            req.wireguard_ip
        )));
    }
    Ok((existing_nodes, rev))
}

async fn revoke_controller(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<RevokeControllerRequest>,
) -> Result<Json<RevokeResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpdateGovernance)?;

    let key = format!("/ucloud/nodes/{node_id}");
    let mut node: NodeRecord =
        get_json(state.store(), &key).await?.ok_or_else(|| {
            CtlError::NotFound(format!("controller `{node_id}`"))
        })?;
    if node.role != NodeRole::Controller {
        return Err(CtlError::BadRequest(format!(
            "node `{node_id}` is not a controller; use /v1/nodes/{node_id}/revoke"
        )));
    }

    let (current, manifest_rev) = state.current_manifest_with_rev().await?;
    current
        .verify_update(&req.updated_manifest)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    let still_active_ca = req
        .updated_manifest
        .authoritative
        .identity_cas
        .iter()
        .chain(req.updated_manifest.authoritative.infra_cas.iter())
        .any(|c| c.controller_node_id == node.node_id && !c.revoked);
    if still_active_ca {
        return Err(CtlError::BadRequest(
            "updated Global Manifest must mark both Identity CA and \
             Infrastructure CA entries for this controller as revoked"
                .into(),
        ));
    }
    if !compare_and_put_json(
        state.store(),
        "/ucloud/manifest",
        manifest_rev,
        &req.updated_manifest,
    )
    .await?
    {
        return Err(CtlError::Conflict(
            "Global Manifest was updated concurrently; retry".into(),
        ));
    }

    // Remove the controller from ucloud-etcd Raft membership if present.
    let peer_url = format!("https://{}:2480", node.wireguard_ip);
    if let Ok(members) = state.store().etcd_list_members().await {
        if let Some(m) = members
            .iter()
            .find(|m| m.peer_urls.iter().any(|u| u == &peer_url))
        {
            state.store().etcd_remove_member(&m.id).await?;
        }
    }

    node.state = NodeState::Revoked;
    put_json(state.store(), &key, &node).await?;
    let _ = state
        .store()
        .delete(&format!("/ucloud/node-status/{node_id}"))
        .await;
    let _ = state.store().delete(&lock_key(&node.node_id)).await;
    let _ = state.delete_peer_psks_for_peer(&node.node_id).await;
    let _ = state.release_wireguard_ip(node.wireguard_ip).await;
    let _ = revoke_node_certs(&state, &node).await;
    let _ = delete_k8s_node(state.kubeconfig(), &node.hostname).await;
    let _ = state.refresh_manifest_cache().await?;
    let all_nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    sync_controller_acme_endpoints(&state, &all_nodes).await;

    info!(
        controller = %node.hostname,
        by = %caller.username,
        "revoked HA controller, its CAs, etcd Raft member, and WireGuard peer"
    );
    Ok(Json(RevokeResponse {
        revoked: true,
        target: node_id,
    }))
}

async fn assign_controller_psks(
    state: &AppState,
    existing_nodes: &[NodeRecord],
    new_node_id: &NodeId,
) -> Result<BTreeMap<NodeId, String>, CtlError> {
    let mut peer_psks = BTreeMap::new();
    for peer in existing_nodes {
        if peer.state != NodeState::Revoked {
            let raw: [u8; 32] = rand::rng().random();
            let psk = B64.encode(raw);
            state
                .store_peer_psk(&peer.node_id, new_node_id, &psk)
                .await?;
            peer_psks.insert(peer.node_id.clone(), psk);
        }
    }
    Ok(peer_psks)
}

async fn list_users(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<Vec<PrincipalRecord>>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;
    let users: Vec<PrincipalRecord> =
        list_json(state.store(), "/ucloud/principals/").await?;
    Ok(Json(users))
}

async fn create_user(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<CreateUserRequest>,
) -> Result<Json<CreateUserResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageUsers)?;
    validate_dns_label(&req.username, "username")?;
    reject_reserved_infra_name(&req.username, "username")?;
    if req.kind != PrincipalKind::Human
        && matches!(req.role, Role::OrgAdmin | Role::ClusterAdmin)
    {
        return Err(CtlError::BadRequest(
            "non-human principals cannot be assigned `org-admin` or \
             `cluster-admin` roles"
                .into(),
        ));
    }

    let key = format!("/ucloud/principals/{}", req.username);
    if let Some(existing) =
        get_json::<PrincipalRecord>(state.store(), &key).await?
    {
        if !existing.revoked {
            return Err(CtlError::Conflict(format!(
                "principal `{}` already exists",
                req.username
            )));
        }
        // Defensively purge any stale step-up auth material from the prior
        // revoked principal before creating the replacement account.
        let _ = state
            .store()
            .delete(&format!("/ucloud/elevation-auth/{}", req.username))
            .await;
    }

    let principal = PrincipalRecord {
        principal_id: PrincipalId::new(),
        username: req.username.clone(),
        email: req.email,
        kind: req.kind,
        role: req.role,
        k8s_namespace: format!("u-{}", req.username),
        constraints: req.constraints,
        revoked: false,
        created_at: Utc::now(),
        revoked_at: None,
        quota_override: None,
    };
    put_json(state.store(), &key, &principal).await?;

    let (token, hash) = generate_secret_token();
    let token_rec = EnrollmentTokenRecord {
        token_id: Uuid::now_v7().to_string(),
        token_sha384_hex: hash.clone(),
        purpose: TokenPurpose::UserEnroll {
            principal_id: principal.principal_id.clone(),
            username: principal.username.clone(),
        },
        issued_by: caller.username,
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(24),
        consumed_at: None,
    };
    put_json(state.store(), &format!("/ucloud/tokens/{hash}"), &token_rec)
        .await?;

    let (effective_quota, _, _) =
        state.effective_quota_for_principal(&principal).await?;
    if reconcile_user_namespace(
        state.kubeconfig(),
        &principal,
        &effective_quota,
    )
    .await
    .is_err()
    {
        state.mark_quota_user_dirty(&principal.username).await;
    }

    let manifest = state.current_manifest().await?;
    let invite = UserInviteBundle {
        version: 1,
        manifest,
        username: principal.username.clone(),
        role: principal.role,
        kind: principal.kind,
        enroll_token: token,
    };
    let invite_compact = invite.to_compact_string()?;

    Ok(Json(CreateUserResponse {
        principal,
        invite,
        invite_compact,
    }))
}

async fn get_user_quota(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(username): Path<String>,
) -> Result<Json<UserQuotaResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let principal: PrincipalRecord =
        get_json(state.store(), &format!("/ucloud/principals/{username}"))
            .await?
            .ok_or_else(|| CtlError::NotFound(format!("user `{username}`")))?;
    let (effective, is_override, cluster_default) =
        state.effective_quota_for_principal(&principal).await?;
    Ok(Json(UserQuotaResponse {
        username: principal.username,
        k8s_namespace: principal.k8s_namespace,
        effective,
        is_override,
        cluster_default,
        k8s_applied: true,
        k8s_error: None,
    }))
}

fn build_updated_user_quota(
    existing: Option<&ucloud_core::UserQuotaDefaults>,
    cluster_default: &ucloud_core::UserQuotaDefaults,
    req: SetUserQuotaRequest,
) -> Result<Option<ucloud_core::UserQuotaDefaults>, CtlError> {
    if req.reset {
        return Ok(None);
    }
    let has_any = req.cpu_requests.is_some()
        || req.cpu_limits.is_some()
        || req.memory_requests.is_some()
        || req.memory_limits.is_some()
        || req.max_pods.is_some();
    if !has_any {
        return Err(CtlError::BadRequest(
            "specify at least one quota field or `reset: true`".into(),
        ));
    }
    let mut next = existing.cloned().unwrap_or_else(|| {
        if cluster_default.is_unlimited() {
            // Starting an opt-in cap on an unlimited cluster only constrains
            // the specific resources the admin explicitly passes.
            ucloud_core::UserQuotaDefaults {
                mode: UserQuotaMode::Fixed,
                cpu_requests: String::new(),
                cpu_limits: String::new(),
                memory_requests: String::new(),
                memory_limits: String::new(),
                max_pods: 0,
            }
        } else {
            cluster_default.clone()
        }
    });
    next.mode = UserQuotaMode::Fixed;
    if let Some(v) = req.cpu_requests {
        validate_k8s_cpu_quantity(&v)?;
        next.cpu_requests = v;
    }
    if let Some(v) = req.cpu_limits {
        validate_k8s_cpu_quantity(&v)?;
        next.cpu_limits = v;
    }
    if let Some(v) = req.memory_requests {
        validate_k8s_memory_quantity(&v)?;
        next.memory_requests = v;
    }
    if let Some(v) = req.memory_limits {
        validate_k8s_memory_quantity(&v)?;
        next.memory_limits = v;
    }
    if let Some(pods) = req.max_pods {
        if pods == 0 {
            return Err(CtlError::BadRequest(
                "max_pods must be greater than zero".into(),
            ));
        }
        next.max_pods = pods;
    }
    Ok(Some(next))
}

async fn set_user_quota(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(username): Path<String>,
    Json(req): Json<SetUserQuotaRequest>,
) -> Result<Json<UserQuotaResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageUserQuotas)?;

    let _quota_guard = state.lock_quota_reconcile().await;

    let key = format!("/ucloud/principals/{username}");
    let (mut principal, cas_rev): (PrincipalRecord, i64) =
        get_json_with_rev(state.store(), &key)
            .await?
            .ok_or_else(|| CtlError::NotFound(format!("user `{username}`")))?;
    if principal.revoked {
        return Err(CtlError::BadRequest(format!(
            "user `{username}` is revoked"
        )));
    }

    let cluster_default = state.effective_default_user_quota().await?;
    principal.quota_override = build_updated_user_quota(
        principal.quota_override.as_ref(),
        &cluster_default,
        req,
    )?;

    let swapped =
        compare_and_put_json(state.store(), &key, cas_rev, &principal).await?;
    if !swapped {
        return Err(CtlError::Conflict(
            "concurrent principal update; retry quota change".into(),
        ));
    }

    let (effective, is_override) = match &principal.quota_override {
        Some(ov) => (ov.clone(), true),
        None => (cluster_default.clone(), false),
    };
    let (k8s_applied, k8s_error) = match reconcile_user_namespace(
        state.kubeconfig(),
        &principal,
        &effective,
    )
    .await
    {
        Ok(()) => {
            state.clear_quota_user_dirty(&principal.username).await;
            (true, None)
        }
        Err(err) => {
            state.mark_quota_user_dirty(&principal.username).await;
            (false, Some(err))
        }
    };

    info!(
        actor = %caller.username,
        target = %principal.username,
        is_override,
        k8s_applied,
        cpu = %effective.cpu_limits,
        memory = %effective.memory_limits,
        max_pods = effective.max_pods,
        "updated user Kubernetes resource quota"
    );

    Ok(Json(UserQuotaResponse {
        username: principal.username,
        k8s_namespace: principal.k8s_namespace,
        effective,
        is_override,
        cluster_default,
        k8s_applied,
        k8s_error,
    }))
}

async fn enroll_user(
    State(state): State<AppState>,
    Json(req): Json<UserEnrollRequest>,
) -> Result<Json<UserEnrollResponse>, CtlError> {
    let hash = hash_token_sha384(&req.enroll_token);
    let token_key = format!("/ucloud/tokens/{hash}");
    let (mut token_rec, cas_rev): (EnrollmentTokenRecord, i64) =
        get_json_with_rev(state.store(), &token_key)
            .await?
            .ok_or_else(|| {
                CtlError::Unauthenticated("invalid enrollment token".into())
            })?;

    if token_rec.consumed_at.is_some() || token_rec.expires_at < Utc::now() {
        return Err(CtlError::Unauthenticated(
            "enrollment token is expired or already consumed".into(),
        ));
    }

    let TokenPurpose::UserEnroll {
        principal_id,
        username,
    } = token_rec.purpose.clone()
    else {
        return Err(CtlError::BadRequest(
            "token is not a user enrollment token".into(),
        ));
    };

    let principal: PrincipalRecord =
        get_json(state.store(), &format!("/ucloud/principals/{username}"))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!("principal `{username}` not found"))
            })?;
    if principal.revoked || principal.principal_id != principal_id {
        return Err(CtlError::Unauthenticated(
            "principal is revoked or invite does not match current principal"
                .into(),
        ));
    }

    // Consume the single-use token atomically via etcd CAS BEFORE signing so
    // concurrent enrollment replays cannot both succeed.
    token_rec.consumed_at = Some(Utc::now());
    if !compare_and_put_json(state.store(), &token_key, cas_rev, &token_rec)
        .await?
    {
        return Err(CtlError::Unauthenticated(
            "enrollment token was already consumed".into(),
        ));
    }

    let cert = sign_user_csr(
        state.identity_ca(),
        state.root_ca_cert_pem(),
        &req.csr_pem,
        &UserCertRequest {
            org_id: state.org_id(),
            principal_id: &principal.principal_id,
            username: &principal.username,
            kind: principal.kind,
            role: principal.role,
            ttl_days: state.config().pki.user_cert_ttl_days,
        },
    )?;

    record_issued_cert(
        &state,
        &cert,
        &principal.username,
        &principal.username,
        Some(principal.principal_id.clone()),
        None,
        vec![],
    )
    .await?;

    let manifest = state.current_manifest().await?;
    Ok(Json(UserEnrollResponse {
        cert,
        manifest,
        k8s_namespace: principal.k8s_namespace,
    }))
}

fn verify_admin_recovery_proof(
    state: &AppState,
    manifest: &GlobalManifest,
    req: &AdminRecoveryRequest,
    now: chrono::DateTime<Utc>,
) -> Result<AdminRecoveryPayload, CtlError> {
    let mut signed_bytes = Vec::with_capacity(
        ADMIN_RECOVERY_DOMAIN_SEP.len() + req.payload_json.len(),
    );
    signed_bytes.extend_from_slice(ADMIN_RECOVERY_DOMAIN_SEP);
    signed_bytes.extend_from_slice(req.payload_json.as_bytes());

    verify_dual_cms(
        &signed_bytes,
        &req.signature,
        std::slice::from_ref(&manifest.authoritative.root_public_key),
        1,
    )
    .map_err(|e| {
        CtlError::Unauthenticated(format!(
            "invalid Org Root recovery signature: {e}"
        ))
    })?;

    let payload: AdminRecoveryPayload =
        serde_json::from_str(&req.payload_json).map_err(|e| {
            CtlError::BadRequest(format!("invalid recovery payload JSON: {e}"))
        })?;
    if payload.org_id != *state.org_id() {
        return Err(CtlError::BadRequest(
            "recovery payload org_id mismatch".into(),
        ));
    }
    if (now - payload.issued_at).num_seconds().abs() > 300 {
        return Err(CtlError::Unauthenticated(
            "recovery payload timestamp outside 5-minute replay window".into(),
        ));
    }
    if payload.nonce.trim().len() < 16 {
        return Err(CtlError::BadRequest(
            "recovery nonce must be at least 16 characters".into(),
        ));
    }
    Ok(payload)
}

/// Recovers an expired human `org-admin` certificate using a fresh,
/// single-use, dual-signed (ECDSA P-384 + ML-DSA-87) proof from the offline
/// Org Root keypair.
async fn recover_admin_cert(
    State(state): State<AppState>,
    Json(req): Json<AdminRecoveryRequest>,
) -> Result<Json<UserEnrollResponse>, CtlError> {
    let manifest = state.current_manifest().await?;
    let now = Utc::now();
    let payload = verify_admin_recovery_proof(&state, &manifest, &req, now)?;

    let mut principal: PrincipalRecord = get_json(
        state.store(),
        &format!("/ucloud/principals/{}", payload.username),
    )
    .await?
    .ok_or_else(|| {
        CtlError::NotFound(format!("principal `{}`", payload.username))
    })?;
    if principal.revoked {
        return Err(CtlError::Forbidden("principal is revoked".into()));
    }
    if principal.role != Role::OrgAdmin
        || principal.kind != PrincipalKind::Human
    {
        return Err(CtlError::Forbidden(
            "Org Root offline recovery is restricted to active human org-admin \
             principals"
                .into(),
        ));
    }

    let nonce_hash = hash_token_sha384(&payload.nonce);
    let nonce_key = format!("/ucloud/recovery-nonces/{nonce_hash}");
    if !create_json_if_absent(state.store(), &nonce_key, &now).await? {
        return Err(CtlError::Unauthenticated(
            "recovery nonce has already been consumed".into(),
        ));
    }

    if payload.reset_elevation_auth {
        // Revoke all earlier standing certs and rotate `principal_id` BEFORE
        // minting the new recovery cert so even genesis/untracked prior certs
        // fail SPIFFE principal_id verification immediately and cannot race to
        // enroll a fresh elevation factor.
        revoke_all_user_certs(&state, &principal, now).await?;
        let auth_key =
            format!("/ucloud/elevation-auth/{}", principal.username);
        state.store().delete(&auth_key).await?;
        revoke_all_user_elevation_leases(&state, &principal.username, now)
            .await?;
        principal.principal_id = PrincipalId::new();
        put_json(
            state.store(),
            &format!("/ucloud/principals/{}", principal.username),
            &principal,
        )
        .await?;
        info!(
            username = %principal.username,
            "reset elevation auth factors, rotated principal_id to revoke all \
             prior certs, cleared lockout, and revoked active leases via \
             offline Org Root recovery"
        );
    }

    let cert = sign_user_csr(
        state.identity_ca(),
        state.root_ca_cert_pem(),
        &payload.csr_pem,
        &UserCertRequest {
            org_id: state.org_id(),
            principal_id: &principal.principal_id,
            username: &principal.username,
            kind: principal.kind,
            role: principal.role,
            ttl_days: state.config().pki.user_cert_ttl_days,
        },
    )?;
    record_issued_cert(
        &state,
        &cert,
        &principal.username,
        &principal.username,
        Some(principal.principal_id),
        None,
        vec![],
    )
    .await?;

    info!(
        username = %principal.username,
        serial = %cert.serial_hex,
        "recovered human org-admin certificate via offline Org Root proof"
    );
    Ok(Json(UserEnrollResponse {
        cert,
        manifest,
        k8s_namespace: principal.k8s_namespace,
    }))
}

async fn renew_self_cert(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<CertRenewRequest>,
) -> Result<Json<IssuedCertBundle>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::RenewSelfCert)?;
    if caller.kind == PrincipalKind::Service {
        return Err(CtlError::Forbidden(
            "service and node certificates cannot renew via user identity CA"
                .into(),
        ));
    }

    let principal: PrincipalRecord = get_json(
        state.store(),
        &format!("/ucloud/principals/{}", caller.username),
    )
    .await?
    .ok_or_else(|| {
        CtlError::Unauthenticated(format!(
            "unknown principal `{}`",
            caller.username
        ))
    })?;
    if principal.revoked {
        return Err(CtlError::Unauthenticated("principal is revoked".into()));
    }

    let cert = sign_user_csr(
        state.identity_ca(),
        state.root_ca_cert_pem(),
        &req.csr_pem,
        &UserCertRequest {
            org_id: state.org_id(),
            principal_id: &principal.principal_id,
            username: &principal.username,
            kind: principal.kind,
            role: principal.role,
            ttl_days: state.config().pki.user_cert_ttl_days,
        },
    )?;
    record_issued_cert(
        &state,
        &cert,
        &principal.username,
        &principal.username,
        Some(principal.principal_id),
        None,
        vec![],
    )
    .await?;
    Ok(Json(cert))
}

async fn revoke_user(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(username): Path<String>,
) -> Result<Json<RevokeResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageUsers)?;

    let _quota_guard = state.lock_quota_reconcile().await;
    state.clear_quota_user_dirty(&username).await;

    let key = format!("/ucloud/principals/{username}");
    let principal: PrincipalRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("user `{username}`")))?;
    let mut principal = principal;
    let now = Utc::now();
    principal.revoked = true;
    principal.revoked_at = Some(now);
    put_json(state.store(), &key, &principal).await?;

    // Immediately mark every certificate owned by this principal as revoked so
    // reusing the username later can never reactivate old client certs.
    let certs: Vec<IssuedCertRecord> =
        list_json(state.store(), "/ucloud/certs/").await?;
    for mut rec in certs {
        let same_principal = rec.owner_principal_id.as_ref()
            == Some(&principal.principal_id)
            || (rec.owner_principal_id.is_none()
                && rec.owner_username == username);
        if same_principal && rec.revoked_at.is_none() {
            rec.revoked_at = Some(now);
            put_json(
                state.store(),
                &format!("/ucloud/certs/{}", rec.serial_hex),
                &rec,
            )
            .await?;
        }
    }

    // Immediately revoke all workstation WireGuard devices owned by this
    // principal and remove them from the Global Manifest peer cache.
    let devices: Vec<WgDeviceRecord> =
        list_json(state.store(), "/ucloud/wg-devices/").await?;
    let mut wg_changed = false;
    for mut dev in devices {
        if dev.owner_username == username && !dev.revoked {
            dev.revoked = true;
            dev.revoked_at = Some(now);
            put_json(
                state.store(),
                &format!("/ucloud/wg-devices/{}", dev.device_id),
                &dev,
            )
            .await?;
            let _ = state.delete_peer_psks_for_peer(&dev.device_id).await;
            let _ = state.release_wireguard_ip(dev.wireguard_ip).await;
            wg_changed = true;
        }
    }
    if wg_changed {
        let _ = state.refresh_manifest_cache().await?;
    }

    // Immediately revoke any active elevation leases and delete stored step-up
    // auth material so a departed user's credentials can never survive reuse.
    revoke_all_user_elevation_leases(&state, &username, now).await?;
    state
        .store()
        .delete(&format!("/ucloud/elevation-auth/{username}"))
        .await?;

    // Immediately invalidate any cached Kubernetes kubeconfig tokens.
    revoke_user_k8s_access(state.kubeconfig(), &principal)
        .await
        .map_err(CtlError::Storage)?;

    Ok(Json(RevokeResponse {
        revoked: true,
        target: username,
    }))
}

async fn reinvite_user(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(username): Path<String>,
) -> Result<Json<CreateUserResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageUsers)?;

    let _quota_guard = state.lock_quota_reconcile().await;
    state.clear_quota_user_dirty(&username).await;

    let key = format!("/ucloud/principals/{username}");
    let principal: PrincipalRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("user `{username}`")))?;
    if principal.revoked {
        return Err(CtlError::Forbidden(format!(
            "principal `{username}` is revoked; create a new principal instead"
        )));
    }

    let (token, hash) = generate_secret_token();
    let token_rec = EnrollmentTokenRecord {
        token_id: Uuid::now_v7().to_string(),
        token_sha384_hex: hash.clone(),
        purpose: TokenPurpose::UserEnroll {
            principal_id: principal.principal_id.clone(),
            username: principal.username.clone(),
        },
        issued_by: caller.username,
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(24),
        consumed_at: None,
    };
    put_json(state.store(), &format!("/ucloud/tokens/{hash}"), &token_rec)
        .await?;

    let manifest = state.current_manifest().await?;
    let invite = UserInviteBundle {
        version: 1,
        manifest,
        username: principal.username.clone(),
        role: principal.role,
        kind: principal.kind,
        enroll_token: token,
    };
    let invite_compact = invite.to_compact_string()?;

    Ok(Json(CreateUserResponse {
        principal,
        invite,
        invite_compact,
    }))
}

async fn list_wg_devices(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<Vec<WgDeviceRecord>>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;
    let all: Vec<WgDeviceRecord> =
        list_json(state.store(), "/ucloud/wg-devices/").await?;
    let show_all = is_cluster_read_observer(&state, &caller).await;
    let filtered = if show_all {
        all
    } else {
        all.into_iter()
            .filter(|d| d.owner_username == caller.username)
            .collect()
    };
    Ok(Json(filtered))
}

async fn register_wg_device(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<RegisterWgDeviceRequest>,
) -> Result<Json<RegisterWgDeviceResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageOwnWgDevice)?;
    validate_dns_label(&req.device_name, "device_name")?;
    validate_wg_pubkey(&req.wireguard_pubkey)?;

    // Reuse an existing active device slot if the same principal re-registers
    // the same device name (e.g. rotating WG keys on the same laptop).
    let existing: Vec<WgDeviceRecord> =
        list_json(state.store(), "/ucloud/wg-devices/").await?;
    let (device_id, wg_ip) = if let Some(prev) =
        existing.into_iter().find(|d| {
            d.owner_username == caller.username
                && d.device_name == req.device_name
                && !d.revoked
        }) {
        (prev.device_id, prev.wireguard_ip)
    } else {
        let id = NodeId::new();
        let ip = state
            .allocate_wireguard_ip(&format!("wg-device:{id}"))
            .await?;
        (id, ip)
    };

    let device = WgDeviceRecord {
        device_id: device_id.clone(),
        owner_username: caller.username.clone(),
        device_name: req.device_name,
        wireguard_ip: wg_ip,
        wireguard_pubkey: req.wireguard_pubkey,
        revoked: false,
        created_at: Utc::now(),
        revoked_at: None,
    };
    put_json(
        state.store(),
        &format!("/ucloud/wg-devices/{device_id}"),
        &device,
    )
    .await?;

    let pq_psk_ciphertext_b64 = encapsulate_and_store_peer_psk(
        &state,
        &device_id,
        req.pq_encapsulation_key_b64.as_deref(),
    )
    .await?;

    let manifest = state.refresh_manifest_cache().await?;
    let mut relay_peers: Vec<_> = manifest
        .bootstrap_cache
        .wireguard_peers
        .iter()
        .filter(|p| p.is_relay)
        .cloned()
        .collect();
    // Place the live responding controller first so workstations pin primary
    // cluster CIDR routes (`AllowedIPs`) to a verified healthy HA relay.
    if let Some(self_id) = state.local_node_id() {
        relay_peers.sort_by_key(|p| usize::from(p.node_id != *self_id));
    }
    let net = &state.config().network;
    let routes = vec![
        net.wireguard_cidr.to_string(),
        net.service_cidr.to_string(),
        net.pod_cidr.to_string(),
    ];

    Ok(Json(RegisterWgDeviceResponse {
        device,
        wireguard_prefix_len: net.wireguard_cidr.prefix_len(),
        routes,
        relay_peers,
        pq_psk_ciphertext_b64,
        private_dns: Some(private_dns(state.config())),
        manifest,
    }))
}

async fn revoke_wg_device(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(device_id): Path<String>,
) -> Result<Json<RevokeResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    let key = format!("/ucloud/wg-devices/{device_id}");
    let mut dev: WgDeviceRecord =
        get_json(state.store(), &key).await?.ok_or_else(|| {
            CtlError::NotFound(format!("wg device `{device_id}`"))
        })?;
    authorize(
        &caller,
        &Action::RevokeWgDevice {
            owner_username: dev.owner_username.clone(),
        },
    )?;

    dev.revoked = true;
    dev.revoked_at = Some(Utc::now());
    put_json(state.store(), &key, &dev).await?;
    let _ = state.delete_peer_psks_for_peer(&dev.device_id).await;
    let _ = state.release_wireguard_ip(dev.wireguard_ip).await;
    let _ = state.refresh_manifest_cache().await?;

    Ok(Json(RevokeResponse {
        revoked: true,
        target: device_id,
    }))
}

async fn issue_kubeconfig(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<KubeconfigResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::RequestKubeconfig)?;

    let principal: PrincipalRecord = get_json(
        state.store(),
        &format!("/ucloud/principals/{}", caller.username),
    )
    .await?
    .ok_or_else(|| {
        CtlError::NotFound(format!("principal `{}`", caller.username))
    })?;
    if principal.revoked {
        return Err(CtlError::Unauthenticated("principal is revoked".into()));
    }

    let ttl_secs: u64 = 24 * 3600;
    let (effective_quota, _, _) =
        state.effective_quota_for_principal(&principal).await?;
    let token = issue_user_kubeconfig_token(
        state.kubeconfig(),
        &principal,
        &effective_quota,
        ttl_secs,
    )
    .await
    .map_err(CtlError::Storage)?;

    let server_url = format!("https://{}:6443", state.local_wg_ip());
    let kubeconfig_yaml = render_kubeconfig_yaml(
        &state.config().org_name,
        &principal.username,
        &principal.k8s_namespace,
        &server_url,
        state.root_ca_cert_pem(),
        &token,
    );

    Ok(Json(KubeconfigResponse {
        kubeconfig_yaml,
        server_url,
        namespace: principal.k8s_namespace,
        expires_in_secs: ttl_secs,
    }))
}

async fn load_caller_principal(
    state: &AppState,
    username: &str,
) -> Result<PrincipalRecord, CtlError> {
    let principal: PrincipalRecord =
        get_json(state.store(), &format!("/ucloud/principals/{username}"))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!("principal `{username}`"))
            })?;
    if principal.revoked {
        return Err(CtlError::Unauthenticated("principal is revoked".into()));
    }
    Ok(principal)
}

async fn get_elevation_auth_status(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<ElevationAuthStatusResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageOwnElevationAuth)?;
    let principal = load_caller_principal(&state, &caller.username).await?;
    let auth: StoredElevationAuth = get_json(
        state.store(),
        &format!("/ucloud/elevation-auth/{}", principal.username),
    )
    .await?
    .unwrap_or_default();
    let now = Utc::now();
    Ok(Json(ElevationAuthStatusResponse {
        username: principal.username.clone(),
        enrolled: auth.is_enrolled(),
        factors: auth.enrolled_factors(),
        eligible_roles: principal.eligible_elevation_roles(),
        locked_until: auth.active_lockout(now),
    }))
}

async fn cas_put_elevation_auth(
    state: &AppState,
    key: &str,
    expected_rev: i64,
    auth: &StoredElevationAuth,
) -> Result<bool, CtlError> {
    if expected_rev == 0 {
        create_json_if_absent(state.store(), key, auth).await
    } else {
        compare_and_put_json(state.store(), key, expected_rev, auth).await
    }
}

async fn begin_totp_enroll(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<BeginTotpEnrollResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageOwnElevationAuth)?;
    let principal = load_caller_principal(&state, &caller.username).await?;
    if !principal.is_admin_eligible() {
        return Err(CtlError::Forbidden(
            "principal is not eligible for admin elevation".into(),
        ));
    }

    let key = format!("/ucloud/elevation-auth/{}", principal.username);
    let (mut auth, rev) =
        get_json_with_rev::<StoredElevationAuth>(state.store(), &key)
            .await?
            .unwrap_or_default();
    if auth.is_enrolled() && caller.elevation_lease_id.is_none() {
        return Err(CtlError::Forbidden(
            "changing an already-enrolled elevation factor requires an active \
             `clu sudo` lease (or offline Org Root recovery)"
                .into(),
        ));
    }

    let (secret_b32, otpauth_uri) = generate_totp_enrollment(
        &state.config().org_name,
        &principal.username,
    );
    auth.pending_totp_secret_b32 = Some(secret_b32.clone());
    auth.updated_at = Some(Utc::now());
    if !cas_put_elevation_auth(&state, &key, rev, &auth).await? {
        return Err(CtlError::Conflict(
            "concurrent elevation auth update; please retry".into(),
        ));
    }

    Ok(Json(BeginTotpEnrollResponse {
        secret_b32,
        otpauth_uri,
    }))
}

async fn enroll_elevation_factor(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<EnrollElevationFactorRequest>,
) -> Result<Json<ElevationAuthStatusResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageOwnElevationAuth)?;
    let principal = load_caller_principal(&state, &caller.username).await?;
    if !principal.is_admin_eligible() {
        return Err(CtlError::Forbidden(
            "principal is not eligible for admin elevation".into(),
        ));
    }

    let key = format!("/ucloud/elevation-auth/{}", principal.username);
    let (mut auth, rev) =
        get_json_with_rev::<StoredElevationAuth>(state.store(), &key)
            .await?
            .unwrap_or_default();
    if auth.is_enrolled() && caller.elevation_lease_id.is_none() {
        return Err(CtlError::Forbidden(
            "modifying an already-enrolled elevation factor requires an \
             active `clu sudo` lease (or offline Org Root recovery)"
                .into(),
        ));
    }

    let now = Utc::now();
    match req.factor {
        ElevationFactorKind::Passphrase => {
            let pass = req.passphrase.clone().ok_or_else(|| {
                CtlError::BadRequest(
                    "passphrase is required for `passphrase` enrollment"
                        .into(),
                )
            })?;
            let hashed = hash_elevation_passphrase_async(pass)
                .await
                .map_err(CtlError::BadRequest)?;
            auth.passphrase = Some(hashed);
            auth.pending_totp_secret_b32 = None;
        }
        ElevationFactorKind::Totp => {
            let pending =
                auth.pending_totp_secret_b32.clone().ok_or_else(|| {
                    CtlError::BadRequest(
                        "call `/v1/elevation/auth/totp/begin` before \
                         confirming TOTP enrollment"
                            .into(),
                    )
                })?;
            let code = req.totp_code.as_deref().ok_or_else(|| {
                CtlError::BadRequest(
                    "6-digit `totp_code` is required to confirm TOTP \
                     enrollment"
                        .into(),
                )
            })?;
            let step = verify_totp_b32_code(&pending, code, now.timestamp())
                .ok_or_else(|| {
                CtlError::BadRequest(
                    "invalid TOTP verification code; check device clock \
                         and try again"
                        .into(),
                )
            })?;
            auth.totp = Some(StoredTotpSecret {
                secret_b32: pending,
                last_used_step: Some(step),
            });
            auth.pending_totp_secret_b32 = None;
        }
    }
    auth.record_success(now);
    if !cas_put_elevation_auth(&state, &key, rev, &auth).await? {
        return Err(CtlError::Conflict(
            "concurrent elevation auth update; please retry".into(),
        ));
    }
    info!(
        username = %principal.username,
        factor = %req.factor,
        "enrolled elevation step-up factor"
    );

    Ok(Json(ElevationAuthStatusResponse {
        username: principal.username.clone(),
        enrolled: auth.is_enrolled(),
        factors: auth.enrolled_factors(),
        eligible_roles: principal.eligible_elevation_roles(),
        locked_until: auth.active_lockout(now),
    }))
}

async fn verify_elevation_step_up(
    state: &AppState,
    username: &str,
    factor: ElevationFactorKind,
    credential: &str,
) -> Result<(), CtlError> {
    // Serialize per-user attempts locally so parallel guesses cannot race past
    // the 5-attempt lockout, AND enforce atomic etcd CAS for HA controllers.
    let user_lock = state.elevation_user_lock(username).await;
    let _guard = user_lock.lock().await;

    let key = format!("/ucloud/elevation-auth/{username}");
    let (mut auth, rev) =
        get_json_with_rev::<StoredElevationAuth>(state.store(), &key)
            .await?
            .unwrap_or_default();
    let now = Utc::now();
    if let Some(until) = auth.active_lockout(now) {
        return Err(CtlError::TooManyRequests(format!(
            "elevation locked until {} after too many failed attempts \
             (use `clu recovery admin-cert --reset-elevation` for offline \
             recovery)",
            until.to_rfc3339()
        )));
    }

    match verify_elevation_async(
        factor,
        auth.clone(),
        credential.to_string(),
        now,
    )
    .await
    {
        VerifyOutcome::Verified { matched_totp_step } => {
            if let (Some(step), Some(totp)) =
                (matched_totp_step, auth.totp.as_mut())
            {
                totp.last_used_step = Some(step);
            }
            auth.record_success(now);
            if !cas_put_elevation_auth(state, &key, rev, &auth).await? {
                // Return the same 401 status as an invalid credential so a
                // cross-controller CAS race can never serve as a passphrase
                // validity oracle.
                return Err(CtlError::Unauthenticated(
                    "invalid elevation credential".into(),
                ));
            }
            Ok(())
        }
        VerifyOutcome::NotEnrolled => Err(CtlError::BadRequest(format!(
            "elevation factor `{factor}` is not enrolled for `{username}`; \
             enroll with `clu sudo enroll`"
        ))),
        VerifyOutcome::Invalid(reason) => {
            let locked =
                record_elevation_failure_cas(state, &key, now).await?;
            if let Some(until) = locked {
                Err(CtlError::TooManyRequests(format!(
                    "{reason}; elevation locked until {}",
                    until.to_rfc3339()
                )))
            } else {
                Err(CtlError::Unauthenticated(reason))
            }
        }
    }
}

async fn record_elevation_failure_cas(
    state: &AppState,
    key: &str,
    now: chrono::DateTime<Utc>,
) -> Result<Option<chrono::DateTime<Utc>>, CtlError> {
    for _ in 0..8 {
        let (mut cur, rev) =
            get_json_with_rev::<StoredElevationAuth>(state.store(), key)
                .await?
                .unwrap_or_default();
        cur.record_failure(now);
        let locked = cur.active_lockout(now);
        if cas_put_elevation_auth(state, key, rev, &cur).await? {
            return Ok(locked);
        }
    }
    Err(CtlError::TooManyRequests(
        "too many concurrent elevation attempts; retry later".into(),
    ))
}

async fn create_elevation_lease(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<CreateElevationLeaseRequest>,
) -> Result<Json<CreateElevationLeaseResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ElevateSelf)?;
    let principal = load_caller_principal(&state, &caller.username).await?;
    if !principal.can_elevate_to(req.role) {
        return Err(CtlError::Forbidden(format!(
            "principal `{}` is not eligible to elevate to `{}`",
            principal.username, req.role
        )));
    }

    let ttl_secs = req.ttl_secs.unwrap_or(DEFAULT_ELEVATION_SHELL_TTL_SECS);
    if ttl_secs == 0 || ttl_secs > MAX_ELEVATION_TTL_SECS {
        return Err(CtlError::BadRequest(format!(
            "elevation TTL must be between 1s and {MAX_ELEVATION_TTL_SECS}s (60m)"
        )));
    }

    verify_elevation_step_up(
        &state,
        &principal.username,
        req.factor,
        &req.credential,
    )
    .await?;

    let lease_id = format!("el_{}", Uuid::now_v7().simple());
    let cert = sign_elevated_user_csr(
        state.identity_ca(),
        state.root_ca_cert_pem(),
        &req.csr_pem,
        &ElevatedUserCertRequest {
            org_id: state.org_id(),
            principal_id: &principal.principal_id,
            username: &principal.username,
            kind: principal.kind,
            elevated_role: req.role,
            lease_id: &lease_id,
            ttl_secs,
        },
    )?;

    let wants_k8s = req.include_kubeconfig
        && state.kubeconfig().is_some_and(std::path::Path::exists);
    let planned_sa = wants_k8s.then(|| elevated_lease_k8s_name(&lease_id));
    let planned_ns = wants_k8s.then(|| ELEVATION_K8S_NAMESPACE.to_string());

    // Persist the lease record BEFORE touching Kubernetes so a mid-flight
    // abort, crash, or concurrent user revocation can NEVER orphan an untracked
    // cluster-admin ServiceAccount.
    let now = Utc::now();
    let lease_key = format!("/ucloud/elevation-leases/{lease_id}");
    let mut lease = ElevationLeaseRecord {
        lease_id: lease_id.clone(),
        principal_id: principal.principal_id.clone(),
        username: principal.username.clone(),
        elevated_role: req.role,
        cert_serial_hex: cert.serial_hex.clone(),
        k8s_service_account: planned_sa.clone(),
        k8s_namespace: planned_ns.clone(),
        reason: req.reason.clone(),
        factor: req.factor,
        issued_at: now,
        expires_at: cert.expires_at,
        revoked_at: None,
    };
    put_json(state.store(), &lease_key, &lease).await?;

    let kubeconfig_yaml = if wants_k8s {
        provision_k8s_for_persisted_lease(
            &state, &lease_key, &mut lease, &principal, ttl_secs,
        )
        .await?
    } else {
        None
    };

    verify_lease_not_revoked_midflight(
        &state,
        &principal.username,
        &lease_key,
        &mut lease,
    )
    .await?;

    info!(
        lease_id = %lease_id,
        username = %principal.username,
        role = %req.role,
        factor = %req.factor,
        k8s_provisioned = kubeconfig_yaml.is_some(),
        expires_at = %lease.expires_at,
        "granted elevation lease"
    );

    Ok(Json(CreateElevationLeaseResponse {
        lease,
        cert,
        kubeconfig_yaml,
    }))
}

async fn verify_lease_not_revoked_midflight(
    state: &AppState,
    username: &str,
    lease_key: &str,
    lease: &mut ElevationLeaseRecord,
) -> Result<(), CtlError> {
    // Re-check principal and lease revocation after Argon2 + kubectl calls so
    // an account revoked mid-flight cannot receive a valid elevated token.
    let latest_principal = get_json::<PrincipalRecord>(
        state.store(),
        &format!("/ucloud/principals/{username}"),
    )
    .await?;
    let latest_lease =
        get_json::<ElevationLeaseRecord>(state.store(), lease_key).await?;
    let revoked_midflight = latest_principal.is_none_or(|p| p.revoked)
        || latest_lease.is_none_or(|l| l.revoked_at.is_some());
    if revoked_midflight {
        if let (Some(sa), Some(ns)) = (
            lease.k8s_service_account.clone(),
            lease.k8s_namespace.clone(),
        ) {
            if revoke_elevated_k8s_lease(state.kubeconfig(), &sa, &ns)
                .await
                .is_ok()
            {
                lease.k8s_service_account = None;
                lease.k8s_namespace = None;
            }
        }
        lease.revoked_at = Some(Utc::now());
        let _ = put_json(state.store(), lease_key, lease).await;
        return Err(CtlError::Unauthenticated(
            "principal or elevation lease was revoked during issuance".into(),
        ));
    }
    Ok(())
}

async fn provision_k8s_for_persisted_lease(
    state: &AppState,
    lease_key: &str,
    lease: &mut ElevationLeaseRecord,
    principal: &PrincipalRecord,
    ttl_secs: u64,
) -> Result<Option<String>, CtlError> {
    let (effective_quota, _, _) =
        state.effective_quota_for_principal(principal).await?;
    match issue_elevated_kubeconfig_token(
        state.kubeconfig(),
        &lease.lease_id,
        principal,
        &effective_quota,
        ttl_secs,
    )
    .await
    {
        Ok((_sa, _ns, token)) => {
            let server_url = format!("https://{}:6443", state.local_wg_ip());
            let kc_yaml = render_kubeconfig_yaml(
                &format!("{}-admin", state.config().org_name),
                &format!("{}-elevated", principal.username),
                &principal.k8s_namespace,
                &server_url,
                state.root_ca_cert_pem(),
                &token,
            );
            Ok(Some(kc_yaml))
        }
        Err(err) => {
            // If k3s is unhealthy, degrade gracefully and still grant the
            // ucloud-ctl elevation lease (without kubeconfig) so break-glass
            // `clu sudo -- clu cluster unseal` remains available!
            warn!(
                lease_id = %lease.lease_id,
                username = %principal.username,
                error = %err,
                "k3s elevated kubeconfig provisioning failed; granting \
                 ucloud-ctl lease without kubeconfig"
            );
            if let (Some(sa), Some(ns)) = (
                lease.k8s_service_account.clone(),
                lease.k8s_namespace.clone(),
            ) {
                if revoke_elevated_k8s_lease(state.kubeconfig(), &sa, &ns)
                    .await
                    .is_ok()
                {
                    lease.k8s_service_account = None;
                    lease.k8s_namespace = None;
                    let _ = put_json(state.store(), lease_key, lease).await;
                }
            }
            Ok(None)
        }
    }
}

async fn list_elevation_leases(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<ListElevationLeasesResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;
    let all: Vec<ElevationLeaseRecord> =
        list_json(state.store(), "/ucloud/elevation-leases/").await?;
    let now = Utc::now();
    let is_elevated_org_admin =
        caller.role == Role::OrgAdmin && caller.elevation_lease_id.is_some();
    let leases = all
        .into_iter()
        .filter(|l| l.revoked_at.is_none() && now < l.expires_at)
        .filter(|l| is_elevated_org_admin || l.username == caller.username)
        .collect();
    Ok(Json(ListElevationLeasesResponse { leases }))
}

async fn revoke_elevation_lease(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(lease_id): Path<String>,
) -> Result<Json<RevokeResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    let key = format!("/ucloud/elevation-leases/{lease_id}");
    let mut lease: ElevationLeaseRecord =
        get_json(state.store(), &key).await?.ok_or_else(|| {
            CtlError::NotFound(format!("elevation lease `{lease_id}`"))
        })?;
    let is_owner = lease.username == caller.username;
    let is_elevated_org_admin =
        caller.role == Role::OrgAdmin && caller.elevation_lease_id.is_some();
    if !is_owner && !is_elevated_org_admin {
        return Err(CtlError::Forbidden(
            "only the lease owner or an elevated org-admin may revoke a lease"
                .into(),
        ));
    }
    let mut mutated = false;
    if lease.revoked_at.is_none() {
        lease.revoked_at = Some(Utc::now());
        put_json(state.store(), &key, &lease).await?;
        mutated = true;
    }
    if let (Some(sa), Some(ns)) = (
        lease.k8s_service_account.clone(),
        lease.k8s_namespace.clone(),
    ) {
        revoke_elevated_k8s_lease(state.kubeconfig(), &sa, &ns)
            .await
            .map_err(CtlError::Storage)?;
        lease.k8s_service_account = None;
        lease.k8s_namespace = None;
        put_json(state.store(), &key, &lease).await?;
        mutated = true;
    }
    if mutated {
        info!(
            lease_id = %lease_id,
            actor = %caller.username,
            "revoked elevation lease"
        );
    }
    Ok(Json(RevokeResponse {
        revoked: true,
        target: lease_id,
    }))
}

async fn revoke_all_user_certs(
    state: &AppState,
    principal: &PrincipalRecord,
    now: chrono::DateTime<Utc>,
) -> Result<(), CtlError> {
    let certs: Vec<IssuedCertRecord> =
        list_json(state.store(), "/ucloud/certs/").await?;
    for mut rec in certs {
        let same_principal = rec.owner_principal_id.as_ref()
            == Some(&principal.principal_id)
            || (rec.owner_principal_id.is_none()
                && rec.owner_username == principal.username);
        if same_principal && rec.revoked_at.is_none() {
            rec.revoked_at = Some(now);
            put_json(
                state.store(),
                &format!("/ucloud/certs/{}", rec.serial_hex),
                &rec,
            )
            .await?;
        }
    }
    Ok(())
}

async fn revoke_all_user_elevation_leases(
    state: &AppState,
    username: &str,
    now: chrono::DateTime<Utc>,
) -> Result<(), CtlError> {
    let leases = list_json::<ElevationLeaseRecord>(
        state.store(),
        "/ucloud/elevation-leases/",
    )
    .await?;
    for mut lease in leases {
        if lease.username != username {
            continue;
        }
        let lease_key = format!("/ucloud/elevation-leases/{}", lease.lease_id);
        if lease.revoked_at.is_none() {
            lease.revoked_at = Some(now);
            put_json(state.store(), &lease_key, &lease).await?;
        }
        if let (Some(sa), Some(ns)) = (
            lease.k8s_service_account.clone(),
            lease.k8s_namespace.clone(),
        ) {
            if revoke_elevated_k8s_lease(state.kubeconfig(), &sa, &ns)
                .await
                .is_ok()
            {
                lease.k8s_service_account = None;
                lease.k8s_namespace = None;
                put_json(state.store(), &lease_key, &lease).await?;
            }
        }
    }
    Ok(())
}

async fn list_nodes(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<Vec<NodeRecord>>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;
    let mut nodes = state.load_merged_nodes().await?;
    let now = Utc::now();
    let self_id = state.local_node_id();
    for n in &mut nodes {
        n.state = effective_node_state(n, now, self_id);
    }
    Ok(Json(nodes))
}

async fn create_node(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<CreateNodeRequest>,
) -> Result<Json<CreateNodeResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageNodes)?;
    validate_dns_label(&req.hostname, "hostname")?;
    reject_reserved_infra_name(&req.hostname, "hostname")?;
    if let Some(ep) = &req.endpoint {
        validate_wg_endpoint(ep)?;
    }

    if req.role == NodeRole::Controller {
        let manifest = state.current_manifest().await?;
        if manifest.authoritative.governance.ha_mode == HaMode::SingleNode {
            return Err(CtlError::BadRequest(
                "Cluster 0 is in single-node mode; run `clu sudo -- clu \
                 cluster enable-ha` before adding controller nodes"
                    .into(),
            ));
        }
    }

    let existing_nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    if existing_nodes
        .iter()
        .any(|n| n.hostname == req.hostname && n.state != NodeState::Revoked)
    {
        return Err(CtlError::Conflict(format!(
            "active node with hostname `{}` already exists",
            req.hostname
        )));
    }

    if let Some(site) = &req.site {
        ucloud_core::validate_site_name(site)
            .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    }
    let node_id = NodeId::new();
    let wg_ip = state
        .allocate_wireguard_ip(&format!("node:{node_id}"))
        .await?;
    let node = NodeRecord {
        node_id: node_id.clone(),
        cluster_id: state.cluster0_id().clone(),
        hostname: req.hostname.clone(),
        role: req.role,
        state: NodeState::Pending,
        site: req.site.unwrap_or_else(ucloud_core::default_node_site),
        wireguard_ip: wg_ip,
        wireguard_pubkey: String::new(),
        endpoint: req.endpoint,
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
    put_json(state.store(), &format!("/ucloud/nodes/{node_id}"), &node)
        .await?;

    let (token, hash) = generate_secret_token();
    let token_rec = EnrollmentTokenRecord {
        token_id: Uuid::now_v7().to_string(),
        token_sha384_hex: hash.clone(),
        purpose: TokenPurpose::NodeJoin {
            node_id: node_id.clone(),
            hostname: req.hostname.clone(),
            role: req.role,
            assigned_wg_ip: wg_ip,
        },
        issued_by: caller.username,
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(24),
        consumed_at: None,
    };
    put_json(state.store(), &format!("/ucloud/tokens/{hash}"), &token_rec)
        .await?;

    let manifest = state.current_manifest().await?;
    let join_bundle = NodeJoinBundle {
        version: 1,
        manifest,
        node_id: node_id.clone(),
        hostname: req.hostname,
        role: req.role,
        assigned_wg_ip: wg_ip,
        wireguard_prefix_len: state
            .config()
            .network
            .wireguard_cidr
            .prefix_len(),
        wireguard_port: state.config().network.wireguard_port,
        keep_breakglass_ssh: req.keep_breakglass_ssh,
        join_token: token,
    };
    Ok(Json(CreateNodeResponse {
        node_id,
        join_bundle,
    }))
}

async fn join_node(
    State(state): State<AppState>,
    Json(req): Json<NodeJoinRequest>,
) -> Result<Json<NodeJoinResponse>, CtlError> {
    let hash = hash_token_sha384(&req.join_token);
    let token_key = format!("/ucloud/tokens/{hash}");
    let (mut token_rec, cas_rev): (EnrollmentTokenRecord, i64) =
        get_json_with_rev(state.store(), &token_key)
            .await?
            .ok_or_else(|| {
                CtlError::Unauthenticated("invalid node join token".into())
            })?;

    if token_rec.consumed_at.is_some() || token_rec.expires_at < Utc::now() {
        return Err(CtlError::Unauthenticated(
            "node join token is expired or already consumed".into(),
        ));
    }

    let TokenPurpose::NodeJoin {
        node_id,
        hostname,
        assigned_wg_ip,
        ..
    } = token_rec.purpose.clone()
    else {
        return Err(CtlError::BadRequest(
            "token is not a node join token".into(),
        ));
    };
    validate_wg_pubkey(&req.wireguard_pubkey)?;
    if let Some(ep) = &req.endpoint {
        validate_wg_endpoint(ep)?;
    }

    let node_key = format!("/ucloud/nodes/{node_id}");
    let mut node: NodeRecord = get_json(state.store(), &node_key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::Forbidden("node has been revoked".into()));
    }

    // Consume single-use join token atomically via etcd CAS BEFORE signing.
    token_rec.consumed_at = Some(Utc::now());
    if !compare_and_put_json(state.store(), &token_key, cas_rev, &token_rec)
        .await?
    {
        return Err(CtlError::Unauthenticated(
            "node join token was already consumed".into(),
        ));
    }

    let dns_names = vec![
        hostname.clone(),
        format!("{hostname}.nodes.{}", state.config().org_domain),
    ];
    let ip_addrs = vec![std::net::IpAddr::V4(assigned_wg_ip)];
    let node_cert = sign_infra_csr(
        state.infra_ca(),
        state.root_ca_cert_pem(),
        &req.csr_pem,
        &InfraCertRequest {
            org_id: state.org_id(),
            common_name: &hostname,
            spiffe_path: &format!("node/{node_id}"),
            dns_names: &dns_names,
            ip_addrs: &ip_addrs,
            ttl_days: state.config().pki.node_cert_ttl_days,
            client_auth: true,
        },
    )?;

    node.wireguard_pubkey = req.wireguard_pubkey;
    if req.endpoint.is_some() {
        node.endpoint = req.endpoint;
    }
    node.capabilities = req.capabilities;
    node.state = NodeState::Ready;
    node.last_seen = Utc::now();
    put_json(state.store(), &node_key, &node).await?;

    record_node_cert(&state, &node_cert, &node, dns_names).await?;

    let pq_psk_ciphertext_b64 = encapsulate_and_store_peer_psk(
        &state,
        &node.node_id,
        req.pq_encapsulation_key_b64.as_deref(),
    )
    .await?;

    let manifest = state.refresh_manifest_cache().await?;
    let k3s_token = load_k3s_join_token(&state, node.role).await?;
    let k3s_server_url = format!("https://{}:6443", state.local_wg_ip());
    let wireguard_peers = manifest.bootstrap_cache.wireguard_peers.clone();

    Ok(Json(NodeJoinResponse {
        node,
        node_cert,
        manifest,
        wireguard_peers,
        k3s_server_url,
        k3s_token,
        pq_psk_ciphertext_b64,
    }))
}

async fn load_k3s_join_token(
    state: &AppState,
    role: NodeRole,
) -> Result<String, CtlError> {
    if role == NodeRole::Worker {
        Ok(get_json(state.store(), "/ucloud/k3s_agent_token")
            .await?
            .filter(|s: &String| !s.is_empty())
            .unwrap_or_default())
    } else {
        Ok(get_json(state.store(), "/ucloud/k3s_token")
            .await?
            .unwrap_or_default())
    }
}

async fn node_heartbeat(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<NodeHeartbeatRequest>,
) -> Result<Json<NodeHeartbeatResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::NodeHeartbeat {
            node_id: node_id.clone(),
        },
    )?;

    let key = format!("/ucloud/nodes/{node_id}");
    let mut node: NodeRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::Forbidden("node is revoked".into()));
    }

    let now = Utc::now();
    let status_rec = NodeStatusRecord {
        node_id: node.node_id.clone(),
        capabilities: req.capabilities,
        last_seen: now,
        boot_id: req.boot_id,
        reboot_required: req.reboot_required,
        reboot_required_pkgs: req.reboot_required_pkgs,
        k3s_ready: req.k3s_ready,
    };
    // Write high-frequency telemetry strictly to `/ucloud/node-status/` so
    // heartbeats never overwrite concurrent node revocations on `/ucloud/nodes/`.
    put_json(
        state.store(),
        &format!("/ucloud/node-status/{node_id}"),
        &status_rec,
    )
    .await?;

    let orig_ctrl = (
        node.state,
        node.cordoned,
        node.reboot_requested_at,
        node.reboot_force,
    );
    merge_node_status(&mut node, &status_rec);

    let decision = evaluate_reboot_for_heartbeat(
        &state,
        &mut node,
        req.k3s_ready,
        now,
        DEFAULT_REBOOT_TIMEOUT_SECS,
    )
    .await?;
    let next_ctrl = (
        node.state,
        node.cordoned,
        node.reboot_requested_at,
        node.reboot_force,
    );
    if next_ctrl != orig_ctrl {
        update_node_control_fields_cas(&state, &key, next_ctrl).await?;
    }

    if req.k3s_ready && state.kubeconfig().is_some() {
        let bg_state = state.clone();
        let bg_node_id = node.node_id.clone();
        let bg_hostname = node.hostname.clone();
        let bg_site = node.site.clone();
        let bg_caps = node.capabilities.clone();
        tokio::spawn(async move {
            bg_state
                .maybe_reconcile_node_labels(
                    &bg_node_id,
                    &bg_hostname,
                    &bg_site,
                    &bg_caps,
                )
                .await;
            bg_state.maybe_reconcile_default_user_quotas().await;
        });
    }

    let manifest = state.current_manifest().await?;
    let wireguard_peers = manifest.bootstrap_cache.wireguard_peers.clone();
    let peer_psks = state.load_peer_psks(&node_id).await?;
    let promotion =
        load_heartbeat_promotion_directive(&state, &node_id).await?;
    let (upgrade, distro_phase) = resolve_heartbeat_upgrade_directives(
        &state,
        &node_id,
        now,
        promotion.is_some()
            || decision.lease_granted
            || decision.lock_id.is_some(),
    )
    .await?;
    Ok(Json(NodeHeartbeatResponse {
        manifest,
        wireguard_peers,
        peer_psks,
        reboot_lease_granted: decision.lease_granted,
        reboot_lock_id: decision.lock_id,
        maintenance_policy: Some(state.config().maintenance.clone()),
        promotion,
        upgrade,
        distro_phase,
    }))
}

async fn resolve_heartbeat_upgrade_directives(
    state: &AppState,
    node_id: &str,
    now: chrono::DateTime<Utc>,
    busy: bool,
) -> Result<
    (
        Option<ucloud_api::HeartbeatUpgradeDirective>,
        Option<ucloud_api::HeartbeatDistroDirective>,
    ),
    CtlError,
> {
    if busy {
        return Ok((None, None));
    }
    let upgrade = evaluate_upgrade_for_heartbeat(state, node_id, now).await?;
    let distro_phase = if upgrade.is_none() {
        evaluate_distro_tx_for_heartbeat(state, node_id, now).await?
    } else {
        None
    };
    Ok((upgrade, distro_phase))
}

async fn renew_node_cert(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<CertRenewRequest>,
) -> Result<Json<IssuedCertBundle>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::RenewNodeCert {
            node_id: node_id.clone(),
        },
    )?;

    let key = format!("/ucloud/nodes/{node_id}");
    let node: NodeRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::Forbidden("node is revoked".into()));
    }

    let dns_names = vec![
        node.hostname.clone(),
        format!("{}.nodes.{}", node.hostname, state.config().org_domain),
    ];
    let ip_addrs = vec![std::net::IpAddr::V4(node.wireguard_ip)];
    let cert = sign_infra_csr(
        state.infra_ca(),
        state.root_ca_cert_pem(),
        &req.csr_pem,
        &InfraCertRequest {
            org_id: state.org_id(),
            common_name: &node.hostname,
            spiffe_path: &format!("node/{node_id}"),
            dns_names: &dns_names,
            ip_addrs: &ip_addrs,
            ttl_days: state.config().pki.node_cert_ttl_days,
            client_auth: true,
        },
    )?;
    record_node_cert(&state, &cert, &node, dns_names).await?;
    info!(
        node = %node.hostname,
        serial = %cert.serial_hex,
        "rotated node mTLS certificate"
    );
    Ok(Json(cert))
}

async fn request_node_reboot(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<NodeRebootRequest>,
) -> Result<Json<NodeRebootResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::ApplyMaintenance {
            target_node_count: 1,
        },
    )?;

    let key = format!("/ucloud/nodes/{node_id}");
    let mut node: NodeRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::Forbidden("node is revoked".into()));
    }
    node.reboot_requested_at = Some(Utc::now());
    node.reboot_force = req.force;
    put_json(state.store(), &key, &node).await?;
    info!(
        node = %node.hostname,
        by = %caller.username,
        force = req.force,
        reason = ?req.reason,
        "scheduled coordinated node reboot"
    );
    Ok(Json(NodeRebootResponse {
        node_id: node.node_id,
        hostname: node.hostname,
        scheduled: true,
        force: req.force,
    }))
}

async fn get_maintenance_status(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<MaintenanceStatusResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let policy = state.config().maintenance.clone();
    let now = Utc::now();
    let maint_state = load_maintenance_state(&state).await?;
    let active_locks = list_reboot_locks(&state).await?;
    let nodes = state.load_merged_nodes().await?;
    let pending_reboot_nodes = nodes
        .into_iter()
        .filter(|n| {
            n.state != NodeState::Revoked
                && (n.reboot_required || n.reboot_requested_at.is_some())
        })
        .map(|n| n.hostname)
        .collect();

    Ok(Json(MaintenanceStatusResponse {
        in_window_now: policy.is_in_window(now),
        policy,
        state: maint_state,
        active_locks,
        pending_reboot_nodes,
    }))
}

async fn pause_maintenance(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<PauseMaintenanceRequest>,
) -> Result<Json<MaintenanceState>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::ApplyMaintenance {
            target_node_count: 1,
        },
    )?;

    let maint_state = MaintenanceState {
        paused: true,
        pause_reason: Some(
            req.reason
                .unwrap_or_else(|| "paused by administrator".to_string()),
        ),
        paused_by: Some(caller.username),
        paused_at: Some(Utc::now()),
    };
    put_json(state.store(), MAINTENANCE_STATE_KEY, &maint_state).await?;
    Ok(Json(maint_state))
}

async fn resume_maintenance(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<ResumeMaintenanceRequest>,
) -> Result<Json<MaintenanceState>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::ApplyMaintenance {
            target_node_count: 1,
        },
    )?;

    let maint_state = MaintenanceState::default();
    put_json(state.store(), MAINTENANCE_STATE_KEY, &maint_state).await?;
    if req.clear_locks {
        let locks = list_reboot_locks(&state).await?;
        for lock in locks {
            let _ =
                uncordon_k8s_node(state.kubeconfig(), &lock.hostname).await;
            let _ = state.store().delete(&lock_key(&lock.node_id)).await;
            let node_key = format!("/ucloud/nodes/{}", lock.node_id);
            if let Some(mut node) =
                get_json::<NodeRecord>(state.store(), &node_key).await?
            {
                node.cordoned = false;
                node.reboot_requested_at = None;
                node.reboot_force = false;
                if node.state == NodeState::Draining {
                    node.state = NodeState::Ready;
                }
                put_json(state.store(), &node_key, &node).await?;
            }
        }
    }
    Ok(Json(maint_state))
}

async fn revoke_node(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
) -> Result<Json<RevokeResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageNodes)?;

    let key = format!("/ucloud/nodes/{node_id}");
    let node: NodeRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.role == NodeRole::Controller {
        return Err(CtlError::BadRequest(format!(
            "controller `{node_id}` holds online CAs and etcd Raft membership; \
             revoke it via the Org-Root-signed `/v1/controllers/{node_id}/revoke` \
             ceremony (`clu sudo -- clu node revoke {node_id}`)"
        )));
    }
    retire_worker(&state, &node.node_id).await?;
    Ok(Json(RevokeResponse {
        revoked: true,
        target: node_id,
    }))
}

/// Takes a worker out of the cluster: revokes its keys and certificates and
/// deletes it from Kubernetes.
///
/// Returns `false` if it was already revoked. Only the caller that revokes it
/// cleans up, because its address may belong to another node soon after.
pub(crate) async fn retire_worker(
    state: &AppState,
    node_id: &NodeId,
) -> Result<bool, CtlError> {
    let Some(node) = mark_worker_revoked(state, node_id).await? else {
        return Ok(false);
    };
    let _ = state
        .store()
        .delete(&format!("/ucloud/node-status/{node_id}"))
        .await;
    let _ = state.store().delete(&lock_key(&node.node_id)).await;
    let _ = state.delete_peer_psks_for_peer(&node.node_id).await;
    let _ = state.release_wireguard_ip(node.wireguard_ip).await;
    let _ = revoke_node_certs(state, &node).await;
    let _ = delete_k8s_node(state.kubeconfig(), &node.hostname).await;
    let _ = state.refresh_manifest_cache().await?;
    let all_nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    sync_controller_acme_endpoints(state, &all_nodes).await;
    Ok(true)
}

async fn mark_worker_revoked(
    state: &AppState,
    node_id: &NodeId,
) -> Result<Option<NodeRecord>, CtlError> {
    let key = format!("/ucloud/nodes/{node_id}");
    for _ in 0..8 {
        let Some((mut node, rev)) =
            get_json_with_rev::<NodeRecord>(state.store(), &key).await?
        else {
            return Ok(None);
        };
        // A worker can be promoted while its removal is being decided.
        if node.state == NodeState::Revoked || node.role != NodeRole::Worker {
            return Ok(None);
        }
        node.state = NodeState::Revoked;
        if compare_and_put_json(state.store(), &key, rev, &node).await? {
            return Ok(Some(node));
        }
    }
    Err(CtlError::Conflict(format!(
        "node `{node_id}` kept changing; try again"
    )))
}

async fn list_certs(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<Vec<IssuedCertRecord>>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;
    let all: Vec<IssuedCertRecord> =
        list_json(state.store(), "/ucloud/certs/").await?;
    let show_all = is_cluster_read_observer(&state, &caller).await;
    let filtered = if show_all {
        all
    } else {
        all.into_iter()
            .filter(|c| c.owner_username == caller.username)
            .collect()
    };
    Ok(Json(filtered))
}

pub(crate) async fn is_cluster_read_observer(
    state: &AppState,
    caller: &CallerIdentity,
) -> bool {
    if caller.role >= Role::Operator {
        return true;
    }
    if caller.kind != PrincipalKind::Human {
        return false;
    }
    get_json::<PrincipalRecord>(
        state.store(),
        &format!("/ucloud/principals/{}", caller.username),
    )
    .await
    .ok()
    .flatten()
    .is_some_and(|p| p.is_admin_eligible() || p.role == Role::Operator)
}

async fn issue_service_cert(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<IssueServiceCertRequest>,
) -> Result<Json<IssuedCertBundle>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(
        &caller,
        &Action::IssueServiceCert {
            dns_names: req.dns_names.clone(),
        },
    )?;
    reject_reserved_infra_name(&req.common_name, "common_name")?;
    if !req
        .dns_names
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&req.common_name))
    {
        return Err(CtlError::Forbidden(format!(
            "common_name `{}` must match one of the authorized dns_names",
            req.common_name
        )));
    }
    if !req.ip_addrs.is_empty() && caller.role < Role::ClusterAdmin {
        return Err(CtlError::Forbidden(
            "only cluster-admin or org-admin may mint certificates with IP SANs"
                .into(),
        ));
    }

    let max_ttl = state.config().pki.service_cert_ttl_days;
    let ttl_days = req.ttl_days.unwrap_or(max_ttl).min(max_ttl).max(1);
    let cert = sign_infra_csr(
        state.infra_ca(),
        state.root_ca_cert_pem(),
        &req.csr_pem,
        &InfraCertRequest {
            org_id: state.org_id(),
            common_name: &req.common_name,
            spiffe_path: &format!(
                "service/{}/{}",
                caller.username, req.common_name
            ),
            dns_names: &req.dns_names,
            ip_addrs: &req.ip_addrs,
            ttl_days,
            client_auth: false,
        },
    )?;
    record_issued_cert(
        &state,
        &cert,
        &req.common_name,
        &caller.username,
        None,
        None,
        req.dns_names,
    )
    .await?;
    Ok(Json(cert))
}

async fn revoke_cert(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(serial): Path<String>,
) -> Result<Json<RevokeResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    let canonical = canonicalize_serial_hex(&serial);
    let (key, mut rec) = if let Some(r) = get_json::<IssuedCertRecord>(
        state.store(),
        &format!("/ucloud/certs/{serial}"),
    )
    .await?
    {
        (format!("/ucloud/certs/{serial}"), r)
    } else if let Some(r) = get_json::<IssuedCertRecord>(
        state.store(),
        &format!("/ucloud/certs/{canonical}"),
    )
    .await?
    {
        (format!("/ucloud/certs/{canonical}"), r)
    } else {
        return Err(CtlError::NotFound(format!("cert `{serial}`")));
    };
    authorize(
        &caller,
        &Action::RevokeServiceCert {
            owner_username: rec.owner_username.clone(),
        },
    )?;
    rec.revoked_at = Some(Utc::now());
    put_json(state.store(), &key, &rec).await?;
    Ok(Json(RevokeResponse {
        revoked: true,
        target: rec.serial_hex,
    }))
}

/// Normalizes a certificate serial from either colon-separated (`aa:bb:...`)
/// or colonless hex (`AABB...`, as output by `openssl x509 -serial`) into
/// lowercase colon-separated hex.
fn canonicalize_serial_hex(raw: &str) -> String {
    let hex_only: String = raw
        .trim()
        .chars()
        .filter(|&c| c != ':' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex_only.len() >= 2
        && hex_only.len().is_multiple_of(2)
        && hex_only.bytes().all(|b| b.is_ascii_hexdigit())
    {
        hex_only
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(":")
    } else {
        raw.trim().to_ascii_lowercase()
    }
}

async fn update_node_control_fields_cas(
    state: &AppState,
    key: &str,
    fields: (NodeState, bool, Option<chrono::DateTime<Utc>>, bool),
) -> Result<(), CtlError> {
    for _ in 0..6 {
        let Some((mut cur, rev)) =
            get_json_with_rev::<NodeRecord>(state.store(), key).await?
        else {
            return Ok(());
        };
        if cur.state == NodeState::Revoked {
            return Ok(());
        }
        cur.state = fields.0;
        cur.cordoned = fields.1;
        cur.reboot_requested_at = fields.2;
        cur.reboot_force = fields.3;
        if compare_and_put_json(state.store(), key, rev, &cur).await? {
            return Ok(());
        }
    }
    Ok(())
}

async fn record_node_cert(
    state: &AppState,
    bundle: &IssuedCertBundle,
    node: &NodeRecord,
    dns_names: Vec<String>,
) -> Result<(), CtlError> {
    record_issued_cert(
        state,
        bundle,
        &node.hostname,
        "system:nodes",
        None,
        Some(node.node_id.clone()),
        dns_names,
    )
    .await
}

async fn record_issued_cert(
    state: &AppState,
    bundle: &IssuedCertBundle,
    subject_cn: &str,
    owner_username: &str,
    owner_principal_id: Option<PrincipalId>,
    owner_node_id: Option<NodeId>,
    dns_names: Vec<String>,
) -> Result<(), CtlError> {
    let rec = IssuedCertRecord {
        serial_hex: bundle.serial_hex.clone(),
        subject_cn: subject_cn.to_string(),
        owner_username: owner_username.to_string(),
        owner_principal_id,
        owner_node_id,
        dns_names,
        issued_at: Utc::now(),
        expires_at: bundle.expires_at,
        revoked_at: None,
    };
    put_json(
        state.store(),
        &format!("/ucloud/certs/{}", rec.serial_hex),
        &rec,
    )
    .await
}

/// Cascades revocation onto all active node mTLS certificates owned by `node`
/// (matching exact `owner_node_id`, plus legacy records without `owner_node_id`
/// matching `system:nodes` + `subject_cn`).
async fn revoke_node_certs(
    state: &AppState,
    node: &NodeRecord,
) -> Result<(), CtlError> {
    let all_certs: Vec<IssuedCertRecord> =
        list_json(state.store(), "/ucloud/certs/").await?;
    let now = Utc::now();
    for mut cert in all_certs {
        if cert.revoked_at.is_some() {
            continue;
        }
        let matches = cert.owner_node_id.as_ref() == Some(&node.node_id)
            || (cert.owner_node_id.is_none()
                && cert.owner_username == "system:nodes"
                && cert.subject_cn == node.hostname);
        if matches {
            cert.revoked_at = Some(now);
            put_json(
                state.store(),
                &format!("/ucloud/certs/{}", cert.serial_hex),
                &cert,
            )
            .await?;
        }
    }
    Ok(())
}

async fn encapsulate_and_store_peer_psk(
    state: &AppState,
    peer_id: &NodeId,
    ek_b64: Option<&str>,
) -> Result<Option<String>, CtlError> {
    let Some(ek_b64) = ek_b64 else {
        return Ok(None);
    };
    let (ct, psk) = encapsulate_wg_psk(ek_b64)?;
    let all_nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    for ctrl in all_nodes.iter().filter(|n| {
        n.role == NodeRole::Controller
            && n.state != NodeState::Revoked
            && &n.node_id != peer_id
    }) {
        state.store_peer_psk(&ctrl.node_id, peer_id, &psk).await?;
    }
    Ok(Some(ct))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ucloud_api::{build_mtls_client, build_pinned_client, AcmeDirectory};
    use ucloud_bundle::{init_organization, InitArtifacts};
    use ucloud_core::{ClusterConfig, NodeRole};
    use ucloud_pki::{generate_p384_csr, PqPskKeypair, WireGuardKeypair};

    use crate::store::MemoryStore;

    use super::*;

    struct TestServer {
        base: String,
        init: InitArtifacts,
        standing_admin: reqwest::Client,
        admin: reqwest::Client,
        pinned: reqwest::Client,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn spawn_raw_test_server() -> TestServer {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let store = Arc::new(MemoryStore::default());
        let state =
            AppState::seed_from_bundle(store, &init.bootstrap_bundle, None)
                .await
                .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("https://127.0.0.1:{}", addr.port());
        let handle = tokio::spawn(async move {
            let _ = serve_tls(listener, state).await;
        });

        let ca = init.manifest.ca_bundle_pem();
        let standing_admin = build_mtls_client(
            &ca,
            &init.admin_cert.chain_pem,
            init.admin_cert.key_pem.as_deref().unwrap(),
        )
        .unwrap();
        let pinned = build_pinned_client(&ca).unwrap();
        TestServer {
            base,
            init,
            admin: standing_admin.clone(),
            standing_admin,
            pinned,
            handle,
        }
    }

    async fn spawn_test_server() -> TestServer {
        let mut srv = spawn_raw_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();
        let pass = "test-sudo-elevation-passphrase";
        let enroll_resp = srv
            .standing_admin
            .post(format!("{}/v1/elevation/auth/enroll", srv.base))
            .json(&EnrollElevationFactorRequest {
                factor: ElevationFactorKind::Passphrase,
                passphrase: Some(pass.to_string()),
                totp_code: None,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(enroll_resp.status(), reqwest::StatusCode::OK);

        let (csr_pem, key_pem) = generate_p384_csr("alice", &[], &[]).unwrap();
        let lease_resp: CreateElevationLeaseResponse = srv
            .standing_admin
            .post(format!("{}/v1/elevation/leases", srv.base))
            .json(&CreateElevationLeaseRequest {
                role: Role::OrgAdmin,
                ttl_secs: Some(1800),
                reason: Some("test server elevated admin".into()),
                factor: ElevationFactorKind::Passphrase,
                credential: pass.to_string(),
                csr_pem,
                include_kubeconfig: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        srv.admin =
            build_mtls_client(&ca, &lease_resp.cert.chain_pem, &key_pem)
                .unwrap();
        srv
    }

    #[tokio::test]
    async fn mtls_user_enroll_service_cert_and_revocation() {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();

        let created: CreateUserResponse = srv
            .admin
            .post(format!("{}/v1/users", srv.base))
            .json(&CreateUserRequest {
                username: "bob".to_string(),
                email: Some("bob@acme.test".to_string()),
                kind: PrincipalKind::Human,
                role: Role::Developer,
                constraints: PolicyConstraints::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(created.principal.k8s_namespace, "u-bob");

        let (bob_csr, bob_key) = generate_p384_csr("bob", &[], &[]).unwrap();
        let enrolled: UserEnrollResponse = srv
            .pinned
            .post(format!("{}/v1/enroll/user", srv.base))
            .json(&UserEnrollRequest {
                enroll_token: created.invite.enroll_token.clone(),
                csr_pem: bob_csr,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        enrolled.manifest.verify().unwrap();

        // Single-use invite replay must be rejected.
        let replay = srv
            .pinned
            .post(format!("{}/v1/enroll/user", srv.base))
            .json(&UserEnrollRequest {
                enroll_token: created.invite.enroll_token.clone(),
                csr_pem: "ignored".to_string(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Developer may mint certs in own namespace, never in alice's.
        let bob = build_mtls_client(&ca, &enrolled.cert.chain_pem, &bob_key)
            .unwrap();
        let (svc_csr, _) = generate_p384_csr(
            "api.bob.svc.acme.ucloud",
            &["api.bob.svc.acme.ucloud".to_string()],
            &[],
        )
        .unwrap();
        let ok = bob
            .post(format!("{}/v1/certs/service", srv.base))
            .json(&IssueServiceCertRequest {
                common_name: "api.bob.svc.acme.ucloud".to_string(),
                dns_names: vec!["api.bob.svc.acme.ucloud".to_string()],
                ip_addrs: vec![],
                csr_pem: svc_csr.clone(),
                ttl_days: Some(7),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::OK);

        let forbidden = bob
            .post(format!("{}/v1/certs/service", srv.base))
            .json(&IssueServiceCertRequest {
                common_name: "api.alice.svc.acme.ucloud".to_string(),
                dns_names: vec!["api.alice.svc.acme.ucloud".to_string()],
                ip_addrs: vec![],
                csr_pem: svc_csr,
                ttl_days: Some(7),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden.status(), reqwest::StatusCode::FORBIDDEN);

        // Revoking bob blocks his next mTLS call immediately.
        let rev = srv
            .admin
            .post(format!("{}/v1/users/bob/revoke", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(rev.status(), reqwest::StatusCode::OK);
        let blocked = bob
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mtls_node_join_updates_manifest_and_pq_psk() {
        let srv = spawn_test_server().await;
        let node_created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "worker-1".to_string(),
                role: NodeRole::Worker,
                endpoint: Some("192.168.77.11:51820".to_string()),
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let wg = WireGuardKeypair::generate();
        let pq = PqPskKeypair::generate();
        let (node_csr, _node_key) =
            generate_p384_csr("worker-1", &[], &[]).unwrap();
        let joined: NodeJoinResponse = srv
            .pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: node_created.join_bundle.join_token.clone(),
                csr_pem: node_csr,
                wireguard_pubkey: wg.public_key_b64.clone(),
                endpoint: Some("192.168.77.11:51820".to_string()),
                pq_encapsulation_key_b64: Some(pq.encapsulation_key_b64()),
                capabilities: NodeCapabilities::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        joined.manifest.verify().unwrap();
        srv.init.manifest.verify_update(&joined.manifest).unwrap();
        assert_eq!(joined.manifest.bootstrap_cache.revision, 2);
        assert_eq!(joined.wireguard_peers.len(), 2);
        let psk = pq
            .decapsulate_wg_psk(
                joined.pq_psk_ciphertext_b64.as_deref().unwrap(),
            )
            .unwrap();
        assert!(!psk.is_empty());

        // Controller heartbeat must receive the matching WireGuard PSK for
        // the newly joined worker.
        let hb: NodeHeartbeatResponse = srv
            .admin
            .post(format!(
                "{}/v1/nodes/{}/heartbeat",
                srv.base, srv.init.bootstrap_bundle.node0_id
            ))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            hb.peer_psks.get(&joined.node.node_id).map(String::as_str),
            Some(psk.as_str())
        );
    }

    fn test_acme_es256_signer(
    ) -> (aws_lc_rs::signature::EcdsaKeyPair, serde_json::Value) {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{
            EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
        };
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
        )
        .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes[0], 0x04);
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]),
        });
        (kp, jwk)
    }

    fn sign_acme_jws(
        kp: &aws_lc_rs::signature::EcdsaKeyPair,
        protected: &serde_json::Value,
        payload_opt: Option<&serde_json::Value>,
    ) -> serde_json::Value {
        use aws_lc_rs::rand::SystemRandom;
        let rng = SystemRandom::new();
        let prot_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(protected).unwrap());
        let pay_b64 = match payload_opt {
            Some(v) => URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap()),
            None => String::new(),
        };
        let input = format!("{prot_b64}.{pay_b64}");
        let sig = kp.sign(&rng, input.as_bytes()).unwrap();
        serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
        })
    }

    fn build_acme_eab(
        kid: &str,
        hmac_key_b64url: &str,
        jwk: &serde_json::Value,
        url: &str,
    ) -> serde_json::Value {
        let prot = serde_json::json!({
            "alg": "HS256",
            "kid": kid,
            "url": url,
        });
        let prot_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
        let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(jwk).unwrap());
        let key_bytes = URL_SAFE_NO_PAD.decode(hmac_key_b64url).unwrap();
        let key = aws_lc_rs::hmac::Key::new(
            aws_lc_rs::hmac::HMAC_SHA256,
            &key_bytes,
        );
        let tag = aws_lc_rs::hmac::sign(
            &key,
            format!("{prot_b64}.{pay_b64}").as_bytes(),
        );
        serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": URL_SAFE_NO_PAD.encode(tag.as_ref()),
        })
    }

    async fn fetch_acme_nonce(client: &reqwest::Client, url: &str) -> String {
        client
            .head(url)
            .send()
            .await
            .unwrap()
            .headers()
            .get("replay-nonce")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn acme_issuer_mints_internal_org_cert_for_cert_manager() {
        let srv = spawn_test_server().await;
        let dir: AcmeDirectory = srv
            .pinned
            .get(format!("{}/acme/directory", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(dir.new_order.ends_with("/acme/new-order"));
        assert!(dir.meta.as_ref().unwrap().external_account_required);

        let (acct_kp, acct_jwk) = test_acme_es256_signer();

        // 1. Account registration WITHOUT EAB must be rejected (403).
        let n_bad = fetch_acme_nonce(&srv.pinned, &dir.new_nonce).await;
        let no_eab_jws = sign_acme_jws(
            &acct_kp,
            &serde_json::json!({
                "alg": "ES256",
                "nonce": n_bad,
                "url": dir.new_account,
                "jwk": acct_jwk,
            }),
            Some(&serde_json::json!({ "termsOfServiceAgreed": true })),
        );
        let rej_no_eab = srv
            .pinned
            .post(&dir.new_account)
            .json(&no_eab_jws)
            .send()
            .await
            .unwrap();
        assert_eq!(rej_no_eab.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Reusing the consumed nonce must fail with 400 badNonce.
        let replay_nonce = srv
            .pinned
            .post(&dir.new_account)
            .json(&no_eab_jws)
            .send()
            .await
            .unwrap();
        assert_eq!(replay_nonce.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3. Valid RFC 8555 EAB + ES256 JWS creates authenticated ACME account.
        let n_acct = fetch_acme_nonce(&srv.pinned, &dir.new_nonce).await;
        let eab = build_acme_eab(
            &srv.init.bootstrap_bundle.acme_eab_kid,
            &srv.init.bootstrap_bundle.acme_eab_hmac_key_b64url,
            &acct_jwk,
            &dir.new_account,
        );
        let create_acct_req = sign_acme_jws(
            &acct_kp,
            &serde_json::json!({
                "alg": "ES256",
                "nonce": n_acct,
                "url": dir.new_account,
                "jwk": acct_jwk,
            }),
            Some(&serde_json::json!({
                "termsOfServiceAgreed": true,
                "externalAccountBinding": eab,
            })),
        );
        let acct_resp = srv
            .pinned
            .post(&dir.new_account)
            .json(&create_acct_req)
            .send()
            .await
            .unwrap();
        assert_eq!(acct_resp.status(), reqwest::StatusCode::CREATED);
        let acct_kid = acct_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // 4. Create order, finalize P-384 CSR, and fetch cert via POST-as-GET.
        assert_acme_order_and_denylist(&srv, &dir, &acct_kp, &acct_kid).await;
    }

    async fn post_acme_kid(
        srv: &TestServer,
        nonce_url: &str,
        url: &str,
        acct_kp: &aws_lc_rs::signature::EcdsaKeyPair,
        acct_kid: &str,
        payload: Option<&serde_json::Value>,
    ) -> reqwest::Response {
        let nonce = fetch_acme_nonce(&srv.pinned, nonce_url).await;
        let jws = sign_acme_jws(
            acct_kp,
            &serde_json::json!({
                "alg": "ES256",
                "nonce": nonce,
                "url": url,
                "kid": acct_kid,
            }),
            payload,
        );
        srv.pinned.post(url).json(&jws).send().await.unwrap()
    }

    async fn assert_acme_order_and_denylist(
        srv: &TestServer,
        dir: &AcmeDirectory,
        acct_kp: &aws_lc_rs::signature::EcdsaKeyPair,
        acct_kid: &str,
    ) {
        let order: serde_json::Value = post_acme_kid(
            srv,
            &dir.new_nonce,
            &dir.new_order,
            acct_kp,
            acct_kid,
            Some(&serde_json::json!({
                "identifiers": [{"type": "dns", "value": "web.acme.ucloud"}]
            })),
        )
        .await
        .json()
        .await
        .unwrap();
        let finalize_url = order["finalize"].as_str().unwrap();

        let (csr_pem, _) = generate_p384_csr(
            "web.acme.ucloud",
            &["web.acme.ucloud".to_string()],
            &[],
        )
        .unwrap();
        let csr_der = pem::parse(&csr_pem).unwrap().into_contents();
        let fin: serde_json::Value = post_acme_kid(
            srv,
            &dir.new_nonce,
            finalize_url,
            acct_kp,
            acct_kid,
            Some(&serde_json::json!({
                "csr": URL_SAFE_NO_PAD.encode(csr_der),
            })),
        )
        .await
        .json()
        .await
        .unwrap();
        let cert_url = fin["certificate"].as_str().unwrap();
        let cert_chain = post_acme_kid(
            srv,
            &dir.new_nonce,
            cert_url,
            acct_kp,
            acct_kid,
            None,
        )
        .await
        .text()
        .await
        .unwrap();
        assert!(cert_chain.contains("BEGIN CERTIFICATE"));

        // Reserved control-plane and wildcard ACME domains must be rejected.
        for forbidden_dns in
            ["c0.acme.ucloud", "*.acme.ucloud", "x.nodes.acme.ucloud"]
        {
            let rej = post_acme_kid(
                srv,
                &dir.new_nonce,
                &dir.new_order,
                acct_kp,
                acct_kid,
                Some(&serde_json::json!({
                    "identifiers": [{"type": "dns", "value": forbidden_dns}]
                })),
            )
            .await;
            assert_eq!(rej.status(), reqwest::StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn service_cert_with_admin_cn_cannot_impersonate_org_admin() {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();

        // Create developer `bob` and enroll him.
        let created: CreateUserResponse = srv
            .admin
            .post(format!("{}/v1/users", srv.base))
            .json(&CreateUserRequest {
                username: "bob".to_string(),
                email: None,
                kind: PrincipalKind::Human,
                role: Role::Developer,
                constraints: PolicyConstraints::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (bob_csr, bob_key) = generate_p384_csr("bob", &[], &[]).unwrap();
        let enrolled: UserEnrollResponse = srv
            .pinned
            .post(format!("{}/v1/enroll/user", srv.base))
            .json(&UserEnrollRequest {
                enroll_token: created.invite.enroll_token.clone(),
                csr_pem: bob_csr,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let bob = build_mtls_client(&ca, &enrolled.cert.chain_pem, &bob_key)
            .unwrap();

        // Layer 1: `bob` requesting a service cert with CN="alice" outside his
        // authorized DNS names is rejected immediately with 403 Forbidden.
        let (spoof_csr, spoof_key) = generate_p384_csr(
            "alice",
            &["web.bob.svc.acme.ucloud".to_string()],
            &[],
        )
        .unwrap();
        let blocked_issue = bob
            .post(format!("{}/v1/certs/service", srv.base))
            .json(&IssueServiceCertRequest {
                common_name: "alice".to_string(),
                dns_names: vec!["web.bob.svc.acme.ucloud".to_string()],
                ip_addrs: vec![],
                csr_pem: spoof_csr.clone(),
                ttl_days: Some(7),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_issue.status(), reqwest::StatusCode::FORBIDDEN);

        // Layer 2 (defense in depth): even if an Infra CA signed a cert with
        // CN="alice" and ClientAuth EKU, ucloud-ctl rejects it because human
        // principals must chain strictly to an active Identity CA.
        let direct_cert = sign_infra_csr(
            &srv.init.bootstrap_bundle.infra_ca,
            &srv.init.manifest.authoritative.root_ca_cert_pem,
            &spoof_csr,
            &InfraCertRequest {
                org_id: &srv.init.manifest.authoritative.org_id,
                common_name: "alice",
                spiffe_path: "service/bob/alice",
                dns_names: &["web.bob.svc.acme.ucloud".to_string()],
                ip_addrs: &[],
                ttl_days: 7,
                client_auth: true,
            },
        )
        .unwrap();
        let attacker =
            build_mtls_client(&ca, &direct_cert.chain_pem, &spoof_key)
                .unwrap();
        let resp = attacker
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn node_cert_cannot_renew_as_user_identity_cert() {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();

        let node_created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "worker-1".to_string(),
                role: NodeRole::Worker,
                endpoint: None,
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let wg = WireGuardKeypair::generate();
        let (node_csr, node_key) =
            generate_p384_csr("worker-1", &[], &[]).unwrap();
        let joined: NodeJoinResponse = srv
            .pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: node_created.join_bundle.join_token.clone(),
                csr_pem: node_csr,
                wireguard_pubkey: wg.public_key_b64.clone(),
                endpoint: None,
                pq_encapsulation_key_b64: None,
                capabilities: NodeCapabilities::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let node_client =
            build_mtls_client(&ca, &joined.node_cert.chain_pem, &node_key)
                .unwrap();
        let (fake_csr, _) = generate_p384_csr("worker-1", &[], &[]).unwrap();
        let resp = node_client
            .post(format!("{}/v1/certs/renew", srv.base))
            .json(&CertRenewRequest { csr_pem: fake_csr })
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    }

    async fn enable_ha_on_test_server(
        srv: &TestServer,
    ) -> (ucloud_pki::DualRootKeypair, GlobalManifest) {
        let root_kp = srv
            .init
            .recovery_kit
            .unseal_with_passphrase("very-secure-passphrase")
            .unwrap();
        let current: GlobalManifest = srv
            .admin
            .get(format!("{}/v1/manifest", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let root_pem = current.authoritative.root_ca_cert_pem.clone();
        let root_signer = [(&root_kp, root_pem.as_str())];
        let mut next_auth = current.authoritative.clone();
        next_auth.revision += 1;
        next_auth.governance.ha_mode = HaMode::Ha;
        let ha_manifest = current
            .update_authoritative(next_auth, &root_signer)
            .unwrap();

        let enabled: EnableHaResponse = srv
            .admin
            .post(format!("{}/v1/cluster/enable-ha", srv.base))
            .json(&UpdateManifestRequest {
                manifest: ha_manifest.clone(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(enabled.ha_mode, HaMode::Ha);
        assert_eq!(enabled.authoritative_revision, 2);
        (root_kp, ha_manifest)
    }

    #[tokio::test]
    async fn ha_mode_gate_and_one_way_enable_ha() {
        let srv = spawn_test_server().await;

        // Adding a controller node MUST fail while Cluster 0 is in single-node
        // mode.
        let blocked = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "node2".to_string(),
                role: NodeRole::Controller,
                endpoint: Some("192.168.77.12:51820".to_string()),
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), reqwest::StatusCode::BAD_REQUEST);

        let (root_kp, ha_manifest) = enable_ha_on_test_server(&srv).await;

        // Downgrading back to SingleNode must be rejected both client-side
        // (`update_authoritative`) and server-side (`POST /v1/cluster/enable-ha`).
        let root_pem = ha_manifest.authoritative.root_ca_cert_pem.clone();
        let root_signer = [(&root_kp, root_pem.as_str())];
        let mut bad_auth = ha_manifest.authoritative.clone();
        bad_auth.revision += 1;
        bad_auth.governance.ha_mode = HaMode::SingleNode;
        assert!(ha_manifest
            .update_authoritative(bad_auth.clone(), &root_signer)
            .is_err());

        let ctl_key = srv
            .init
            .bootstrap_bundle
            .controller_cert
            .key_pem
            .as_deref()
            .unwrap();
        let forged_downgrade = GlobalManifest::build_and_sign(
            bad_auth,
            &root_signer,
            ha_manifest.bootstrap_cache.clone(),
            ctl_key,
            &srv.init.bootstrap_bundle.controller_cert.cert_pem,
        )
        .unwrap();
        let rej = srv
            .admin
            .post(format!("{}/v1/cluster/enable-ha", srv.base))
            .json(&UpdateManifestRequest {
                manifest: forged_downgrade,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(rej.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    fn sign_controller_cas(
        root_kp: &ucloud_pki::DualRootKeypair,
        manifest: &GlobalManifest,
        hostname: &str,
        node_id: &NodeId,
    ) -> (ucloud_pki::CaMaterial, GlobalManifest) {
        let org_id = &manifest.authoritative.org_id;
        let root_pem = &manifest.authoritative.root_ca_cert_pem;
        let (id_csr, id_key) = ucloud_pki::generate_sub_ca_csr(
            &format!("{hostname} Identity CA"),
            org_id,
        )
        .unwrap();
        let (inf_csr, _) = ucloud_pki::generate_sub_ca_csr(
            &format!("{hostname} Infra CA"),
            org_id,
        )
        .unwrap();
        let id_cert = ucloud_pki::sign_sub_ca_csr(
            root_kp,
            root_pem,
            &id_csr,
            org_id,
            &format!("{hostname} Identity CA"),
            ucloud_pki::SubCaBranch::Identity,
            365,
        )
        .unwrap();
        let inf_cert = ucloud_pki::sign_sub_ca_csr(
            root_kp,
            root_pem,
            &inf_csr,
            org_id,
            &format!("{hostname} Infra CA"),
            ucloud_pki::SubCaBranch::Infrastructure,
            365,
        )
        .unwrap();

        let mut next = manifest.authoritative.clone();
        next.revision += 1;
        next.identity_cas.push(ucloud_manifest::ControllerCaEntry {
            controller_node_id: node_id.clone(),
            hostname: hostname.to_string(),
            cert_pem: id_cert.clone(),
            revoked: false,
        });
        next.infra_cas.push(ucloud_manifest::ControllerCaEntry {
            controller_node_id: node_id.clone(),
            hostname: hostname.to_string(),
            cert_pem: inf_cert,
            revoked: false,
        });
        let updated = manifest
            .update_authoritative(next, &[(root_kp, root_pem.as_str())])
            .unwrap();
        (
            ucloud_pki::CaMaterial {
                cert_pem: id_cert,
                key_pem: id_key,
            },
            updated,
        )
    }

    #[tokio::test]
    async fn register_ha_controller_and_multi_ca_auth() {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();
        let (root_kp, ha_manifest) = enable_ha_on_test_server(&srv).await;

        let node2_id = NodeId::new();
        let (n2_id_ca, ctrl_manifest) =
            sign_controller_cas(&root_kp, &ha_manifest, "node2", &node2_id);
        let n2_wg = WireGuardKeypair::generate();

        let reg: RegisterControllerResponse = srv
            .admin
            .post(format!("{}/v1/controllers/register", srv.base))
            .json(&RegisterControllerRequest {
                node_id: node2_id.clone(),
                hostname: "node2".to_string(),
                site: None,
                wireguard_ip: std::net::Ipv4Addr::new(10, 90, 0, 2),
                wireguard_pubkey: n2_wg.public_key_b64.clone(),
                endpoint: Some("192.168.77.12:51820".to_string()),
                updated_manifest: ctrl_manifest,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(reg
            .etcd_initial_cluster
            .contains("node2=https://10.90.0.2:2480"));
        assert_eq!(reg.peer_psks.len(), 1);
        assert!(reg
            .manifest
            .bootstrap_cache
            .cluster0_endpoints
            .iter()
            .any(|e| e.contains("10.90.0.2")));

        // A user cert signed by node2's local Identity CA must authenticate
        // cleanly against node1.
        let alice_pid = srv
            .init
            .bootstrap_bundle
            .admin_principal_id
            .as_ref()
            .unwrap();
        let alice_from_n2 = ucloud_pki::issue_user_cert(
            &n2_id_ca,
            &ha_manifest.authoritative.root_ca_cert_pem,
            &UserCertRequest {
                org_id: &ha_manifest.authoritative.org_id,
                principal_id: alice_pid,
                username: "alice",
                kind: PrincipalKind::Human,
                role: Role::OrgAdmin,
                ttl_days: 7,
            },
        )
        .unwrap();
        let alice_n2_client = build_mtls_client(
            &ca,
            &alice_from_n2.chain_pem,
            alice_from_n2.key_pem.as_deref().unwrap(),
        )
        .unwrap();
        let status: ClusterStatus = alice_n2_client
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status.ha_mode, HaMode::Ha);
        assert_eq!(status.controller_nodes, 2);

        // Plain /v1/nodes/{id}/revoke must refuse a controller node (400).
        assert_controller_revocation_ceremony(
            &srv,
            &root_kp,
            &node2_id,
            &reg.manifest,
            &alice_n2_client,
        )
        .await;
    }

    async fn assert_controller_revocation_ceremony(
        srv: &TestServer,
        root_kp: &ucloud_pki::DualRootKeypair,
        node2_id: &NodeId,
        current_manifest: &GlobalManifest,
        alice_n2_client: &reqwest::Client,
    ) {
        let plain_revoke = srv
            .admin
            .post(format!("{}/v1/nodes/{node2_id}/revoke", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(plain_revoke.status(), reqwest::StatusCode::BAD_REQUEST);

        let mut revoke_auth = current_manifest.authoritative.clone();
        revoke_auth.revision += 1;
        for c in &mut revoke_auth.identity_cas {
            if &c.controller_node_id == node2_id {
                c.revoked = true;
            }
        }
        for c in &mut revoke_auth.infra_cas {
            if &c.controller_node_id == node2_id {
                c.revoked = true;
            }
        }
        let root_pem = current_manifest.authoritative.root_ca_cert_pem.clone();
        let revoked_manifest = current_manifest
            .update_authoritative(revoke_auth, &[(root_kp, root_pem.as_str())])
            .unwrap();
        let rev_resp = srv
            .admin
            .post(format!("{}/v1/controllers/{node2_id}/revoke", srv.base))
            .json(&RevokeControllerRequest {
                updated_manifest: revoked_manifest,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(rev_resp.status(), reqwest::StatusCode::OK);

        let rejected = alice_n2_client
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), reqwest::StatusCode::UNAUTHORIZED);

        let after_status: ClusterStatus = srv
            .admin
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_status.controller_nodes, 1);
    }

    #[test]
    fn effective_node_state_marks_stale_peer_offline() {
        let self_id = NodeId::new();
        let peer_id = NodeId::new();
        let now = Utc::now();
        let stale = NodeRecord {
            node_id: peer_id,
            cluster_id: ucloud_core::ClusterId::new(),
            hostname: "node2".to_string(),
            role: NodeRole::Controller,
            state: NodeState::Ready,
            site: ucloud_core::default_node_site(),
            wireguard_ip: std::net::Ipv4Addr::new(10, 90, 0, 2),
            wireguard_pubkey: String::new(),
            endpoint: None,
            capabilities: NodeCapabilities::default(),
            enrolled_at: now - Duration::minutes(5),
            last_seen: now - Duration::seconds(NODE_LIVENESS_TTL_SECS + 5),
            boot_id: None,
            reboot_required: false,
            reboot_required_pkgs: Vec::new(),
            cordoned: false,
            reboot_requested_at: None,
            reboot_force: false,
        };
        assert_eq!(
            effective_node_state(&stale, now, Some(&self_id)),
            NodeState::Offline
        );
        // The responding controller is always Ready even if last_seen is old.
        assert_eq!(
            effective_node_state(&stale, now, Some(&stale.node_id)),
            NodeState::Ready
        );
    }

    async fn enroll_test_developer(
        srv: &TestServer,
        username: &str,
    ) -> (CreateUserResponse, reqwest::Client) {
        let ca = srv.init.manifest.ca_bundle_pem();
        let created: CreateUserResponse = srv
            .admin
            .post(format!("{}/v1/users", srv.base))
            .json(&CreateUserRequest {
                username: username.to_string(),
                email: None,
                kind: PrincipalKind::Human,
                role: Role::Developer,
                constraints: PolicyConstraints::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (csr, key) = generate_p384_csr(username, &[], &[]).unwrap();
        let enrolled: UserEnrollResponse = srv
            .pinned
            .post(format!("{}/v1/enroll/user", srv.base))
            .json(&UserEnrollRequest {
                enroll_token: created.invite.enroll_token.clone(),
                csr_pem: csr,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let client =
            build_mtls_client(&ca, &enrolled.cert.chain_pem, &key).unwrap();
        (created, client)
    }

    async fn register_test_wg(
        base: &str,
        client: &reqwest::Client,
        name: &str,
        ek_b64: Option<String>,
    ) -> RegisterWgDeviceResponse {
        let wg = WireGuardKeypair::generate();
        client
            .post(format!("{base}/v1/wg/devices"))
            .json(&RegisterWgDeviceRequest {
                device_name: name.to_string(),
                wireguard_pubkey: wg.public_key_b64.clone(),
                pq_encapsulation_key_b64: ek_b64,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn wg_device_registration_reinvite_and_cascade_user_revocation() {
        let srv = spawn_test_server().await;
        let (created, bob) = enroll_test_developer(&srv, "bob").await;

        let alice_dev =
            register_test_wg(&srv.base, &srv.admin, "alice-laptop", None)
                .await;
        let bob_pq = PqPskKeypair::generate();
        let bob_dev = register_test_wg(
            &srv.base,
            &bob,
            "bob-laptop",
            Some(bob_pq.encapsulation_key_b64()),
        )
        .await;
        assert_ne!(alice_dev.device.wireguard_ip, bob_dev.device.wireguard_ip);
        let psk = bob_pq
            .decapsulate_wg_psk(
                bob_dev.pq_psk_ciphertext_b64.as_deref().unwrap(),
            )
            .unwrap();

        // Controller heartbeat receives bob's laptop PSK.
        let hb: NodeHeartbeatResponse = srv
            .admin
            .post(format!(
                "{}/v1/nodes/{}/heartbeat",
                srv.base, srv.init.bootstrap_bundle.node0_id
            ))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            hb.peer_psks
                .get(&bob_dev.device.device_id)
                .map(String::as_str),
            Some(psk.as_str())
        );

        // Bob cannot revoke alice's WireGuard device.
        let forbid = bob
            .post(format!(
                "{}/v1/wg/devices/{}/revoke",
                srv.base, alice_dev.device.device_id
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(forbid.status(), reqwest::StatusCode::FORBIDDEN);

        // Admin can re-invite existing active bob for a second workstation.
        let reinv: CreateUserResponse = srv
            .admin
            .post(format!("{}/v1/users/bob/invite", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            reinv.principal.principal_id,
            created.principal.principal_id
        );

        let rev = srv
            .admin
            .post(format!("{}/v1/users/bob/revoke", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(rev.status(), reqwest::StatusCode::OK);
        let after_manifest: GlobalManifest = srv
            .admin
            .get(format!("{}/v1/manifest", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!after_manifest
            .bootstrap_cache
            .wireguard_peers
            .iter()
            .any(|p| p.node_id == bob_dev.device.device_id));
    }

    #[test]
    fn rejects_newline_or_malformed_wireguard_pubkeys() {
        let kp = WireGuardKeypair::generate();
        let valid = &kp.public_key_b64;
        assert!(validate_wg_pubkey(valid).is_ok());
        assert!(validate_wg_pubkey(&format!(
            "{valid}\nAllowedIPs = 0.0.0.0/0"
        ))
        .is_err());
        assert!(validate_wg_pubkey("not-32-bytes").is_err());
    }

    async fn send_reboot_hb(
        srv: &TestServer,
        node_id: &NodeId,
        boot_id: &str,
        reboot_required: bool,
    ) -> NodeHeartbeatResponse {
        srv.admin
            .post(format!("{}/v1/nodes/{node_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: Some(boot_id.into()),
                reboot_required,
                reboot_required_pkgs: vec!["linux-image-generic".into()],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn resume_maint(srv: &TestServer, clear_locks: bool) {
        let _: MaintenanceState = srv
            .admin
            .post(format!("{}/v1/maintenance/resume", srv.base))
            .json(&ResumeMaintenanceRequest { clear_locks })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn maintenance_endpoints_enforce_rbac_and_manual_reboot_schedule() {
        let srv = spawn_test_server().await;
        let (_created, bob) = enroll_test_developer(&srv, "bob").await;
        let node0_id = srv.init.bootstrap_bundle.node0_id.clone();

        // Developer may inspect status, but cannot pause or schedule reboots.
        assert_eq!(
            bob.get(format!("{}/v1/maintenance", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            bob.post(format!("{}/v1/maintenance/pause", srv.base))
                .json(&PauseMaintenanceRequest { reason: None })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            bob.post(format!("{}/v1/nodes/{node0_id}/reboot", srv.base))
                .json(&NodeRebootRequest::default())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        let paused: MaintenanceState = srv
            .admin
            .post(format!("{}/v1/maintenance/pause", srv.base))
            .json(&PauseMaintenanceRequest {
                reason: Some("deploy freeze".into()),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(paused.paused);

        let sched: NodeRebootResponse = srv
            .admin
            .post(format!("{}/v1/nodes/{node0_id}/reboot", srv.base))
            .json(&NodeRebootRequest {
                force: false,
                reason: Some("kernel patch".into()),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(sched.scheduled);

        // While paused, non-forced scheduled reboot waits.
        let hb_paused = send_reboot_hb(&srv, &node0_id, "boot-1", true).await;
        assert!(!hb_paused.reboot_lease_granted);

        // Resume -> 1st heartbeat claims Draining lock asynchronously, then
        // background drain completes and 2nd heartbeat grants the reboot lease!
        resume_maint(&srv, false).await;
        let hb_drain = send_reboot_hb(&srv, &node0_id, "boot-1", true).await;
        assert!(!hb_drain.reboot_lease_granted);
        assert!(hb_drain.reboot_lock_id.is_some());
        tokio::time::sleep(StdDuration::from_millis(20)).await;
        let hb_go = send_reboot_hb(&srv, &node0_id, "boot-1", true).await;
        assert!(hb_go.reboot_lease_granted);
        assert!(hb_go.reboot_lock_id.is_some());

        let status: MaintenanceStatusResponse = srv
            .admin
            .get(format!("{}/v1/maintenance", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status.active_locks.len(), 1);

        // Resuming with clear_locks must delete the lock AND uncordon the node.
        resume_maint(&srv, true).await;
        let nodes_after: Vec<NodeRecord> = srv
            .admin
            .get(format!("{}/v1/nodes", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let n0 = nodes_after.iter().find(|n| n.node_id == node0_id).unwrap();
        assert!(!n0.cordoned);
        assert!(n0.reboot_requested_at.is_none());
    }

    #[tokio::test]
    async fn blocks_reserved_etcd_cn_and_workstation_acme_access() {
        let srv = spawn_test_server().await;
        let (_created, bob) = enroll_test_developer(&srv, "bob").await;

        // Nobody (not even OrgAdmin) may create a user or service cert with
        // reserved `ucloud-etcd-*` CNs used by etcd `--peer-cert-allowed-cn`.
        let bad_user = srv
            .admin
            .post(format!("{}/v1/users", srv.base))
            .json(&CreateUserRequest {
                username: "ucloud-etcd-client".to_string(),
                email: None,
                kind: PrincipalKind::Human,
                role: Role::Developer,
                constraints: PolicyConstraints::default(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(bad_user.status(), reqwest::StatusCode::FORBIDDEN);

        let (csr, _) = generate_p384_csr(
            "ucloud-etcd-client",
            &["app.bob.svc.acme.ucloud".to_string()],
            &[],
        )
        .unwrap();
        let bad_svc = bob
            .post(format!("{}/v1/certs/service", srv.base))
            .json(&IssueServiceCertRequest {
                common_name: "ucloud-etcd-client".to_string(),
                dns_names: vec!["app.bob.svc.acme.ucloud".to_string()],
                ip_addrs: vec![],
                csr_pem: csr,
                ttl_days: Some(7),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(bad_svc.status(), reqwest::StatusCode::FORBIDDEN);

        // ACME IP allowlist allows cluster nodes & pods, rejects workstation WG
        // IPs and external IPs.
        let store = Arc::new(MemoryStore::default());
        let state = AppState::seed_from_bundle(
            store,
            &srv.init.bootstrap_bundle,
            None,
        )
        .await
        .unwrap();
        // node0 WireGuard IP (10.90.0.1) is a cluster node -> allowed.
        assert!(acme::is_internal_acme_ip(
            &state,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 90, 0, 1))
        )
        .await
        .unwrap());
        // Pod CIDR IP (10.91.0.42) -> allowed.
        assert!(acme::is_internal_acme_ip(
            &state,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 91, 0, 42))
        )
        .await
        .unwrap());
        // Unregistered/workstation WG IP (10.90.0.99) -> DENIED!
        assert!(!acme::is_internal_acme_ip(
            &state,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 90, 0, 99))
        )
        .await
        .unwrap());
        // Public/LAN IP -> DENIED!
        assert!(!acme::is_internal_acme_ip(
            &state,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 5))
        )
        .await
        .unwrap());
    }

    #[tokio::test]
    async fn blocks_service_cert_cn_spoofing_ip_sans_and_unauth_manifest() {
        let srv = spawn_test_server().await;
        let (_created, bob) = enroll_test_developer(&srv, "bob").await;

        // Unauthenticated /v1/manifest must return 401.
        let unauth_manifest = srv
            .pinned
            .get(format!("{}/v1/manifest", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(
            unauth_manifest.status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // Developer attempting to spoof k3s request-header CN
        // `system:auth-proxy` with authorized DNS SAN must be denied (403).
        let (csr, _) = generate_p384_csr(
            "system:auth-proxy",
            &["app.bob.svc.acme.ucloud".to_string()],
            &[],
        )
        .unwrap();
        let spoof_cn = bob
            .post(format!("{}/v1/certs/service", srv.base))
            .json(&IssueServiceCertRequest {
                common_name: "system:auth-proxy".to_string(),
                dns_names: vec!["app.bob.svc.acme.ucloud".to_string()],
                ip_addrs: vec![],
                csr_pem: csr.clone(),
                ttl_days: Some(7),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(spoof_cn.status(), reqwest::StatusCode::FORBIDDEN);

        // Developer attempting to request an arbitrary IP SAN (e.g.
        // controller WG IP 10.90.0.1) must be denied (403).
        let spoof_ip = bob
            .post(format!("{}/v1/certs/service", srv.base))
            .json(&IssueServiceCertRequest {
                common_name: "app.bob.svc.acme.ucloud".to_string(),
                dns_names: vec!["app.bob.svc.acme.ucloud".to_string()],
                ip_addrs: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    10, 90, 0, 1,
                ))],
                csr_pem: csr,
                ttl_days: Some(7),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(spoof_ip.status(), reqwest::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn blocks_endpoint_injection_and_isolates_worker_tokens_and_rbac() {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();

        // Newline-injected WireGuard endpoint must be rejected (400).
        let bad_ep = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "worker-bad".to_string(),
                role: NodeRole::Worker,
                endpoint: Some("192.168.77.20:51820\nPostUp = id".to_string()),
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ep.status(), reqwest::StatusCode::BAD_REQUEST);

        // Enroll a valid worker and verify:
        // 1) It receives k3s_agent_token != k3s_token (cannot join as server).
        // 2) Its node cert authenticates as Role::Node: allowed own heartbeat
        //    and /v1/manifest, denied /v1/users, /v1/maintenance/pause, and
        //    /v1/nodes/{node0}/reboot.
        let created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "worker-iso".to_string(),
                role: NodeRole::Worker,
                endpoint: Some("192.168.77.21:51820".to_string()),
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let wg = WireGuardKeypair::generate();
        let (csr, key) = generate_p384_csr("worker-iso", &[], &[]).unwrap();
        // Also verify join rejects injected endpoint.
        let bad_join = srv
            .pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: created.join_bundle.join_token.clone(),
                csr_pem: csr.clone(),
                wireguard_pubkey: wg.public_key_b64.clone(),
                endpoint: Some(
                    "192.168.77.21:51820\nAllowedIPs = 0.0.0.0/0".to_string(),
                ),
                pq_encapsulation_key_b64: None,
                capabilities: NodeCapabilities::default(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(bad_join.status(), reqwest::StatusCode::BAD_REQUEST);

        let joined: NodeJoinResponse = srv
            .pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: created.join_bundle.join_token.clone(),
                csr_pem: csr,
                wireguard_pubkey: wg.public_key_b64.clone(),
                endpoint: Some("192.168.77.21:51820".to_string()),
                pq_encapsulation_key_b64: None,
                capabilities: NodeCapabilities::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_ne!(joined.k3s_token, "");
        assert_ne!(joined.k3s_token, srv.init.bootstrap_bundle.k3s_token);
        assert_eq!(
            joined.k3s_token,
            srv.init.bootstrap_bundle.k3s_agent_token
        );

        let worker_client =
            build_mtls_client(&ca, &joined.node_cert.chain_pem, &key).unwrap();
        assert_worker_least_privilege(
            &srv,
            &worker_client,
            &joined.node.node_id,
        )
        .await;
    }

    async fn assert_worker_least_privilege(
        srv: &TestServer,
        worker_client: &reqwest::Client,
        worker_id: &NodeId,
    ) {
        let own_hb = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: Some("boot-w1".into()),
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(own_hb.status(), reqwest::StatusCode::OK);
        assert_eq!(
            worker_client
                .get(format!("{}/v1/manifest", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            worker_client
                .get(format!("{}/v1/users", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            worker_client
                .post(format!("{}/v1/maintenance/pause", srv.base))
                .json(&PauseMaintenanceRequest { reason: None })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            worker_client
                .post(format!(
                    "{}/v1/nodes/{}/reboot",
                    srv.base, srv.init.bootstrap_bundle.node0_id
                ))
                .json(&NodeRebootRequest::default())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn revoked_user_cert_and_invite_cannot_hijack_recreated_org_admin() {
        let srv = spawn_test_server().await;
        let (_bob1, bob1_client) = enroll_test_developer(&srv, "bob").await;

        // Issue a second unused invite for old bob before revoking him.
        let old_reinvite: CreateUserResponse = srv
            .admin
            .post(format!("{}/v1/users/bob/invite", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // Revoke old bob, then re-create username `bob` as a brand-new OrgAdmin.
        assert_eq!(
            srv.admin
                .post(format!("{}/v1/users/bob/revoke", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let bob2: CreateUserResponse = srv
            .admin
            .post(format!("{}/v1/users", srv.base))
            .json(&CreateUserRequest {
                username: "bob".to_string(),
                email: Some("bob2@acme.test".to_string()),
                kind: PrincipalKind::Human,
                role: Role::OrgAdmin,
                constraints: PolicyConstraints::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_ne!(
            bob2.principal.principal_id,
            old_reinvite.principal.principal_id
        );

        // Old bob's client cert MUST remain rejected (401) — cannot impersonate
        // new OrgAdmin bob via reused username!
        assert_eq!(
            bob1_client
                .get(format!("{}/v1/status", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // Old bob's unused invite token MUST also fail (401) due to
        // principal_id mismatch!
        let (csr, _) = generate_p384_csr("bob", &[], &[]).unwrap();
        let old_enroll = srv
            .pinned
            .post(format!("{}/v1/enroll/user", srv.base))
            .json(&UserEnrollRequest {
                enroll_token: old_reinvite.invite.enroll_token.clone(),
                csr_pem: csr,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(old_enroll.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn controller_ip_allocation_avoids_workstation_wg_device_ips() {
        let srv = spawn_test_server().await;
        let (_root_kp, _ha_manifest) = enable_ha_on_test_server(&srv).await;

        // Register a workstation WG device first (claims 10.90.0.2).
        let wg = WireGuardKeypair::generate();
        let dev: RegisterWgDeviceResponse = srv
            .admin
            .post(format!("{}/v1/wg/devices", srv.base))
            .json(&RegisterWgDeviceRequest {
                device_name: "laptop".to_string(),
                wireguard_pubkey: wg.public_key_b64.clone(),
                pq_encapsulation_key_b64: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            dev.device.wireguard_ip,
            std::net::Ipv4Addr::new(10, 90, 0, 2)
        );

        // Server-allocated HA controller IP must skip 10.90.0.2 and assign
        // 10.90.0.3 (no collision with workstation!).
        let alloc: AllocateControllerIpResponse = srv
            .admin
            .post(format!("{}/v1/controllers/allocate-ip", srv.base))
            .json(&AllocateControllerIpRequest {
                hostname: "node2".to_string(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alloc.wireguard_ip, std::net::Ipv4Addr::new(10, 90, 0, 3));
    }

    #[tokio::test]
    async fn node_auto_renewal_rotates_cert_and_rejects_other_nodes() {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();

        let created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "worker-rot".to_string(),
                role: NodeRole::Worker,
                endpoint: None,
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let wg = WireGuardKeypair::generate();
        let (csr1, key1) = generate_p384_csr("worker-rot", &[], &[]).unwrap();
        let joined: NodeJoinResponse = srv
            .pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: created.join_bundle.join_token.clone(),
                csr_pem: csr1,
                wireguard_pubkey: wg.public_key_b64.clone(),
                endpoint: None,
                pq_encapsulation_key_b64: None,
                capabilities: NodeCapabilities::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let worker1 =
            build_mtls_client(&ca, &joined.node_cert.chain_pem, &key1)
                .unwrap();

        // Worker cannot renew another node's cert (403).
        let (csr2, key2) = generate_p384_csr("worker-rot", &[], &[]).unwrap();
        let forbidden = worker1
            .post(format!(
                "{}/v1/nodes/{}/renew",
                srv.base, srv.init.bootstrap_bundle.node0_id
            ))
            .json(&CertRenewRequest {
                csr_pem: csr2.clone(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden.status(), reqwest::StatusCode::FORBIDDEN);

        // Worker renews its own cert and authenticates cleanly with the new one.
        let renewed: IssuedCertBundle = worker1
            .post(format!(
                "{}/v1/nodes/{}/renew",
                srv.base, joined.node.node_id
            ))
            .json(&CertRenewRequest { csr_pem: csr2 })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_ne!(renewed.serial_hex, joined.node_cert.serial_hex);

        let worker2 =
            build_mtls_client(&ca, &renewed.chain_pem, &key2).unwrap();
        assert_eq!(
            worker2
                .get(format!("{}/v1/manifest", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
    }

    #[tokio::test]
    async fn offline_org_root_admin_recovery_mints_fresh_cert_and_blocks_replay(
    ) {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();
        let root_kp = srv
            .init
            .recovery_kit
            .unseal_with_passphrase("very-secure-passphrase")
            .unwrap();
        let root_pem = &srv.init.manifest.authoritative.root_ca_cert_pem;

        let (csr, key) = generate_p384_csr("alice", &[], &[]).unwrap();
        let payload = AdminRecoveryPayload {
            org_id: srv.init.manifest.authoritative.org_id.clone(),
            username: "alice".to_string(),
            csr_pem: csr,
            nonce: Uuid::now_v7().to_string(),
            issued_at: Utc::now(),
            reset_elevation_auth: false,
        };
        let payload_json = serde_json::to_string(&payload).unwrap();
        let mut msg = ADMIN_RECOVERY_DOMAIN_SEP.to_vec();
        msg.extend_from_slice(payload_json.as_bytes());
        let signature =
            ucloud_pki::sign_dual_cms(&msg, &[(&root_kp, root_pem.as_str())])
                .unwrap();
        let req = AdminRecoveryRequest {
            payload_json,
            signature,
        };

        // Unauthenticated CA-pinned client recovers fresh org-admin cert.
        let resp: UserEnrollResponse = srv
            .pinned
            .post(format!("{}/v1/recovery/admin-cert", srv.base))
            .json(&req)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let recovered_admin =
            build_mtls_client(&ca, &resp.cert.chain_pem, &key).unwrap();
        assert_eq!(
            recovered_admin
                .get(format!("{}/v1/status", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        // Replaying the exact same recovery request MUST be rejected (401).
        let replay = srv
            .pinned
            .post(format!("{}/v1/recovery/admin-cert", srv.base))
            .json(&req)
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn controller_cert_rotation_preserves_sans_and_rotates_serial() {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let state = AppState::seed_from_bundle(
            Arc::new(MemoryStore::default()),
            &init.bootstrap_bundle,
            None,
        )
        .await
        .unwrap();
        let before =
            parse_cert_info(&state.controller_cert().cert_pem).unwrap();
        let rotated = state.rotate_controller_cert().unwrap();
        let after = parse_cert_info(&rotated.cert_pem).unwrap();
        assert_ne!(before.serial_hex, after.serial_hex);
        assert_eq!(before.common_name, after.common_name);
        assert_eq!(before.spiffe_uri, after.spiffe_uri);
        assert_eq!(before.dns_names, after.dns_names);
        assert_eq!(before.ip_addrs, after.ip_addrs);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cluster_ssh_seal_unseal_enforces_rbac_ttl_cap_and_updates_manifest(
    ) {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();
        let admin = srv.admin.clone();

        // Developer cannot seal or unseal cluster SSH.
        let dev_resp: CreateUserResponse = admin
            .post(format!("{}/v1/users", srv.base))
            .json(&CreateUserRequest {
                username: "bob".into(),
                email: None,
                kind: PrincipalKind::Human,
                role: Role::Developer,
                constraints: PolicyConstraints::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (dev_csr, dev_key) = generate_p384_csr("bob", &[], &[]).unwrap();
        let dev_enrolled: UserEnrollResponse = build_pinned_client(&ca)
            .unwrap()
            .post(format!("{}/v1/enroll/user", srv.base))
            .json(&UserEnrollRequest {
                enroll_token: dev_resp.invite.enroll_token.clone(),
                csr_pem: dev_csr,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev =
            build_mtls_client(&ca, &dev_enrolled.cert.chain_pem, &dev_key)
                .unwrap();

        assert_eq!(
            dev.post(format!("{}/v1/cluster/seal", srv.base))
                .json(&SealClusterSshRequest::default())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // Admin seals cluster SSH -> reflected in status & signed GlobalManifest.
        let sealed: ClusterSshPolicyResponse = admin
            .post(format!("{}/v1/cluster/seal", srv.base))
            .json(&SealClusterSshRequest {
                reason: Some("post-bootstrap lockdown".into()),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(sealed.ssh_sealed);
        assert!(sealed.ssh_unsealed_until.is_none());

        let manifest: GlobalManifest = admin
            .get(format!("{}/v1/manifest", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(manifest.bootstrap_cache.ssh_sealed);
        assert!(!manifest
            .bootstrap_cache
            .allow_breakglass_ssh_at(true, Utc::now()));

        // Unseal exceeding 2h hard cap is rejected (400).
        assert_eq!(
            admin
                .post(format!("{}/v1/cluster/unseal", srv.base))
                .json(&UnsealClusterSshRequest {
                    ttl_secs: Some(MAX_SSH_UNSEAL_TTL_SECS + 60),
                    reason: None,
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );

        // Unseal with 30m TTL opens SSH temporarily while staying sealed=true.
        let unsealed: ClusterSshPolicyResponse = admin
            .post(format!("{}/v1/cluster/unseal", srv.base))
            .json(&UnsealClusterSshRequest {
                ttl_secs: Some(1800),
                reason: Some("emergency host inspection".into()),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(unsealed.ssh_sealed);
        assert!(unsealed.ssh_unsealed_until.is_some());

        let status: ClusterStatus = admin
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(status.ssh_sealed);
        assert!(status.ssh_unsealed_until.is_some());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn elevation_auth_passphrase_totp_lease_revocation_and_lockout_recovery(
    ) {
        let srv = spawn_raw_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();
        let admin = srv.standing_admin.clone();

        // 1. Status starts unenrolled with ClusterAdmin + OrgAdmin eligibility.
        let status: ElevationAuthStatusResponse = admin
            .get(format!("{}/v1/elevation/auth", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!status.enrolled);
        assert!(status.eligible_roles.contains(&Role::OrgAdmin));

        // 2. Enroll Argon2id passphrase.
        let enrolled: ElevationAuthStatusResponse = admin
            .post(format!("{}/v1/elevation/auth/enroll", srv.base))
            .json(&EnrollElevationFactorRequest {
                factor: ElevationFactorKind::Passphrase,
                passphrase: Some("super-strong-sudo-passphrase".into()),
                totp_code: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(enrolled.enrolled);
        assert_eq!(enrolled.factors, vec![ElevationFactorKind::Passphrase]);

        // Standing cert CANNOT overwrite an already-enrolled factor without an active lease.
        assert_eq!(
            admin
                .post(format!("{}/v1/elevation/auth/enroll", srv.base))
                .json(&EnrollElevationFactorRequest {
                    factor: ElevationFactorKind::Passphrase,
                    passphrase: Some("attacker-hijacked-passphrase".into()),
                    totp_code: None,
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // 3. Mint an elevated lease with the enrolled passphrase.
        let (elev_csr, elev_key) =
            generate_p384_csr("alice", &[], &[]).unwrap();
        let lease_resp: CreateElevationLeaseResponse = admin
            .post(format!("{}/v1/elevation/leases", srv.base))
            .json(&CreateElevationLeaseRequest {
                role: Role::OrgAdmin,
                ttl_secs: Some(300),
                reason: Some("phase2 integration test".into()),
                factor: ElevationFactorKind::Passphrase,
                credential: "super-strong-sudo-passphrase".into(),
                csr_pem: elev_csr,
                include_kubeconfig: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let lease_id = lease_resp.lease.lease_id.clone();

        // Elevated client works AND can enroll a second factor (TOTP).
        let elevated =
            build_mtls_client(&ca, &lease_resp.cert.chain_pem, &elev_key)
                .unwrap();
        let totp_begin: BeginTotpEnrollResponse = elevated
            .post(format!("{}/v1/elevation/auth/totp/begin", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let secret_bytes =
            crate::elevation::decode_base32(&totp_begin.secret_b32).unwrap();
        let code = crate::elevation::compute_totp_sha1(
            secret_bytes.as_slice(),
            Utc::now().timestamp(),
        );
        let with_totp: ElevationAuthStatusResponse = elevated
            .post(format!("{}/v1/elevation/auth/enroll", srv.base))
            .json(&EnrollElevationFactorRequest {
                factor: ElevationFactorKind::Totp,
                passphrase: None,
                totp_code: Some(code),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(with_totp.factors.contains(&ElevationFactorKind::Totp));

        // 4. Revoke the lease -> elevated cert is IMMEDIATELY rejected (401).
        let revoked: RevokeResponse = elevated
            .post(format!(
                "{}/v1/elevation/leases/{lease_id}/revoke",
                srv.base
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(revoked.revoked);
        assert_eq!(
            elevated
                .get(format!("{}/v1/status", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // 5. Five consecutive wrong passphrases trigger 429 lockout.
        for i in 0..ucloud_api::ELEVATION_MAX_FAILED_ATTEMPTS {
            let (csr, _) = generate_p384_csr("alice", &[], &[]).unwrap();
            let resp = admin
                .post(format!("{}/v1/elevation/leases", srv.base))
                .json(&CreateElevationLeaseRequest {
                    role: Role::OrgAdmin,
                    ttl_secs: Some(300),
                    reason: None,
                    factor: ElevationFactorKind::Passphrase,
                    credential: "wrong-passphrase-attempt".into(),
                    csr_pem: csr,
                    include_kubeconfig: false,
                })
                .send()
                .await
                .unwrap();
            if i + 1 < ucloud_api::ELEVATION_MAX_FAILED_ATTEMPTS {
                assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
            } else {
                assert_eq!(
                    resp.status(),
                    reqwest::StatusCode::TOO_MANY_REQUESTS
                );
            }
        }

        // 6. Offline Org Root recovery with reset_elevation_auth clears lockout.
        let root_kp = srv
            .init
            .recovery_kit
            .unseal_with_passphrase("very-secure-passphrase")
            .unwrap();
        let root_pem = &srv.init.manifest.authoritative.root_ca_cert_pem;
        let (rec_csr, rec_key) = generate_p384_csr("alice", &[], &[]).unwrap();
        let payload = AdminRecoveryPayload {
            org_id: srv.init.manifest.authoritative.org_id.clone(),
            username: "alice".into(),
            csr_pem: rec_csr,
            nonce: Uuid::now_v7().to_string(),
            issued_at: Utc::now(),
            reset_elevation_auth: true,
        };
        let payload_json = serde_json::to_string(&payload).unwrap();
        let mut msg = ADMIN_RECOVERY_DOMAIN_SEP.to_vec();
        msg.extend_from_slice(payload_json.as_bytes());
        let signature =
            ucloud_pki::sign_dual_cms(&msg, &[(&root_kp, root_pem.as_str())])
                .unwrap();
        let recovered: UserEnrollResponse = build_pinned_client(&ca)
            .unwrap()
            .post(format!("{}/v1/recovery/admin-cert", srv.base))
            .json(&AdminRecoveryRequest {
                payload_json,
                signature,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let recovered_admin =
            build_mtls_client(&ca, &recovered.cert.chain_pem, &rec_key)
                .unwrap();
        let after_reset: ElevationAuthStatusResponse = recovered_admin
            .get(format!("{}/v1/elevation/auth", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!after_reset.enrolled);
        assert!(after_reset.locked_until.is_none());

        // Old standing cert must be revoked by reset_elevation_auth so a
        // stolen standing cert cannot re-enroll its own sudo factor.
        assert_eq!(
            admin
                .get(format!("{}/v1/elevation/auth", srv.base))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn parallel_wrong_elevation_guesses_enforce_lockout_without_409() {
        let srv = spawn_test_server().await;
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..=ucloud_api::ELEVATION_MAX_FAILED_ATTEMPTS {
            let client = srv.standing_admin.clone();
            let base = srv.base.clone();
            set.spawn(async move {
                let (csr, _) = generate_p384_csr("alice", &[], &[]).unwrap();
                client
                    .post(format!("{base}/v1/elevation/leases"))
                    .json(&CreateElevationLeaseRequest {
                        role: Role::OrgAdmin,
                        ttl_secs: Some(300),
                        reason: None,
                        factor: ElevationFactorKind::Passphrase,
                        credential: "wrong-parallel-passphrase".into(),
                        csr_pem: csr,
                        include_kubeconfig: false,
                    })
                    .send()
                    .await
                    .unwrap()
                    .status()
            });
        }
        let mut statuses = Vec::new();
        while let Some(res) = set.join_next().await {
            statuses.push(res.unwrap());
        }
        assert!(
            !statuses.contains(&reqwest::StatusCode::CONFLICT),
            "parallel guesses must never expose a 409 CAS conflict oracle: {statuses:?}"
        );
        let too_many = statuses
            .iter()
            .filter(|&&s| s == reqwest::StatusCode::TOO_MANY_REQUESTS)
            .count();
        assert!(
            too_many >= 2,
            "parallel wrong guesses must serialize and trigger lockout: {statuses:?}"
        );
    }

    #[tokio::test]
    async fn unseal_on_already_unsealed_cluster_returns_400() {
        let srv = spawn_test_server().await;
        let resp = srv
            .admin
            .post(format!("{}/v1/cluster/unseal", srv.base))
            .json(&UnsealClusterSshRequest {
                ttl_secs: Some(600),
                reason: Some("should fail".into()),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn standing_admin_cert_allows_readonly_and_denies_mutating_apis() {
        let srv = spawn_test_server().await;

        // Read-only cluster observation works with standing cert (zero sudo fatigue).
        for path in [
            "/v1/status",
            "/v1/nodes",
            "/v1/users",
            "/v1/wg/devices",
            "/v1/certs",
            "/v1/maintenance",
        ] {
            assert_eq!(
                srv.standing_admin
                    .get(format!("{}{path}", srv.base))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                reqwest::StatusCode::OK,
                "standing admin must be able to read {path}"
            );
        }

        // All mutating admin APIs are strictly forbidden without `clu sudo`.
        assert_eq!(
            srv.standing_admin
                .post(format!("{}/v1/users", srv.base))
                .json(&CreateUserRequest {
                    username: "carol".into(),
                    email: None,
                    kind: PrincipalKind::Human,
                    role: Role::Developer,
                    constraints: PolicyConstraints::default(),
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            srv.standing_admin
                .post(format!("{}/v1/cluster/seal", srv.base))
                .json(&SealClusterSshRequest::default())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            srv.standing_admin
                .post(format!("{}/v1/maintenance/pause", srv.base))
                .json(&PauseMaintenanceRequest::default())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            srv.standing_admin
                .post(format!("{}/v1/nodes", srv.base))
                .json(&CreateNodeRequest {
                    hostname: "worker-zsp".into(),
                    role: NodeRole::Worker,
                    endpoint: None,
                    keep_breakglass_ssh: false,
                    site: None,
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // Ephemeral elevation lease cert CANNOT mint a long-lived standing cert.
        let (renew_csr, _) = generate_p384_csr("alice", &[], &[]).unwrap();
        assert_eq!(
            srv.admin
                .post(format!("{}/v1/certs/renew", srv.base))
                .json(&CertRenewRequest { csr_pem: renew_csr })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // Non-human AI agents cannot be assigned OrgAdmin or ClusterAdmin.
        assert_eq!(
            srv.admin
                .post(format!("{}/v1/users", srv.base))
                .json(&CreateUserRequest {
                    username: "bot-admin".into(),
                    email: None,
                    kind: PrincipalKind::Agent,
                    role: Role::OrgAdmin,
                    constraints: PolicyConstraints::default(),
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn zero_ssh_worker_promotion_preserves_wg_psk_and_promotes_to_controller(
    ) {
        let srv = spawn_test_server().await;
        let ca = srv.init.manifest.ca_bundle_pem();

        // 1. Join a worker node with ML-KEM-1024 WireGuard PSK.
        let created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "worker-prom".into(),
                role: NodeRole::Worker,
                endpoint: Some("203.0.113.20:51820".into()),
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let wg = WireGuardKeypair::generate();
        let pq = PqPskKeypair::generate();
        let (node_csr, node_key) =
            generate_p384_csr("worker-prom", &[], &[]).unwrap();
        let joined: NodeJoinResponse = srv
            .pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: created.join_bundle.join_token.clone(),
                csr_pem: node_csr,
                wireguard_pubkey: wg.public_key_b64.clone(),
                endpoint: Some("203.0.113.20:51820".into()),
                pq_encapsulation_key_b64: Some(pq.encapsulation_key_b64()),
                capabilities: NodeCapabilities::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let orig_psk = pq
            .decapsulate_wg_psk(
                joined.pq_psk_ciphertext_b64.as_deref().unwrap(),
            )
            .unwrap();
        let worker_id = joined.node.node_id.clone();
        let worker_client =
            build_mtls_client(&ca, &joined.node_cert.chain_pem, &node_key)
                .unwrap();

        // 2. Promotion must be rejected before `enable-ha` (400) and for
        //    standing non-elevated admin (403).
        assert_eq!(
            srv.standing_admin
                .post(format!(
                    "{}/v1/nodes/{worker_id}/promote/begin",
                    srv.base
                ))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            srv.admin
                .post(format!(
                    "{}/v1/nodes/{worker_id}/promote/begin",
                    srv.base
                ))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );

        // 3. Flip one-way `enable-ha` ratchet.
        let root_kp = srv
            .init
            .recovery_kit
            .unseal_with_passphrase("very-secure-passphrase")
            .unwrap();
        let root_pem =
            srv.init.manifest.authoritative.root_ca_cert_pem.clone();
        let cur: GlobalManifest = srv
            .admin
            .get(format!("{}/v1/manifest", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let mut next_auth = cur.authoritative.clone();
        next_auth.revision += 1;
        next_auth.governance.ha_mode = HaMode::Ha;
        let ha_manifest = cur
            .update_authoritative(next_auth, &[(&root_kp, &root_pem)])
            .unwrap();
        assert_eq!(
            srv.admin
                .post(format!("{}/v1/cluster/enable-ha", srv.base))
                .json(&UpdateManifestRequest {
                    manifest: ha_manifest,
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        // 4. Begin promotion -> worker heartbeat receives GenerateCsrs.
        let begun: ucloud_api::NodePromotionStatusResponse = srv
            .admin
            .post(format!("{}/v1/nodes/{worker_id}/promote/begin", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            begun.record.phase,
            ucloud_api::PromotionPhase::KeygenRequested
        );
        let expected_sha = begun.record.ctl_binary_sha256.clone().unwrap();

        let hb1: NodeHeartbeatResponse = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: vec![],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(matches!(
            hb1.promotion,
            Some(ucloud_api::HeartbeatPromotionDirective::GenerateCsrs { .. })
        ));

        // 5. Worker generates local CA CSRs and uploads over node mTLS.
        let org_id = srv.init.manifest.authoritative.org_id.clone();
        let (id_csr, _) = ucloud_pki::generate_sub_ca_csr(
            "worker-prom User Identity CA",
            &org_id,
        )
        .unwrap();
        let (infra_csr, _) = ucloud_pki::generate_sub_ca_csr(
            "worker-prom Infrastructure CA",
            &org_id,
        )
        .unwrap();
        let csr_resp: ucloud_api::NodePromotionRecord = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/promote/csrs", srv.base))
            .json(&ucloud_api::SubmitPromotionCsrsRequest {
                csr_report: ucloud_bundle::ControllerCsrReport {
                    version: 1,
                    org_id: org_id.clone(),
                    hostname: "worker-prom".into(),
                    identity_ca_csr_pem: id_csr.clone(),
                    infra_ca_csr_pem: infra_csr.clone(),
                    wireguard_pubkey: wg.public_key_b64.clone(),
                    pq_encapsulation_key_b64: String::new(),
                },
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(csr_resp.phase, ucloud_api::PromotionPhase::CsrsReady);

        // 6. Admin signs CA CSRs with offline Org Root and commits promotion.
        let id_cert = ucloud_pki::sign_sub_ca_csr(
            &root_kp,
            &root_pem,
            &id_csr,
            &org_id,
            "worker-prom User Identity CA",
            ucloud_pki::SubCaBranch::Identity,
            1095,
        )
        .unwrap();
        let infra_cert = ucloud_pki::sign_sub_ca_csr(
            &root_kp,
            &root_pem,
            &infra_csr,
            &org_id,
            "worker-prom Infrastructure CA",
            ucloud_pki::SubCaBranch::Infrastructure,
            1095,
        )
        .unwrap();
        let latest_m: GlobalManifest = srv
            .admin
            .get(format!("{}/v1/manifest", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let mut prom_auth = latest_m.authoritative.clone();
        prom_auth.revision += 1;
        prom_auth
            .identity_cas
            .push(ucloud_manifest::ControllerCaEntry {
                controller_node_id: worker_id.clone(),
                hostname: "worker-prom".into(),
                cert_pem: id_cert.clone(),
                revoked: false,
            });
        prom_auth
            .infra_cas
            .push(ucloud_manifest::ControllerCaEntry {
                controller_node_id: worker_id.clone(),
                hostname: "worker-prom".into(),
                cert_pem: infra_cert.clone(),
                revoked: false,
            });
        let prom_manifest = latest_m
            .update_authoritative(prom_auth, &[(&root_kp, &root_pem)])
            .unwrap();
        let committed: ucloud_api::NodePromotionStatusResponse = srv
            .admin
            .post(format!("{}/v1/nodes/{worker_id}/promote/commit", srv.base))
            .json(&ucloud_api::CommitNodePromoteRequest {
                updated_manifest: prom_manifest,
                identity_ca_cert_pem: id_cert,
                infra_ca_cert_pem: infra_cert,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            committed.record.phase,
            ucloud_api::PromotionPhase::ApplyReady
        );
        assert_eq!(committed.node.role, NodeRole::Controller);
        assert_eq!(committed.node.wireguard_ip, joined.node.wireguard_ip);

        // 7. Worker heartbeat receives ApplyController preserving original PSK
        //    and downloads SHA-256 verified ucloud-ctl binary over mTLS.
        let hb2: NodeHeartbeatResponse = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: vec![],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let Some(ucloud_api::HeartbeatPromotionDirective::ApplyController {
            payload,
            ctl_binary_sha256,
        }) = hb2.promotion
        else {
            panic!(
                "expected ApplyController directive, got {:?}",
                hb2.promotion
            );
        };
        assert_eq!(ctl_binary_sha256, expected_sha);
        let ha_join = payload.ha_join.as_ref().unwrap();
        assert_eq!(
            ha_join
                .peer_psks
                .get(&srv.init.bootstrap_bundle.node0_id)
                .map(String::as_str),
            Some(orig_psk.as_str()),
            "existing node1<->worker ML-KEM PSK must be preserved during promotion"
        );

        let bin_bytes = worker_client
            .get(format!(
                "{}/v1/nodes/{worker_id}/promote/binary/ucloud-ctl",
                srv.base
            ))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let dl_sha = hex::encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bin_bytes)
                .as_ref(),
        );
        assert_eq!(dl_sha, expected_sha);

        // 8. Worker reports completion -> apply_payload cleared and node Ready.
        let done: ucloud_api::NodePromotionRecord = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/promote/result", srv.base))
            .json(&ucloud_api::ReportPromotionResultRequest {
                succeeded: true,
                error: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(done.phase, ucloud_api::PromotionPhase::Completed);
        assert!(done.apply_payload.is_none());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn zero_ssh_upgrade_enforces_rbac_controller_first_and_circuit_breaker(
    ) {
        let srv = spawn_test_server().await;
        let ca_bundle = srv.init.manifest.ca_bundle_pem();

        // 1. Standing (non-elevated) admin is rejected from staging/planning.
        let denied = srv
            .standing_admin
            .post(format!("{}/v1/upgrades/stage", srv.base))
            .body(b"fake-deb-payload".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Join a worker node so we have 1 controller + 1 worker.
        let created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "worker-upg".into(),
                role: NodeRole::Worker,
                endpoint: None,
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (worker_csr, worker_key) =
            ucloud_pki::generate_p384_csr("worker-upg", &[], &[]).unwrap();
        let wg_kp = ucloud_pki::WireGuardKeypair::generate();
        let pq_kp = ucloud_pki::PqPskKeypair::generate();
        let joined: NodeJoinResponse = srv
            .pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: created.join_bundle.join_token.clone(),
                wireguard_pubkey: wg_kp.public_key_b64.clone(),
                pq_encapsulation_key_b64: Some(pq_kp.encapsulation_key_b64()),
                endpoint: None,
                csr_pem: worker_csr,
                capabilities: NodeCapabilities::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let worker_id = joined.node.node_id.clone();
        let worker_client = build_mtls_client(
            &ca_bundle,
            &joined.node_cert.chain_pem,
            &worker_key,
        )
        .unwrap();
        let node0_id = srv.init.bootstrap_bundle.node0_id.clone();
        let node0_client = build_mtls_client(
            &ca_bundle,
            &srv.init.bootstrap_bundle.node0_cert.chain_pem,
            srv.init
                .bootstrap_bundle
                .node0_cert
                .key_pem
                .as_deref()
                .unwrap(),
        )
        .unwrap();

        // 3. Elevated org-admin stages a .deb payload over mTLS and creates a plan.
        let payload_bytes = b"!<arch>\nfake-deb-content-v0.2.0".to_vec();
        let staged: ucloud_api::StageUpgradeArtifactResponse = srv
            .admin
            .post(format!("{}/v1/upgrades/stage", srv.base))
            .body(payload_bytes.clone())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(staged.size_bytes, payload_bytes.len() as u64);

        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "amd64".to_string(),
            ucloud_api::UpgradeArchArtifact {
                sha256: staged.sha256.clone(),
                source: ucloud_api::UpgradeArtifactSource::Staged {
                    artifact_id: staged.artifact_id.clone(),
                },
            },
        );
        let plan: ucloud_api::ClusterUpgradePlan = srv
            .admin
            .post(format!("{}/v1/upgrades/plan", srv.base))
            .json(&ucloud_api::CreateUpgradePlanRequest {
                targets: vec![ucloud_api::UpgradeTarget {
                    component: ucloud_api::UpgradeComponent::UcloudNodeDeb,
                    version: "0.2.0".into(),
                    artifacts,
                }],
                drain_nodes: Some(false),
                converge_platform: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(plan.state, ucloud_api::UpgradePlanState::Running);
        assert_eq!(plan.nodes[0].role, NodeRole::Controller);
        assert_eq!(plan.nodes[1].role, NodeRole::Worker);

        // 4. Worker heartbeat MUST get upgrade=None while controller is still pending!
        let hb_w1: NodeHeartbeatResponse = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: vec![],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(hb_w1.upgrade.is_none());

        // 5. Controller heartbeat gets the upgrade directive & downloads staged deb.
        let ctrl_hb: NodeHeartbeatResponse = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: vec![],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dir_c1 =
            ctrl_hb.upgrade.expect("controller should receive upgrade");
        assert_eq!(dir_c1.plan_id, plan.plan_id);
        let dl = node0_client
            .get(format!(
                "{}/v1/upgrades/artifacts/{}",
                srv.base, staged.artifact_id
            ))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(dl.as_ref(), payload_bytes.as_slice());

        // Controller reports completion.
        let after_c: ucloud_api::ClusterUpgradePlan = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/upgrade/result", srv.base))
            .json(&ucloud_api::ReportUpgradeResultRequest {
                plan_id: plan.plan_id.clone(),
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: BTreeMap::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_c.state, ucloud_api::UpgradePlanState::Running);

        // 6. Now worker receives directive, simulates rollback -> circuit breaker trips!
        let hb_w2: NodeHeartbeatResponse = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: vec![],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(hb_w2.upgrade.is_some());

        let paused: ucloud_api::ClusterUpgradePlan = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/upgrade/result", srv.base))
            .json(&ucloud_api::ReportUpgradeResultRequest {
                plan_id: plan.plan_id.clone(),
                succeeded: false,
                rolled_back: true,
                error: Some("simulated health check failure".into()),
                applied_versions: BTreeMap::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paused.state, ucloud_api::UpgradePlanState::Paused);
        assert_eq!(
            paused.nodes[1].phase,
            ucloud_api::NodeUpgradePhase::RolledBack
        );

        // 7. Admin retries paused plan; worker completes -> plan moves to last_plan.
        let resumed: ucloud_api::ClusterUpgradePlan = srv
            .admin
            .post(format!("{}/v1/upgrades/retry", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resumed.state, ucloud_api::UpgradePlanState::Running);

        let hb_w3: NodeHeartbeatResponse = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities::default(),
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: vec![],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(hb_w3.upgrade.is_some());

        let done: ucloud_api::ClusterUpgradePlan = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/upgrade/result", srv.base))
            .json(&ucloud_api::ReportUpgradeResultRequest {
                plan_id: plan.plan_id.clone(),
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: BTreeMap::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(done.state, ucloud_api::UpgradePlanState::Completed);

        let st: ucloud_api::UpgradeStatusResponse = srv
            .admin
            .get(format!("{}/v1/upgrades/status", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(st.active_plan.is_none());
        assert_eq!(
            st.last_plan.unwrap().state,
            ucloud_api::UpgradePlanState::Completed
        );

        // 8. Etcd-only upgrade plans MUST enqueue controllers only and default
        //    to `drain_nodes = false` (ucloud-etcd does not run on workers and
        //    is independent of k3s workloads).
        let mut etcd_artifacts = BTreeMap::new();
        etcd_artifacts.insert(
            "amd64".to_string(),
            ucloud_api::UpgradeArchArtifact {
                sha256: "a".repeat(64),
                source: ucloud_api::UpgradeArtifactSource::Url {
                    url: "https://example.invalid/etcd-v3.5.37-linux-amd64.tar.gz"
                        .into(),
                },
            },
        );
        let etcd_plan: ucloud_api::ClusterUpgradePlan = srv
            .admin
            .post(format!("{}/v1/upgrades/plan", srv.base))
            .json(&ucloud_api::CreateUpgradePlanRequest {
                targets: vec![ucloud_api::UpgradeTarget {
                    component: ucloud_api::UpgradeComponent::Etcd,
                    version: "v3.5.37".into(),
                    artifacts: etcd_artifacts,
                }],
                drain_nodes: None,
                converge_platform: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            etcd_plan.nodes.len(),
            1,
            "etcd-only upgrade must not enqueue worker nodes"
        );
        assert_eq!(etcd_plan.nodes[0].role, NodeRole::Controller);
        assert!(
            !etcd_plan.drain_nodes,
            "etcd-only upgrade must not default to draining k3s pods"
        );
        // Clean up active etcd plan before testing multi-phase convergence.
        let abort_r = srv
            .admin
            .post(format!("{}/v1/upgrades/abort", srv.base))
            .send()
            .await
            .unwrap();
        assert!(abort_r.status().is_success());

        // 9. Multi-phase `converge_platform: true` + `GET /v1/upgrades/bom`:
        //    report lagging etcd (v3.5.17) and k3s (v1.36.8+k3s1) on controller
        //    + worker, verify BOM check, then execute full multi-phase rollout!
        let ctrl_hb = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    etcd_version: Some("v3.5.17".into()),
                    k3s_version: Some(
                        "k3s version v1.36.8+k3s1 (deadbeef)".into(),
                    ),
                    ucloud_version: Some(env!("CARGO_PKG_VERSION").into()),
                    ..NodeCapabilities::default()
                },
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap();
        assert!(ctrl_hb.status().is_success());
        let w_hb = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    k3s_version: Some(
                        "k3s version v1.36.8+k3s1 (deadbeef)".into(),
                    ),
                    ucloud_version: Some(env!("CARGO_PKG_VERSION").into()),
                    ..NodeCapabilities::default()
                },
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap();
        assert!(w_hb.status().is_success());

        let bom: ucloud_api::ClusterBomResponse = srv
            .standing_admin
            .get(format!("{}/v1/upgrades/bom", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!bom.platform_converged);
        assert_eq!(bom.current_etcd_versions, vec!["v3.5.17"]);
        assert_eq!(bom.k3s_steps_remaining, vec!["v1.37.4+k3s1"]);

        let multi: ucloud_api::ClusterUpgradePlan = srv
            .admin
            .post(format!("{}/v1/upgrades/plan", srv.base))
            .json(&ucloud_api::CreateUpgradePlanRequest {
                targets: Vec::new(),
                drain_nodes: None,
                converge_platform: true,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(multi.state, ucloud_api::UpgradePlanState::Running);
        assert_eq!(multi.phase_index, 1);
        assert_eq!(multi.total_phases, 2);
        assert_eq!(
            multi.targets[0].component,
            ucloud_api::UpgradeComponent::Etcd
        );
        assert_eq!(multi.nodes.len(), 1);
        assert!(!multi.drain_nodes);
        assert_eq!(multi.pending_phases.len(), 1);

        // Complete Phase 1 (etcd on controller) -> auto-advances to Phase 2 (k3s)!
        let _hb_c: NodeHeartbeatResponse = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    etcd_version: Some("v3.5.37".into()),
                    k3s_version: Some(
                        "k3s version v1.36.8+k3s1 (deadbeef)".into(),
                    ),
                    ucloud_version: Some(env!("CARGO_PKG_VERSION").into()),
                    ..NodeCapabilities::default()
                },
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let after_p1: ucloud_api::ClusterUpgradePlan = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/upgrade/result", srv.base))
            .json(&ucloud_api::ReportUpgradeResultRequest {
                plan_id: multi.plan_id.clone(),
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: BTreeMap::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_p1.state, ucloud_api::UpgradePlanState::Running);
        assert_eq!(after_p1.phase_index, 2);
        assert_eq!(
            after_p1.targets[0].component,
            ucloud_api::UpgradeComponent::K3s
        );
        assert_eq!(after_p1.nodes.len(), 2);
        assert!(after_p1.drain_nodes);

        // Complete Phase 2 (k3s on controller then worker) -> Completed!
        // First verify a stale Phase 1 `plan_id` replay is rejected with 409!
        let stale_replay = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/upgrade/result", srv.base))
            .json(&ucloud_api::ReportUpgradeResultRequest {
                plan_id: multi.plan_id.clone(),
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: BTreeMap::new(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(stale_replay.status(), reqwest::StatusCode::CONFLICT);

        let hb_p2_c: NodeHeartbeatResponse = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    etcd_version: Some("v3.5.37".into()),
                    k3s_version: Some(
                        "k3s version v1.37.4+k3s1 (cafebabe)".into(),
                    ),
                    ucloud_version: Some(env!("CARGO_PKG_VERSION").into()),
                    ..NodeCapabilities::default()
                },
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let p2_token = hb_p2_c.upgrade.expect("phase 2 directive").plan_id;
        assert_eq!(p2_token, format!("{}:p2", multi.plan_id));
        let _ = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/upgrade/result", srv.base))
            .json(&ucloud_api::ReportUpgradeResultRequest {
                plan_id: p2_token.clone(),
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: BTreeMap::new(),
            })
            .send()
            .await
            .unwrap();
        let _ = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    k3s_version: Some(
                        "k3s version v1.37.4+k3s1 (cafebabe)".into(),
                    ),
                    ucloud_version: Some(env!("CARGO_PKG_VERSION").into()),
                    ..NodeCapabilities::default()
                },
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap();
        let done: ucloud_api::ClusterUpgradePlan = worker_client
            .post(format!("{}/v1/nodes/{worker_id}/upgrade/result", srv.base))
            .json(&ucloud_api::ReportUpgradeResultRequest {
                plan_id: p2_token,
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: BTreeMap::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(done.state, ucloud_api::UpgradePlanState::Completed);

        // 10. Converged cluster returns Completed no-op immediately!
        let noop: ucloud_api::ClusterUpgradePlan = srv
            .admin
            .post(format!("{}/v1/upgrades/plan", srv.base))
            .json(&ucloud_api::CreateUpgradePlanRequest {
                targets: Vec::new(),
                drain_nodes: None,
                converge_platform: true,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(noop.state, ucloud_api::UpgradePlanState::Completed);
        assert_eq!(noop.nodes.len(), 0);
    }

    async fn stage_fake_deb_target(
        srv: &TestServer,
        version: &str,
    ) -> ucloud_api::UpgradeTarget {
        let staged: ucloud_api::StageUpgradeArtifactResponse = srv
            .admin
            .post(format!("{}/v1/upgrades/stage", srv.base))
            .body(format!("!<arch>\nfake-deb-{version}").into_bytes())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "amd64".to_string(),
            ucloud_api::UpgradeArchArtifact {
                sha256: staged.sha256,
                source: ucloud_api::UpgradeArtifactSource::Staged {
                    artifact_id: staged.artifact_id,
                },
            },
        );
        ucloud_api::UpgradeTarget {
            component: ucloud_api::UpgradeComponent::UcloudNodeDeb,
            version: version.to_string(),
            artifacts,
        }
    }

    #[tokio::test]
    async fn deb_phase_preserves_drain_false_and_gates_addons_on_k3s_target() {
        let srv = spawn_test_server().await;
        let nodes: Vec<NodeRecord> = srv
            .standing_admin
            .get(format!("{}/v1/nodes", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let node0_id = nodes[0].node_id.clone();
        let node0_client = ucloud_api::build_mtls_client(
            &srv.init.manifest.ca_bundle_pem(),
            &srv.init.bootstrap_bundle.node0_cert.chain_pem,
            srv.init
                .bootstrap_bundle
                .node0_cert
                .key_pem
                .as_deref()
                .unwrap(),
        )
        .unwrap();

        let send_hb = |ucloud_ver: &str| {
            let url = format!("{}/v1/nodes/{node0_id}/heartbeat", srv.base);
            let req = NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    etcd_version: Some("v3.5.37".into()),
                    k3s_version: Some(
                        "k3s version v1.36.8+k3s1 (deadbeef)".into(),
                    ),
                    ucloud_version: Some(ucloud_ver.into()),
                    ..NodeCapabilities::default()
                },
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            };
            let client = node0_client.clone();
            async move {
                client
                    .post(url)
                    .json(&req)
                    .send()
                    .await
                    .unwrap()
                    .json::<NodeHeartbeatResponse>()
                    .await
                    .unwrap()
            }
        };

        let _ = send_hb("0.2.1").await;
        let target = stage_fake_deb_target(&srv, "0.2.2").await;
        let plan: ucloud_api::ClusterUpgradePlan = srv
            .admin
            .post(format!("{}/v1/upgrades/plan", srv.base))
            .json(&ucloud_api::CreateUpgradePlanRequest {
                targets: vec![target],
                drain_nodes: Some(false),
                converge_platform: true,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!plan.drain_nodes);
        assert!(send_hb("0.2.2").await.upgrade.is_some());

        let after_p1: ucloud_api::ClusterUpgradePlan = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/upgrade/result", srv.base))
            .json(&ucloud_api::ReportUpgradeResultRequest {
                plan_id: plan.plan_id.clone(),
                succeeded: true,
                rolled_back: false,
                error: None,
                applied_versions: BTreeMap::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_p1.phase_index, 2);
        assert_eq!(
            after_p1.targets[0].component,
            ucloud_api::UpgradeComponent::K3s
        );
        assert!(
            !after_p1.drain_nodes,
            "drain_nodes=false override must survive into post-deb k3s phase"
        );
    }

    async fn join_test_worker_with_caps(
        srv: &TestServer,
        hostname: &str,
        capabilities: NodeCapabilities,
    ) -> NodeJoinResponse {
        let created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: hostname.to_string(),
                role: NodeRole::Worker,
                endpoint: None,
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (w_csr, _w_key) =
            ucloud_pki::generate_p384_csr(hostname, &[], &[]).unwrap();
        let wg_kp = ucloud_pki::WireGuardKeypair::generate();
        let pq_kp = ucloud_pki::PqPskKeypair::generate();
        srv.pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: created.join_bundle.join_token.clone(),
                wireguard_pubkey: wg_kp.public_key_b64.clone(),
                pq_encapsulation_key_b64: Some(pq_kp.encapsulation_key_b64()),
                endpoint: None,
                csr_pem: w_csr,
                capabilities,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn convergence_plan_skips_nodes_already_at_or_above_phase_version() {
        let srv = spawn_test_server().await;
        let nodes: Vec<NodeRecord> = srv
            .standing_admin
            .get(format!("{}/v1/nodes", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let node0_id = nodes[0].node_id.clone();
        let node0_client = ucloud_api::build_mtls_client(
            &srv.init.manifest.ca_bundle_pem(),
            &srv.init.bootstrap_bundle.node0_cert.chain_pem,
            srv.init
                .bootstrap_bundle
                .node0_cert
                .key_pem
                .as_deref()
                .unwrap(),
        )
        .unwrap();

        let _ = join_test_worker_with_caps(
            &srv,
            "worker-new",
            NodeCapabilities {
                k3s_version: Some(
                    "k3s version v1.37.4+k3s1 (cafebabe)".into(),
                ),
                ucloud_version: Some(env!("CARGO_PKG_VERSION").into()),
                ..NodeCapabilities::default()
            },
        )
        .await;

        let _: NodeHeartbeatResponse = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    etcd_version: Some("v3.5.37".into()),
                    k3s_version: Some(
                        "k3s version v1.31.6+k3s1 (15f95273)".into(),
                    ),
                    ucloud_version: Some(env!("CARGO_PKG_VERSION").into()),
                    ..NodeCapabilities::default()
                },
                k3s_ready: true,
                boot_id: None,
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let plan: ucloud_api::ClusterUpgradePlan = srv
            .admin
            .post(format!("{}/v1/upgrades/plan", srv.base))
            .json(&ucloud_api::CreateUpgradePlanRequest {
                targets: Vec::new(),
                drain_nodes: None,
                converge_platform: true,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(plan.targets[0].version, "v1.32.13+k3s1");
        assert_eq!(
            plan.nodes.len(),
            1,
            "worker-new on v1.37.4 MUST NOT be queued for v1.32.13 downgrade: {:?}",
            plan.nodes
        );
        assert_eq!(plan.nodes[0].node_id, node0_id);
    }

    #[tokio::test]
    async fn revoke_node_cascades_cert_revocation_and_excludes_from_status_total_nodes(
    ) {
        let srv = spawn_test_server().await;
        let created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: "worker-rev".into(),
                role: NodeRole::Worker,
                endpoint: None,
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (worker_csr, _worker_key) =
            ucloud_pki::generate_p384_csr("worker-rev", &[], &[]).unwrap();
        let wg_kp = ucloud_pki::WireGuardKeypair::generate();
        let pq_kp = ucloud_pki::PqPskKeypair::generate();
        let joined: NodeJoinResponse = srv
            .pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: created.join_bundle.join_token.clone(),
                wireguard_pubkey: wg_kp.public_key_b64.clone(),
                pq_encapsulation_key_b64: Some(pq_kp.encapsulation_key_b64()),
                endpoint: None,
                csr_pem: worker_csr,
                capabilities: NodeCapabilities::default(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let worker_id = joined.node.node_id.clone();

        let st_before: ClusterStatus = srv
            .standing_admin
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st_before.total_nodes, 2);
        assert_eq!(st_before.ready_nodes, 2);

        let rev: RevokeResponse = srv
            .admin
            .post(format!("{}/v1/nodes/{worker_id}/revoke", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(rev.revoked);

        // Bug 1: status.total_nodes must exclude revoked nodes (1/1 ready).
        let st_after: ClusterStatus = srv
            .standing_admin
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st_after.total_nodes, 1);
        assert_eq!(st_after.ready_nodes, 1);
        assert!(st_after.active_certs < st_before.active_certs);

        // Bug 2: revoked worker's node cert must be marked revoked in /v1/certs.
        let certs: Vec<IssuedCertRecord> = srv
            .standing_admin
            .get(format!("{}/v1/certs", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let worker_cert = certs
            .iter()
            .find(|c| c.serial_hex == joined.node_cert.serial_hex)
            .expect("worker cert record must exist");
        assert!(
            worker_cert.revoked_at.is_some(),
            "revoked worker's node certificate must be marked revoked"
        );
    }

    fn sample_big_worker_caps() -> NodeCapabilities {
        use ucloud_core::{DiskDevice, DiskMediaType, GpuDevice, GpuVendor};

        NodeCapabilities {
            cpu_cores: 32,
            memory_bytes: 128 * 1024 * 1024 * 1024,
            gpu_count: 1,
            os_pretty_name: "Ubuntu 24.04 LTS".to_string(),
            kernel_version: "6.8.0".to_string(),
            k3s_version: Some("v1.31.6+k3s1".to_string()),
            disks: vec![
                DiskDevice {
                    path: "/dev/nvme0n1".to_string(),
                    size_bytes: 1_000_000_000_000,
                    rotational: false,
                    mounted: true,
                    media_type: Some(DiskMediaType::Nvme),
                    model: Some("NVME-OS".to_string()),
                    mountpoints: vec!["/".to_string()],
                    os_disk: true,
                    has_data: true,
                },
                DiskDevice {
                    path: "/dev/sda".to_string(),
                    size_bytes: 8_000_000_000_000,
                    rotational: true,
                    mounted: false,
                    media_type: Some(DiskMediaType::Hdd),
                    model: Some("HDD-DATA".to_string()),
                    mountpoints: Vec::new(),
                    os_disk: false,
                    has_data: false,
                },
            ],
            gpus: vec![GpuDevice {
                vendor: GpuVendor::Amd,
                model: "AMD Radeon".to_string(),
                pci_address: "0000:02:00.0".to_string(),
                vendor_id: "0x1002".to_string(),
                device_id: "0x744c".to_string(),
                vram_bytes: Some(24 * 1024 * 1024 * 1024),
                driver: Some("amdgpu".to_string()),
                compute_ready: true,
            }],
            ..NodeCapabilities::default()
        }
    }

    async fn join_worker_with_caps(
        srv: &TestServer,
        hostname: &str,
        capabilities: NodeCapabilities,
    ) -> NodeJoinResponse {
        let created: CreateNodeResponse = srv
            .admin
            .post(format!("{}/v1/nodes", srv.base))
            .json(&CreateNodeRequest {
                hostname: hostname.to_string(),
                role: NodeRole::Worker,
                endpoint: None,
                keep_breakglass_ssh: false,
                site: None,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (node_csr, _node_key) =
            ucloud_pki::generate_p384_csr(hostname, &[], &[]).unwrap();
        let wg_kp = ucloud_pki::WireGuardKeypair::generate();
        srv.pinned
            .post(format!("{}/v1/nodes/join", srv.base))
            .json(&NodeJoinRequest {
                join_token: created.join_bundle.join_token.clone(),
                csr_pem: node_csr,
                wireguard_pubkey: wg_kp.public_key_b64.clone(),
                endpoint: None,
                pq_encapsulation_key_b64: None,
                capabilities,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn auto_user_quotas_and_per_user_quota_overrides_enforce_zsp() {
        let srv = spawn_test_server().await;
        let joined = join_worker_with_caps(
            &srv,
            "worker-big",
            sample_big_worker_caps(),
        )
        .await;
        assert_eq!(joined.node.hostname, "worker-big");

        // Status aggregates fleet capacity & Linux unlimited fair-share default.
        let st: ClusterStatus = srv
            .standing_admin
            .get(format!("{}/v1/status", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st.total_cpu_cores, 32);
        assert_eq!(st.total_gpus, 1);
        assert_eq!(st.total_storage_bytes, 9_000_000_000_000);
        assert_eq!(st.unclaimed_storage_bytes, 8_000_000_000_000);
        let default_q = st.default_user_quota.expect("default_user_quota");
        assert!(default_q.is_unlimited());

        // Standing non-elevated admin can READ quota, but CANNOT mutate (ZSP 403).
        let q0: UserQuotaResponse = srv
            .standing_admin
            .get(format!("{}/v1/users/alice/quota", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!q0.is_override);
        assert!(q0.effective.is_unlimited());

        let denied = srv
            .standing_admin
            .put(format!("{}/v1/users/alice/quota", srv.base))
            .json(&SetUserQuotaRequest {
                memory_requests: Some("96Gi".to_string()),
                memory_limits: Some("96Gi".to_string()),
                ..SetUserQuotaRequest::default()
            })
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);

        // Invalid quantity returns 400.
        let bad = srv
            .admin
            .put(format!("{}/v1/users/alice/quota", srv.base))
            .json(&SetUserQuotaRequest {
                memory_limits: Some("96gb".to_string()),
                ..SetUserQuotaRequest::default()
            })
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);

        // Elevated admin sets per-user override for large-RAM LLM job.
        let q1: UserQuotaResponse = srv
            .admin
            .put(format!("{}/v1/users/alice/quota", srv.base))
            .json(&SetUserQuotaRequest {
                cpu_requests: Some("24".to_string()),
                cpu_limits: Some("24".to_string()),
                memory_requests: Some("96Gi".to_string()),
                memory_limits: Some("96Gi".to_string()),
                max_pods: Some(64),
                reset: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(q1.is_override);
        assert_eq!(q1.effective.cpu_limits, "24");
        assert_eq!(q1.effective.memory_limits, "96Gi");
        assert_eq!(q1.effective.max_pods, 64);

        // Reset restores unlimited fair-share cluster default.
        let q2: UserQuotaResponse = srv
            .admin
            .put(format!("{}/v1/users/alice/quota", srv.base))
            .json(&SetUserQuotaRequest {
                reset: true,
                ..SetUserQuotaRequest::default()
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!q2.is_override);
        assert!(q2.effective.is_unlimited());
    }

    fn sample_fs_caps(
        total_gib: u64,
        media: ucloud_core::DiskMediaType,
    ) -> NodeCapabilities {
        const GIB: u64 = 1024 * 1024 * 1024;
        let total = total_gib * GIB;
        NodeCapabilities {
            cpu_cores: 8,
            memory_bytes: 32 * GIB,
            root_fs: Some(ucloud_core::RootFilesystemStats {
                mountpoint: "/".to_string(),
                total_bytes: total,
                used_bytes: 10 * GIB,
                available_bytes: total - 10 * GIB,
                reserved_bytes: ucloud_core::compute_storage_reserve_bytes(
                    total,
                ),
                media_type: Some(media),
            }),
            ..NodeCapabilities::default()
        }
    }

    #[tokio::test]
    async fn storage_pools_site_assignment_and_df_auto_topology() {
        use ucloud_api::{SetNodeSiteRequest, StorageDfResponse};
        use ucloud_core::DiskMediaType;

        let srv = spawn_test_server().await;

        // Fresh 1-node cluster auto-creates `default` (effective=1/2) & `scratch`.
        let df0: StorageDfResponse = srv
            .standing_admin
            .get(format!("{}/v1/storage/df", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(df0.engine, "longhorn");
        let default_pool =
            df0.pools.iter().find(|p| p.pool.name == "default").unwrap();
        assert!(default_pool.pool.is_default);
        assert_eq!(default_pool.pool.replicas, 2);
        assert_eq!(default_pool.effective_replicas, 1);
        assert!(df0.pools.iter().any(|p| p.pool.name == "scratch"
            && p.pool.replicas == 1
            && p.pool.site == "*"));

        // Move node1 to `east` and join workers in `east` (NVMe) and `west` (HDD).
        let node0_id = srv.init.bootstrap_bundle.node0_id.clone();
        let updated_node0: NodeRecord = srv
            .admin
            .put(format!("{}/v1/nodes/{node0_id}/site", srv.base))
            .json(&SetNodeSiteRequest {
                site: "east".to_string(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(updated_node0.site, "east");

        let east2 = join_worker_with_caps(
            &srv,
            "east-2",
            sample_fs_caps(1000, DiskMediaType::Nvme),
        )
        .await;
        let east3 = join_worker_with_caps(
            &srv,
            "east-3",
            sample_fs_caps(400, DiskMediaType::Nvme),
        )
        .await;
        let west1 = join_worker_with_caps(
            &srv,
            "west-1",
            sample_fs_caps(2000, DiskMediaType::Hdd),
        )
        .await;
        for (nid, site) in [
            (&east2.node.node_id, "east"),
            (&east3.node.node_id, "east"),
            (&west1.node.node_id, "west"),
        ] {
            let r = srv
                .admin
                .put(format!("{}/v1/nodes/{nid}/site", srv.base))
                .json(&SetNodeSiteRequest {
                    site: site.to_string(),
                })
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success());
        }

        // `east` auto-becomes default (3 ready nodes -> effective 2); `west` -> 1.
        // With node0=0 B, east-2=900 GiB pool, east-3=340 GiB pool @ 2x,
        // heterogeneous placement math caps usable capacity to east-3's 340 GiB!
        let df1: StorageDfResponse = srv
            .standing_admin
            .get(format!("{}/v1/storage/df", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let east_pool =
            df1.pools.iter().find(|p| p.pool.name == "east").unwrap();
        assert!(east_pool.pool.is_default);
        assert_eq!(east_pool.ready_nodes, 3);
        assert_eq!(east_pool.effective_replicas, 2);
        assert_eq!(east_pool.storage_class, "ucloud-east");
        assert_eq!(
            east_pool.usable_capacity_bytes,
            340 * 1024 * 1024 * 1024,
            "heterogeneous 2x pool must cap usable capacity to 340 GiB"
        );
        assert!(east_pool.available_bytes <= east_pool.usable_capacity_bytes);
        let west_pool =
            df1.pools.iter().find(|p| p.pool.name == "west").unwrap();
        assert_eq!(west_pool.ready_nodes, 1);
        assert_eq!(west_pool.effective_replicas, 1);
        // Empty auto-managed `default` pool is auto-pruned once all nodes move
        // to explicit sites and zero PVCs reference it.
        assert!(
            !df1.pools.iter().any(|p| p.pool.name == "default"),
            "empty auto-managed `default` pool should be auto-pruned: {:?}",
            df1.pools
        );
    }

    #[tokio::test]
    async fn storage_pool_crud_enforces_zsp_and_wan_guardrails() {
        use ucloud_api::{
            CreateStoragePoolRequest, StoragePoolMutationResponse,
            UpdateStoragePoolRequest,
        };
        use ucloud_core::StorageMediaFilter;

        let srv = spawn_test_server().await;

        // Standing admin is forbidden from mutating storage pools.
        let denied = srv
            .standing_admin
            .post(format!("{}/v1/storage/pools", srv.base))
            .json(&CreateStoragePoolRequest {
                name: "fast".to_string(),
                site: "default".to_string(),
                media: StorageMediaFilter::Nvme,
                replicas: 2,
                set_default: false,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);

        // Cross-site 2-copy pool is rejected (site="*" must use replicas=1).
        let bad_wan = srv
            .admin
            .post(format!("{}/v1/storage/pools", srv.base))
            .json(&CreateStoragePoolRequest {
                name: "bad-wan".to_string(),
                site: "*".to_string(),
                media: StorageMediaFilter::Any,
                replicas: 2,
                set_default: false,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(bad_wan.status(), reqwest::StatusCode::BAD_REQUEST);

        // Create custom NVMe pool `fast`, update it, then delete it.
        let created: StoragePoolMutationResponse = srv
            .admin
            .post(format!("{}/v1/storage/pools", srv.base))
            .json(&CreateStoragePoolRequest {
                name: "fast".to_string(),
                site: "default".to_string(),
                media: StorageMediaFilter::Nvme,
                replicas: 2,
                set_default: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(created.storage_class, "ucloud-fast");
        // Without a live k3s kubeconfig, the server must honestly report
        // deferred k8s sync rather than falsely claiming k8s_applied=true (#21).
        assert!(!created.k8s_applied);
        assert!(created.k8s_error.is_some());

        let updated: StoragePoolMutationResponse = srv
            .admin
            .put(format!("{}/v1/storage/pools/fast", srv.base))
            .json(&UpdateStoragePoolRequest {
                replicas: Some(3),
                ..UpdateStoragePoolRequest::default()
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(updated.pool.replicas, 3);

        // Cannot delete default pool or built-in scratch pool.
        let del_def = srv
            .admin
            .delete(format!("{}/v1/storage/pools/default", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(del_def.status(), reqwest::StatusCode::BAD_REQUEST);
        let del_scratch = srv
            .admin
            .delete(format!("{}/v1/storage/pools/scratch", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(del_scratch.status(), reqwest::StatusCode::BAD_REQUEST);

        // Deleting custom `fast` pool succeeds.
        let del_fast = srv
            .admin
            .delete(format!("{}/v1/storage/pools/fast", srv.base))
            .send()
            .await
            .unwrap();
        assert!(del_fast.status().is_success());
    }

    fn build_signed_test_distro_bundle(
        kp: &ucloud_pki::DualRootKeypair,
        cert_pem: &str,
        serial: u64,
        os_ver: &str,
    ) -> ucloud_api::OfflineArchiveBundle {
        let index = ucloud_distro::PackageIndex {
            schema_version: ucloud_distro::SCHEMA_VERSION,
            packages: vec![ucloud_distro::PackageSpec {
                name: "os-ubuntu-24.04".into(),
                version: os_ver.into(),
                summary: "Ubuntu 24.04 LTS".into(),
                priority: ucloud_distro::PackagePriority::Essential,
                driver: ucloud_distro::PackageDriver::OsApt,
                target_scope: ucloud_distro::TargetScope::AllNodes,
                drain_policy: ucloud_distro::DrainPolicy::Never,
                quorum_gate: false,
                triggers_reboot: false,
                pre_depends: Vec::new(),
                depends: Vec::new(),
                breaks: Vec::new(),
                step_policy: ucloud_distro::StepPolicy::Direct,
                phased_percent: None,
                catalog: Vec::new(),
                os_spec: Some(ucloud_distro::OsPackageSpec {
                    distro_id: "ubuntu".into(),
                    codenames: vec!["noble".into()],
                    required_apt_packages: vec!["open-iscsi".into()],
                    kernel_modules: vec!["iscsi_tcp".into()],
                    min_kernel: None,
                }),
                chart_name: None,
                k8s_namespace: None,
            }],
        };
        let idx_bytes = serde_json::to_vec(&index).unwrap();
        let idx_sha = hex::encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &idx_bytes)
                .as_ref(),
        );
        let rel = ucloud_distro::DistroRelease {
            schema_version: ucloud_distro::SCHEMA_VERSION,
            repo: "corp/dist-ucloud".into(),
            channel: ucloud_distro::Channel::Stable,
            release_id: format!("2026.12.31-{serial}"),
            serial,
            published_at: Utc::now(),
            valid_until: Utc::now() + chrono::Duration::days(14),
            min_ucloud_version: "0.2.2".into(),
            phased_percent: 100,
            packages_index_path: "packages.json".into(),
            packages_index_sha256: idx_sha,
            packages_index_size: u64::try_from(idx_bytes.len()).unwrap(),
            yanked: Vec::new(),
            advisories: Vec::new(),
        };
        let rel_bytes = serde_json::to_vec(&rel).unwrap();
        let sig =
            ucloud_distro::sign_release_dual_key(&rel_bytes, kp, cert_pem)
                .unwrap();
        ucloud_api::OfflineArchiveBundle {
            source_name: "corp".into(),
            release_json: String::from_utf8(rel_bytes).unwrap(),
            signature_json: Some(serde_json::to_string(&sig).unwrap()),
            dual_signature_json: None,
            packages_index_json: String::from_utf8(idx_bytes).unwrap(),
        }
    }

    #[tokio::test]
    async fn distro_e2e_zsp_dual_key_tuf_holds_and_transaction_circuit_breaker(
    ) {
        let srv = spawn_test_server().await;

        // 1. Standing read-only allowed; mutating distro endpoints forbidden.
        let srcs: ucloud_api::DistroSourcesResponse = srv
            .standing_admin
            .get(format!("{}/v1/distro/sources", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(srcs.sources[0].source.name, "official");
        let denied = srv
            .standing_admin
            .post(format!("{}/v1/distro/update", srv.base))
            .json(&ucloud_api::DistroUpdateRequest::default())
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Register dual-key corp mirror and push signed offline bundle.
        let kp = ucloud_pki::DualRootKeypair::generate().unwrap();
        let cert_pem = ucloud_pki::generate_self_signed_root_ca(
            &kp,
            &ucloud_core::OrgId::new(),
            "corp-distro",
            3650,
        )
        .unwrap();
        let add_resp = srv
            .admin
            .post(format!("{}/v1/distro/sources", srv.base))
            .json(&ucloud_api::AddDistroSourceRequest {
                source: ucloud_distro::DistroSource {
                    name: "corp".into(),
                    base_url: "https://mirror.corp.invalid".into(),
                    channel: ucloud_distro::Channel::Stable,
                    priority: 700,
                    enabled: true,
                    trust: ucloud_distro::TrustPolicy::UcloudDualKey {
                        repo: "corp/dist-ucloud".into(),
                        public_keys: vec![kp.public_key().unwrap()],
                    },
                },
            })
            .send()
            .await
            .unwrap();
        assert!(add_resp.status().is_success());

        let bundle_s5 =
            build_signed_test_distro_bundle(&kp, &cert_pem, 5, "24.04.3");
        let upd: ucloud_api::DistroUpdateResponse = srv
            .admin
            .post(format!("{}/v1/distro/update", srv.base))
            .json(&ucloud_api::DistroUpdateRequest {
                source_name: Some("corp".into()),
                offline_bundle: Some(bundle_s5),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(upd.active_release.unwrap().serial, 5);

        // 3. TUF rollback rejection (serial 4 < last_seen 5).
        let bundle_s4 =
            build_signed_test_distro_bundle(&kp, &cert_pem, 4, "24.04.3");
        let rollback = srv
            .admin
            .post(format!("{}/v1/distro/update", srv.base))
            .json(&ucloud_api::DistroUpdateRequest {
                source_name: Some("corp".into()),
                offline_bundle: Some(bundle_s4),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(rollback.status(), reqwest::StatusCode::BAD_REQUEST);

        verify_distro_hold_and_unhold(&srv).await;
        verify_distro_tx_heartbeat_and_circuit_breaker(&srv).await;
    }

    async fn verify_distro_hold_and_unhold(srv: &TestServer) {
        let _ = srv
            .admin
            .post(format!(
                "{}/v1/distro/packages/os-ubuntu-24.04/hold",
                srv.base
            ))
            .send()
            .await
            .unwrap();
        let held_plan: ucloud_api::DistroPlanResponse = srv
            .standing_admin
            .get(format!("{}/v1/distro/plan", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(held_plan.plan.phases.len(), 0);
        assert_eq!(held_plan.plan.skipped_held, vec!["os-ubuntu-24.04"]);

        let _ = srv
            .admin
            .post(format!(
                "{}/v1/distro/packages/os-ubuntu-24.04/unhold",
                srv.base
            ))
            .send()
            .await
            .unwrap();
    }

    async fn verify_distro_tx_heartbeat_and_circuit_breaker(srv: &TestServer) {
        let tx: ucloud_api::DistroTransaction = srv
            .admin
            .post(format!("{}/v1/distro/upgrade", srv.base))
            .json(&ucloud_api::DistroUpgradeRequest::default())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tx.state, ucloud_api::DistroTransactionState::Running);
        assert_eq!(tx.phases.len(), 1);
        assert_eq!(tx.phases[0].package, "os-ubuntu-24.04");
        assert_eq!(tx.current_nodes.len(), 1);
        let node0_id = tx.current_nodes[0].node_id.clone();

        let ca_bundle = srv.init.manifest.ca_bundle_pem();
        let node0_client = ucloud_api::build_mtls_client(
            &ca_bundle,
            &srv.init.bootstrap_bundle.node0_cert.chain_pem,
            srv.init
                .bootstrap_bundle
                .node0_cert
                .key_pem
                .as_deref()
                .unwrap(),
        )
        .unwrap();
        let hb_resp: NodeHeartbeatResponse = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/heartbeat", srv.base))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    cpu_cores: 4,
                    memory_bytes: 8 * 1024 * 1024 * 1024,
                    gpu_count: 0,
                    os_pretty_name: "Ubuntu 24.04.2 LTS".into(),
                    kernel_version: "6.8.0".into(),
                    k3s_version: Some("v1.37.4+k3s1".into()),
                    disks: Vec::new(),
                    gpus: Vec::new(),
                    arch: Some("amd64".into()),
                    ucloud_version: Some("0.2.2".into()),
                    etcd_version: Some("v3.5.37".into()),
                    root_fs: None,
                },
                k3s_ready: true,
                boot_id: Some("boot-1".into()),
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dir = hb_resp
            .distro_phase
            .expect("controller receives HeartbeatDistroDirective");
        assert_eq!(dir.package, "os-ubuntu-24.04");

        let paused: ucloud_api::DistroTransaction = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/distro/result", srv.base))
            .json(&ucloud_api::ReportDistroPhaseResultRequest {
                phase_token: dir.phase_token.clone(),
                succeeded: false,
                rolled_back: true,
                error: Some("simulated apt failure".into()),
                applied_versions: BTreeMap::new(),
                reboot_required: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paused.state, ucloud_api::DistroTransactionState::Paused);

        let resumed: ucloud_api::DistroTransaction = srv
            .admin
            .post(format!("{}/v1/distro/transactions/retry", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resumed.state, ucloud_api::DistroTransactionState::Running);

        let aborted: ucloud_api::DistroTransaction = srv
            .admin
            .post(format!("{}/v1/distro/transactions/abort", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(aborted.state, ucloud_api::DistroTransactionState::Aborted);
    }

    fn build_signed_k3s_dual_bundle(
        kp: &ucloud_pki::DualRootKeypair,
        cert_pem: &str,
        payload: &[u8],
    ) -> (ucloud_api::OfflineArchiveBundle, String) {
        let payload_sha = hex::encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, payload)
                .as_ref(),
        );
        let mk_entry =
            |ver: &str, url: &str| ucloud_distro::PackageReleaseEntry {
                version: ver.into(),
                pre_depends: Vec::new(),
                depends: Vec::new(),
                artifacts: BTreeMap::from([(
                    "amd64".into(),
                    ucloud_distro::ArtifactRef {
                        urls: vec![url.into()],
                        sha256: payload_sha.clone(),
                        size: Some(u64::try_from(payload.len()).unwrap()),
                        format: ucloud_distro::ArtifactFormat::Binary,
                    },
                )]),
            };
        let k3s_index = ucloud_distro::PackageIndex {
            schema_version: ucloud_distro::SCHEMA_VERSION,
            packages: vec![ucloud_distro::PackageSpec {
                name: "k3s".into(),
                version: "v1.33.13+k3s2".into(),
                summary: "k3s".into(),
                priority: ucloud_distro::PackagePriority::Essential,
                driver: ucloud_distro::PackageDriver::HostBinary,
                target_scope:
                    ucloud_distro::TargetScope::ControllersFirstThenWorkers,
                drain_policy: ucloud_distro::DrainPolicy::Always,
                quorum_gate: true,
                triggers_reboot: false,
                pre_depends: Vec::new(),
                depends: Vec::new(),
                breaks: Vec::new(),
                step_policy: ucloud_distro::StepPolicy::MinorByMinor,
                phased_percent: None,
                catalog: vec![
                    mk_entry("v1.32.10+k3s1", "https://example.invalid/1.32"),
                    mk_entry("v1.33.13+k3s2", "https://example.invalid/1.33"),
                ],
                os_spec: None,
                chart_name: None,
                k8s_namespace: None,
            }],
        };
        let idx_bytes = serde_json::to_vec(&k3s_index).unwrap();
        let idx_sha = hex::encode(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &idx_bytes)
                .as_ref(),
        );
        let rel = ucloud_distro::DistroRelease {
            schema_version: ucloud_distro::SCHEMA_VERSION,
            repo: "corp/dist-ucloud".into(),
            channel: ucloud_distro::Channel::Stable,
            release_id: "2026.12.31-10".into(),
            serial: 10,
            published_at: Utc::now(),
            valid_until: Utc::now() + chrono::Duration::days(14),
            min_ucloud_version: "0.2.2".into(),
            phased_percent: 100,
            packages_index_path: "packages.json".into(),
            packages_index_sha256: idx_sha,
            packages_index_size: u64::try_from(idx_bytes.len()).unwrap(),
            yanked: Vec::new(),
            advisories: Vec::new(),
        };
        let rel_bytes = serde_json::to_vec(&rel).unwrap();
        let dual_sig =
            ucloud_distro::sign_release_dual_key(&rel_bytes, kp, cert_pem)
                .unwrap();
        let bundle = ucloud_api::OfflineArchiveBundle {
            source_name: "corp".into(),
            release_json: String::from_utf8(rel_bytes).unwrap(),
            signature_json: Some("{\"not\":\"dual-sig\"}".into()),
            dual_signature_json: Some(
                serde_json::to_string(&dual_sig).unwrap(),
            ),
            packages_index_json: String::from_utf8(idx_bytes).unwrap(),
        };
        (bundle, payload_sha)
    }

    async fn register_test_dual_key_source(
        srv: &TestServer,
    ) -> (ucloud_pki::DualRootKeypair, String) {
        let kp = ucloud_pki::DualRootKeypair::generate().unwrap();
        let cert_pem = ucloud_pki::generate_self_signed_root_ca(
            &kp,
            &ucloud_core::OrgId::new(),
            "corp-distro",
            3650,
        )
        .unwrap();
        let add_resp = srv
            .admin
            .post(format!("{}/v1/distro/sources", srv.base))
            .json(&ucloud_api::AddDistroSourceRequest {
                source: ucloud_distro::DistroSource {
                    name: "corp".into(),
                    base_url: "https://mirror.corp.invalid".into(),
                    channel: ucloud_distro::Channel::Stable,
                    priority: 700,
                    enabled: true,
                    trust: ucloud_distro::TrustPolicy::UcloudDualKey {
                        repo: "corp/dist-ucloud".into(),
                        public_keys: vec![kp.public_key().unwrap()],
                    },
                },
            })
            .send()
            .await
            .unwrap();
        assert!(add_resp.status().is_success());
        (kp, cert_pem)
    }

    #[tokio::test]
    async fn distro_e2e_review_hardening_guards() {
        let srv = spawn_test_server().await;
        let (kp, cert_pem) = register_test_dual_key_source(&srv).await;

        // Finding #24 + #14: dual-key selection + air-gap artifact upload.
        let payload = b"airgap-k3s-binary-bytes";
        let (dual_bundle, payload_sha) =
            build_signed_k3s_dual_bundle(&kp, &cert_pem, payload);
        let upd_resp = srv
            .admin
            .post(format!("{}/v1/distro/update", srv.base))
            .json(&ucloud_api::DistroUpdateRequest {
                source_name: Some("corp".into()),
                offline_bundle: Some(dual_bundle),
            })
            .send()
            .await
            .unwrap();
        assert!(upd_resp.status().is_success());

        let upload_resp = srv
            .admin
            .post(format!("{}/v1/distro/artifacts/{payload_sha}", srv.base))
            .body(payload.to_vec())
            .send()
            .await
            .unwrap();
        assert!(upload_resp.status().is_success());
        let dl_bytes = srv
            .admin
            .get(format!("{}/v1/distro/artifacts/{payload_sha}", srv.base))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(dl_bytes.as_ref(), payload);

        // Finding #2: refuse planning unknown k3s, then solve MinorByMinor
        // once heartbeat reports v1.31.6+k3s1 into /ucloud/node-status/.
        let unknown_plan = srv
            .standing_admin
            .get(format!("{}/v1/distro/plan", srv.base))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown_plan.status(), reqwest::StatusCode::BAD_REQUEST);

        let node0_id = srv.init.bootstrap_bundle.node0_id.clone();
        let node0_client = ucloud_api::build_mtls_client(
            &srv.init.manifest.ca_bundle_pem(),
            &srv.init.bootstrap_bundle.node0_cert.chain_pem,
            srv.init
                .bootstrap_bundle
                .node0_cert
                .key_pem
                .as_deref()
                .unwrap(),
        )
        .unwrap();
        send_k3s_heartbeat(&srv.base, &node0_client, &node0_id).await;

        let plan_resp: ucloud_api::DistroPlanResponse = srv
            .standing_admin
            .get(format!("{}/v1/distro/plan", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(plan_resp.plan.phases.len(), 2);
        assert_eq!(
            plan_resp.plan.phases[0].to_version.as_deref(),
            Some("v1.32.10+k3s1")
        );
        assert_eq!(
            plan_resp.plan.phases[1].to_version.as_deref(),
            Some("v1.33.13+k3s2")
        );

        verify_distro_config_merge_and_unset(&srv).await;
        verify_distro_tx_legacy_conflict_and_retry(
            &srv,
            &node0_client,
            &node0_id,
        )
        .await;
    }

    async fn send_k3s_heartbeat(
        base: &str,
        node_client: &reqwest::Client,
        node_id: &NodeId,
    ) -> NodeHeartbeatResponse {
        let resp = node_client
            .post(format!("{base}/v1/nodes/{node_id}/heartbeat"))
            .json(&NodeHeartbeatRequest {
                capabilities: NodeCapabilities {
                    cpu_cores: 4,
                    memory_bytes: 8 * 1024 * 1024 * 1024,
                    gpu_count: 0,
                    os_pretty_name: "Ubuntu 24.04.2 LTS".into(),
                    kernel_version: "6.8.0".into(),
                    k3s_version: Some("v1.31.6+k3s1".into()),
                    disks: Vec::new(),
                    gpus: Vec::new(),
                    arch: Some("amd64".into()),
                    ucloud_version: Some("0.2.2".into()),
                    etcd_version: Some("v3.5.37".into()),
                    root_fs: None,
                },
                k3s_ready: true,
                boot_id: Some("boot-1".into()),
                reboot_required: false,
                reboot_required_pkgs: Vec::new(),
            })
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        resp.json().await.unwrap()
    }

    async fn verify_distro_config_merge_and_unset(srv: &TestServer) {
        let url = format!("{}/v1/distro/packages/longhorn/config", srv.base);
        let resp1 = srv
            .admin
            .post(&url)
            .json(&ucloud_api::SetPackageConfigRequest {
                values: BTreeMap::from([(
                    "defaultSettings.defaultReplicaCount".into(),
                    serde_json::json!(3),
                )]),
                unset: Vec::new(),
            })
            .send()
            .await
            .unwrap();
        assert!(resp1.status().is_success());
        let cfg1: ucloud_api::DistroPackageDetailResponse =
            resp1.json().await.unwrap();
        assert_eq!(cfg1.config["defaultSettings"]["defaultReplicaCount"], 3);

        let resp2 = srv
            .admin
            .post(&url)
            .json(&ucloud_api::SetPackageConfigRequest {
                values: BTreeMap::from([(
                    "defaultSettings.storageMinimalAvailablePercentage".into(),
                    serde_json::json!(10),
                )]),
                unset: Vec::new(),
            })
            .send()
            .await
            .unwrap();
        assert!(resp2.status().is_success());
        let cfg2: ucloud_api::DistroPackageDetailResponse =
            resp2.json().await.unwrap();
        assert_eq!(cfg2.config["defaultSettings"]["defaultReplicaCount"], 3);
        assert_eq!(
            cfg2.config["defaultSettings"]
                ["storageMinimalAvailablePercentage"],
            10
        );

        let resp3 = srv
            .admin
            .post(&url)
            .json(&ucloud_api::SetPackageConfigRequest {
                values: BTreeMap::new(),
                unset: vec!["defaultSettings.defaultReplicaCount".into()],
            })
            .send()
            .await
            .unwrap();
        assert!(resp3.status().is_success());
        let cfg3: ucloud_api::DistroPackageDetailResponse =
            resp3.json().await.unwrap();
        assert!(cfg3.config["defaultSettings"]
            .get("defaultReplicaCount")
            .is_none());
        assert_eq!(
            cfg3.config["defaultSettings"]
                ["storageMinimalAvailablePercentage"],
            10
        );
    }

    async fn verify_distro_tx_legacy_conflict_and_retry(
        srv: &TestServer,
        node0_client: &reqwest::Client,
        node0_id: &NodeId,
    ) {
        let tx: ucloud_api::DistroTransaction = srv
            .admin
            .post(format!("{}/v1/distro/upgrade", srv.base))
            .json(&ucloud_api::DistroUpgradeRequest::default())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tx.state, ucloud_api::DistroTransactionState::Running);

        let legacy_conflict = srv
            .admin
            .post(format!("{}/v1/upgrades/plan", srv.base))
            .json(&ucloud_api::CreateUpgradePlanRequest {
                targets: Vec::new(),
                drain_nodes: None,
                converge_platform: true,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(legacy_conflict.status(), reqwest::StatusCode::CONFLICT);

        let hb_dir =
            send_k3s_heartbeat(&srv.base, node0_client, node0_id).await;
        let phase_tok = hb_dir.distro_phase.unwrap().phase_token;
        let _paused: ucloud_api::DistroTransaction = node0_client
            .post(format!("{}/v1/nodes/{node0_id}/distro/result", srv.base))
            .json(&ucloud_api::ReportDistroPhaseResultRequest {
                phase_token: phase_tok,
                succeeded: false,
                rolled_back: false,
                error: Some("simulated error".into()),
                applied_versions: BTreeMap::new(),
                reboot_required: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let retried: ucloud_api::DistroTransaction = srv
            .admin
            .post(format!("{}/v1/distro/transactions/retry", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            retried.current_nodes[0].phase,
            ucloud_api::NodeUpgradePhase::Pending
        );
        assert!(retried.current_nodes[0].started_at.is_none());

        let _ = srv
            .admin
            .post(format!("{}/v1/distro/transactions/abort", srv.base))
            .send()
            .await
            .unwrap();
    }
}
