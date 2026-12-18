use std::net::SocketAddr;

use axum::extract::{Extension, Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{info, warn};
use ucloud_api::{
    build_server_tls_config, CertRenewRequest, CreateNodeRequest,
    CreateNodeResponse, CreateUserRequest, CreateUserResponse, HealthResponse,
    IssueServiceCertRequest, NodeHeartbeatRequest, NodeHeartbeatResponse,
    NodeJoinRequest, NodeJoinResponse, RevokeResponse, UserEnrollRequest,
    UserEnrollResponse,
};
use ucloud_bundle::{
    generate_secret_token, hash_token_sha384, NodeJoinBundle, UserInviteBundle,
};
use ucloud_core::{
    authorize, validate_dns_label, Action, CallerIdentity, ClusterStatus,
    EnrollmentTokenRecord, IssuedCertRecord, NodeCapabilities, NodeId,
    NodeRecord, NodeState, PolicyConstraints, PrincipalId, PrincipalKind,
    PrincipalRecord, Role, TokenPurpose,
};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::{
    encapsulate_wg_psk, parse_cert_info, sign_infra_csr, sign_user_csr,
    verify_cert_signed_by, InfraCertRequest, IssuedCertBundle,
    UserCertRequest,
};
use uuid::Uuid;

use crate::acme;
use crate::k8s::{probe_k8s_health, reconcile_user_namespace};
use crate::state::AppState;
use crate::store::{get_json, list_json, put_json};
use crate::CtlError;

/// Verified X.509 client certificate PEM extracted from the TLS session.
#[derive(Clone, Default)]
pub struct PeerClientCert(pub Option<String>);

/// Remote peer socket address injected per TLS connection.
#[derive(Clone, Copy)]
pub struct PeerSocketAddr(pub SocketAddr);

/// Builds the full `ucloud-ctl` Axum router (API + ACME v2 issuer).
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/manifest", get(get_manifest))
        .route("/v1/status", get(get_status))
        .route("/v1/enroll/user", post(enroll_user))
        .route("/v1/certs/renew", post(renew_self_cert))
        .route("/v1/users", get(list_users).post(create_user))
        .route("/v1/users/{username}/revoke", post(revoke_user))
        .route("/v1/nodes", get(list_nodes).post(create_node))
        .route("/v1/nodes/join", post(join_node))
        .route("/v1/nodes/{node_id}/heartbeat", post(node_heartbeat))
        .route("/v1/nodes/{node_id}/revoke", post(revoke_node))
        .route("/v1/certs", get(list_certs))
        .route("/v1/certs/service", post(issue_service_cert))
        .route("/v1/certs/{serial}/revoke", post(revoke_cert))
        .route("/acme/directory", get(acme::directory))
        .route(
            "/acme/new-nonce",
            get(acme::new_nonce).head(acme::new_nonce),
        )
        .route("/acme/new-account", post(acme::new_account))
        .route("/acme/new-order", post(acme::new_order))
        .route(
            "/acme/order/{id}",
            get(acme::get_order).post(acme::get_order),
        )
        .route("/acme/order/{id}/finalize", post(acme::finalize_order))
        .route("/acme/cert/{id}", get(acme::get_cert).post(acme::get_cert))
        .with_state(state)
}

/// Serves `ucloud-ctl` over TLS 1.3 / mTLS on `listener`, extracting each
/// peer's verified client certificate into `PeerClientCert` request extensions.
pub async fn serve_tls(
    listener: TcpListener,
    state: AppState,
) -> Result<(), CtlError> {
    let manifest = state.current_manifest().await?;
    let ca_bundle = manifest.ca_bundle_pem();
    let ctl_key =
        state.controller_cert().key_pem.as_deref().ok_or_else(|| {
            CtlError::Internal("missing controller key".into())
        })?;
    let tls_cfg = build_server_tls_config(
        &state.controller_cert().chain_pem,
        ctl_key,
        &ca_bundle,
    )
    .map_err(|e| CtlError::Internal(e.to_string()))?;

    let acceptor = TlsAcceptor::from(tls_cfg);
    let router = build_router(state);
    let addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 8443)));
    info!(listen = %addr, "ucloud-ctl mTLS API listening");

    loop {
        let (tcp, peer_addr) = listener
            .accept()
            .await
            .map_err(|e| CtlError::Internal(e.to_string()))?;
        let acceptor = acceptor.clone();
        let router = router.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(tcp).await {
                Ok(s) => s,
                Err(err) => {
                    warn!(error = %err, "TLS handshake failed");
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

async fn authenticate_caller(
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

    // Node daemon certificates MUST chain to Infrastructure CA and carry
    // `spiffe://<org_id>/node/<node_id>`.
    if let Some(spiffe) = &info.spiffe_uri {
        if let Some(node_id) =
            spiffe.strip_prefix(&format!("spiffe://{}/node/", state.org_id()))
        {
            verify_cert_signed_by(cert_pem, &state.infra_ca().cert_pem)
                .map_err(|_| {
                    CtlError::Unauthenticated(
                        "node certificate must be issued by Infrastructure CA"
                            .into(),
                    )
                })?;
            let node: NodeRecord =
                get_json(state.store(), &format!("/ucloud/nodes/{node_id}"))
                    .await?
                    .ok_or_else(|| {
                        CtlError::Unauthenticated(format!(
                            "unknown node `{node_id}`"
                        ))
                    })?;
            if node.state == NodeState::Revoked {
                return Err(CtlError::Unauthenticated(
                    "node has been revoked".into(),
                ));
            }
            return Ok(CallerIdentity {
                username: node.node_id.to_string(),
                kind: PrincipalKind::Service,
                role: Role::Operator,
                org_domain: state.config().org_domain.clone(),
                constraints: PolicyConstraints::default(),
            });
        }
    }

    // Human and AI agent principals MUST chain strictly to User/Identity CA
    // (never Infrastructure CA / service certs) and carry a matching SPIFFE
    // principal URI.
    verify_cert_signed_by(cert_pem, &state.identity_ca().cert_pem).map_err(
        |_| {
            CtlError::Unauthenticated(
                "client certificate must be issued by User/Identity CA".into(),
            )
        },
    )?;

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
        "spiffe://{}/principal/{}/{}",
        state.org_id(),
        principal.kind,
        principal.username
    );
    if info.spiffe_uri.as_deref() != Some(expected_spiffe.as_str()) {
        return Err(CtlError::Unauthenticated(
            "principal certificate SPIFFE URI mismatch".into(),
        ));
    }

    if principal.revoked {
        return Err(CtlError::Unauthenticated(format!(
            "principal `{}` is revoked",
            principal.username
        )));
    }

    Ok(CallerIdentity {
        username: principal.username,
        kind: principal.kind,
        role: principal.role,
        org_domain: state.config().org_domain.clone(),
        constraints: principal.constraints,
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
) -> Result<Json<GlobalManifest>, CtlError> {
    Ok(Json(state.current_manifest().await?))
}

async fn get_status(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<ClusterStatus>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;

    let manifest = state.current_manifest().await?;
    let nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
    let principals: Vec<PrincipalRecord> =
        list_json(state.store(), "/ucloud/principals/").await?;
    let certs: Vec<IssuedCertRecord> =
        list_json(state.store(), "/ucloud/certs/").await?;

    let ready_nodes =
        nodes.iter().filter(|n| n.state == NodeState::Ready).count();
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
                && n.state == NodeState::Ready
        })
        .count();
    let active_certs = certs.iter().filter(|c| c.revoked_at.is_none()).count();
    let (k3s_healthy, cert_manager_ready) =
        probe_k8s_health(state.kubeconfig()).await;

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
        total_nodes: nodes.len(),
        ready_nodes,
        total_principals: principals.iter().filter(|p| !p.revoked).count(),
        active_certs,
        k3s_healthy,
        cert_manager_ready,
    }))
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

    reconcile_user_namespace(
        state.kubeconfig(),
        &principal,
        &state.config().user_quotas,
    )
    .await;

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

async fn enroll_user(
    State(state): State<AppState>,
    Json(req): Json<UserEnrollRequest>,
) -> Result<Json<UserEnrollResponse>, CtlError> {
    let hash = hash_token_sha384(&req.enroll_token);
    let token_key = format!("/ucloud/tokens/{hash}");
    let mut token_rec: EnrollmentTokenRecord =
        get_json(state.store(), &token_key).await?.ok_or_else(|| {
            CtlError::Unauthenticated("invalid enrollment token".into())
        })?;

    if token_rec.consumed_at.is_some() || token_rec.expires_at < Utc::now() {
        return Err(CtlError::Unauthenticated(
            "enrollment token is expired or already consumed".into(),
        ));
    }

    let TokenPurpose::UserEnroll { username, .. } = &token_rec.purpose else {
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
    if principal.revoked {
        return Err(CtlError::Forbidden("principal is revoked".into()));
    }

    let cert = sign_user_csr(
        state.identity_ca(),
        state.root_ca_cert_pem(),
        &req.csr_pem,
        &UserCertRequest {
            org_id: state.org_id(),
            username: &principal.username,
            kind: principal.kind,
            role: principal.role,
            ttl_days: state.config().pki.user_cert_ttl_days,
        },
    )?;

    token_rec.consumed_at = Some(Utc::now());
    put_json(state.store(), &token_key, &token_rec).await?;
    record_issued_cert(
        &state,
        &cert,
        &principal.username,
        &principal.username,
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

    let cert = sign_user_csr(
        state.identity_ca(),
        state.root_ca_cert_pem(),
        &req.csr_pem,
        &UserCertRequest {
            org_id: state.org_id(),
            username: &caller.username,
            kind: caller.kind,
            role: caller.role,
            ttl_days: state.config().pki.user_cert_ttl_days,
        },
    )?;
    record_issued_cert(
        &state,
        &cert,
        &caller.username,
        &caller.username,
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

    let key = format!("/ucloud/principals/{username}");
    let mut principal: PrincipalRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("user `{username}`")))?;
    principal.revoked = true;
    principal.revoked_at = Some(Utc::now());
    put_json(state.store(), &key, &principal).await?;

    Ok(Json(RevokeResponse {
        revoked: true,
        target: username,
    }))
}

async fn list_nodes(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<Vec<NodeRecord>>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;
    let nodes: Vec<NodeRecord> =
        list_json(state.store(), "/ucloud/nodes/").await?;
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

    let node_id = NodeId::new();
    let wg_ip = state.allocate_wireguard_ip().await?;
    let node = NodeRecord {
        node_id: node_id.clone(),
        cluster_id: state.cluster0_id().clone(),
        hostname: req.hostname.clone(),
        role: req.role,
        state: NodeState::Pending,
        wireguard_ip: wg_ip,
        wireguard_pubkey: String::new(),
        endpoint: req.endpoint,
        capabilities: NodeCapabilities::default(),
        enrolled_at: Utc::now(),
        last_seen: Utc::now(),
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
    let mut token_rec: EnrollmentTokenRecord =
        get_json(state.store(), &token_key).await?.ok_or_else(|| {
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

    let node_key = format!("/ucloud/nodes/{node_id}");
    let mut node: NodeRecord = get_json(state.store(), &node_key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::Forbidden("node has been revoked".into()));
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

    token_rec.consumed_at = Some(Utc::now());
    put_json(state.store(), &token_key, &token_rec).await?;
    record_issued_cert(
        &state,
        &node_cert,
        &hostname,
        "system:nodes",
        dns_names,
    )
    .await?;

    let pq_psk_ciphertext_b64 = match &req.pq_encapsulation_key_b64 {
        Some(ek_b64) => {
            let (ct, _psk) = encapsulate_wg_psk(ek_b64)?;
            Some(ct)
        }
        None => None,
    };

    let manifest = state.refresh_manifest_cache().await?;
    let k3s_token: String = get_json(state.store(), "/ucloud/k3s_token")
        .await?
        .unwrap_or_default();
    let k3s_server_url = format!("https://{}:6443", state.node0_wg_ip());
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

async fn node_heartbeat(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
    Json(req): Json<NodeHeartbeatRequest>,
) -> Result<Json<NodeHeartbeatResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    if caller.username != node_id && caller.role < Role::ClusterAdmin {
        return Err(CtlError::Forbidden(
            "node may only report its own heartbeat".into(),
        ));
    }

    let key = format!("/ucloud/nodes/{node_id}");
    let mut node: NodeRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    if node.state == NodeState::Revoked {
        return Err(CtlError::Forbidden("node is revoked".into()));
    }
    node.capabilities = req.capabilities;
    node.state = if req.k3s_ready {
        NodeState::Ready
    } else {
        NodeState::Pending
    };
    node.last_seen = Utc::now();
    put_json(state.store(), &key, &node).await?;

    let manifest = state.current_manifest().await?;
    let wireguard_peers = manifest.bootstrap_cache.wireguard_peers.clone();
    Ok(Json(NodeHeartbeatResponse {
        manifest,
        wireguard_peers,
        peer_psks: std::collections::BTreeMap::new(),
    }))
}

async fn revoke_node(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Path(node_id): Path<String>,
) -> Result<Json<RevokeResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ManageNodes)?;

    let key = format!("/ucloud/nodes/{node_id}");
    let mut node: NodeRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("node `{node_id}`")))?;
    node.state = NodeState::Revoked;
    put_json(state.store(), &key, &node).await?;
    let _ = state.refresh_manifest_cache().await?;

    Ok(Json(RevokeResponse {
        revoked: true,
        target: node_id,
    }))
}

async fn list_certs(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<Vec<IssuedCertRecord>>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::ReadStatus)?;
    let all: Vec<IssuedCertRecord> =
        list_json(state.store(), "/ucloud/certs/").await?;
    let filtered = if caller.role >= Role::ClusterAdmin {
        all
    } else {
        all.into_iter()
            .filter(|c| c.owner_username == caller.username)
            .collect()
    };
    Ok(Json(filtered))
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
        },
    )?;
    record_issued_cert(
        &state,
        &cert,
        &req.common_name,
        &caller.username,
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
    let key = format!("/ucloud/certs/{serial}");
    let mut rec: IssuedCertRecord = get_json(state.store(), &key)
        .await?
        .ok_or_else(|| CtlError::NotFound(format!("cert `{serial}`")))?;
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
        target: serial,
    }))
}

async fn record_issued_cert(
    state: &AppState,
    bundle: &IssuedCertBundle,
    subject_cn: &str,
    owner_username: &str,
    dns_names: Vec<String>,
) -> Result<(), CtlError> {
    let rec = IssuedCertRecord {
        serial_hex: bundle.serial_hex.clone(),
        subject_cn: subject_cn.to_string(),
        owner_username: owner_username.to_string(),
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
        admin: reqwest::Client,
        pinned: reqwest::Client,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn spawn_test_server() -> TestServer {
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
        let admin = build_mtls_client(
            &ca,
            &init.admin_cert.chain_pem,
            init.admin_cert.key_pem.as_deref().unwrap(),
        )
        .unwrap();
        let pinned = build_pinned_client(&ca).unwrap();
        TestServer {
            base,
            init,
            admin,
            pinned,
            handle,
        }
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

        let order_body = serde_json::json!({
            "identifiers": [{"type": "dns", "value": "web.acme.ucloud"}]
        });
        let order: serde_json::Value = srv
            .pinned
            .post(&dir.new_order)
            .json(&order_body)
            .send()
            .await
            .unwrap()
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
        let fin: serde_json::Value = srv
            .pinned
            .post(finalize_url)
            .json(&serde_json::json!({
                "csr": URL_SAFE_NO_PAD.encode(csr_der),
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cert_url = fin["certificate"].as_str().unwrap();
        let cert_chain = srv
            .pinned
            .get(cert_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(cert_chain.contains("BEGIN CERTIFICATE"));

        // Reserved control-plane and wildcard ACME domains must be rejected.
        for forbidden_dns in
            ["c0.acme.ucloud", "*.acme.ucloud", "x.nodes.acme.ucloud"]
        {
            let rej = srv
                .pinned
                .post(&dir.new_order)
                .json(&serde_json::json!({
                    "identifiers": [{"type": "dns", "value": forbidden_dns}]
                }))
                .send()
                .await
                .unwrap();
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

        // Attack: `bob` requests a service cert with CN="alice" in his own
        // DNS namespace, then attempts to authenticate to ucloud-ctl as alice.
        let (spoof_csr, spoof_key) = generate_p384_csr(
            "alice",
            &["web.bob.svc.acme.ucloud".to_string()],
            &[],
        )
        .unwrap();
        let spoof_cert: IssuedCertBundle = bob
            .post(format!("{}/v1/certs/service", srv.base))
            .json(&IssueServiceCertRequest {
                common_name: "alice".to_string(),
                dns_names: vec!["web.bob.svc.acme.ucloud".to_string()],
                ip_addrs: vec![],
                csr_pem: spoof_csr,
                ttl_days: Some(7),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let attacker =
            build_mtls_client(&ca, &spoof_cert.chain_pem, &spoof_key).unwrap();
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
}
