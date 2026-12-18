use std::net::IpAddr;

use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ucloud_api::AcmeDirectory;
use ucloud_core::{IssuedCertRecord, NodeRecord, NodeState};
use ucloud_pki::{sign_infra_csr, InfraCertRequest};
use uuid::Uuid;

use crate::server::PeerSocketAddr;
use crate::state::AppState;
use crate::store::{get_json, list_json, put_json};
use crate::CtlError;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AcmeOrder {
    id: String,
    status: String,
    dns_names: Vec<String>,
    cert_chain_pem: Option<String>,
}

/// Enforces that ACME endpoints are reachable only from cluster-internal
/// infrastructure (loopback, pod CIDR, or active cluster node WireGuard IPs)
/// — never public/LAN interfaces or workstation WireGuard devices.
async fn ensure_internal_acme_peer(
    state: &AppState,
    peer: &PeerSocketAddr,
) -> Result<(), CtlError> {
    let ip = peer.0.ip();
    if is_internal_acme_ip(state, ip).await? {
        return Ok(());
    }
    Err(CtlError::Forbidden(format!(
        "ACME endpoint is restricted to cluster nodes and pod networks \
         (rejected {ip})"
    )))
}

pub async fn is_internal_acme_ip(
    state: &AppState,
    ip: IpAddr,
) -> Result<bool, CtlError> {
    if ip.is_loopback() {
        return Ok(true);
    }
    let IpAddr::V4(v4) = ip else {
        return Ok(false);
    };
    let net = &state.config().network;
    if net.pod_cidr.contains(&v4) {
        return Ok(true);
    }
    if net.wireguard_cidr.contains(&v4) {
        // Allow only registered active cluster nodes (controllers/workers),
        // never workstation WireGuard peers (`WgDeviceRecord`).
        let nodes: Vec<NodeRecord> =
            list_json(state.store(), "/ucloud/nodes/").await?;
        let is_cluster_node = nodes
            .iter()
            .any(|n| n.state != NodeState::Revoked && n.wireguard_ip == v4);
        return Ok(is_cluster_node);
    }
    Ok(false)
}

/// Validates an ACME DNS identifier: must reside under `.<org_domain>` or
/// `.svc.cluster.local`, must not contain wildcards, and must never claim
/// reserved Cluster 0 control-plane or node hostnames.
pub fn validate_acme_dns_name(
    dns: &str,
    org_domain: &str,
) -> Result<(), CtlError> {
    let lower = dns.to_ascii_lowercase();
    if lower.contains('*') || lower.is_empty() {
        return Err(CtlError::Forbidden(format!(
            "wildcard or empty ACME domain `{dns}` is forbidden"
        )));
    }
    let org_suffix = format!(".{org_domain}");
    let allowed =
        lower.ends_with(&org_suffix) || lower.ends_with(".svc.cluster.local");
    if !allowed {
        return Err(CtlError::Forbidden(format!(
            "ACME domain `{dns}` outside `.{org_domain}`"
        )));
    }
    let reserved_exact = [
        format!("c0.{org_domain}"),
        format!("ctl.{org_domain}"),
        format!("etcd.{org_domain}"),
    ];
    let nodes_suffix = format!(".nodes.{org_domain}");
    if reserved_exact.contains(&lower) || lower.ends_with(&nodes_suffix) {
        return Err(CtlError::Forbidden(format!(
            "ACME domain `{dns}` is reserved for cluster infrastructure"
        )));
    }
    Ok(())
}

/// RFC 8555 ACME directory consumed by `cert-manager` on k3s.
pub async fn directory(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    headers: HeaderMap,
) -> Result<Json<AcmeDirectory>, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let base = external_base_url(&state, &headers);
    Ok(Json(AcmeDirectory {
        new_nonce: format!("{base}/acme/new-nonce"),
        new_account: format!("{base}/acme/new-account"),
        new_order: format!("{base}/acme/new-order"),
    }))
}

pub async fn new_nonce(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    method: axum::http::Method,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let nonce = fresh_nonce();
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&nonce) {
        headers.insert("Replay-Nonce", val);
    }
    headers.insert("Cache-Control", HeaderValue::from_static("no-store"));
    let status = if method == axum::http::Method::HEAD {
        StatusCode::OK
    } else {
        StatusCode::NO_CONTENT
    };
    Ok((status, headers))
}

pub async fn new_account(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    headers: HeaderMap,
    body: String,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let payload = decode_jws_payload(&body).unwrap_or_else(|_| json!({}));
    let base = external_base_url(&state, &headers);
    let acct_id = "ucloud-default-acct";
    let mut resp_headers = nonce_headers();
    if let Ok(loc) =
        HeaderValue::from_str(&format!("{base}/acme/acct/{acct_id}"))
    {
        resp_headers.insert("Location", loc);
    }
    let status = if payload
        .get("onlyReturnExisting")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((
        status,
        resp_headers,
        Json(json!({
            "status": "valid",
            "orders": format!("{base}/acme/acct/{acct_id}/orders"),
        })),
    ))
}

pub async fn get_account(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    headers: HeaderMap,
    Path(acct_id): Path<String>,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let base = external_base_url(&state, &headers);
    Ok((
        StatusCode::OK,
        nonce_headers(),
        Json(json!({
            "status": "valid",
            "orders": format!("{base}/acme/acct/{acct_id}/orders"),
        })),
    ))
}

pub async fn new_order(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    headers: HeaderMap,
    body: String,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let payload = decode_jws_payload(&body)?;
    let org_domain = &state.config().org_domain;

    let mut dns_names = Vec::new();
    if let Some(idents) = payload.get("identifiers").and_then(Value::as_array)
    {
        for ident in idents {
            if let Some(val) = ident.get("value").and_then(Value::as_str) {
                validate_acme_dns_name(val, org_domain)?;
                dns_names.push(val.to_string());
            }
        }
    }
    if dns_names.is_empty() {
        return Err(CtlError::BadRequest(
            "ACME order requires at least one DNS identifier".into(),
        ));
    }

    let order_id = Uuid::now_v7().to_string();
    let order = AcmeOrder {
        id: order_id.clone(),
        status: "ready".to_string(),
        dns_names: dns_names.clone(),
        cert_chain_pem: None,
    };
    put_json(
        state.store(),
        &format!("/ucloud/acme/orders/{order_id}"),
        &order,
    )
    .await?;

    let base = external_base_url(&state, &headers);
    let mut resp_headers = nonce_headers();
    if let Ok(loc) =
        HeaderValue::from_str(&format!("{base}/acme/order/{order_id}"))
    {
        resp_headers.insert("Location", loc);
    }
    let identifiers: Vec<Value> = dns_names
        .iter()
        .map(|d| json!({"type": "dns", "value": d}))
        .collect();
    let expires = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
    Ok((
        StatusCode::CREATED,
        resp_headers,
        Json(json!({
            "status": "ready",
            "expires": expires,
            "identifiers": identifiers,
            "authorizations": [],
            "finalize": format!("{base}/acme/order/{order_id}/finalize"),
        })),
    ))
}

pub async fn get_order(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let order: AcmeOrder =
        get_json(state.store(), &format!("/ucloud/acme/orders/{order_id}"))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!("ACME order `{order_id}`"))
            })?;
    let base = external_base_url(&state, &headers);
    let identifiers: Vec<Value> = order
        .dns_names
        .iter()
        .map(|d| json!({"type": "dns", "value": d}))
        .collect();
    let expires = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
    let mut body = json!({
        "status": order.status,
        "expires": expires,
        "identifiers": identifiers,
        "authorizations": [],
        "finalize": format!("{base}/acme/order/{order_id}/finalize"),
    });
    if order.cert_chain_pem.is_some() {
        body["certificate"] = json!(format!("{base}/acme/cert/{order_id}"));
    }
    Ok((StatusCode::OK, nonce_headers(), Json(body)))
}

pub async fn finalize_order(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
    body: String,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let key = format!("/ucloud/acme/orders/{order_id}");
    let mut order: AcmeOrder =
        get_json(state.store(), &key).await?.ok_or_else(|| {
            CtlError::NotFound(format!("ACME order `{order_id}`"))
        })?;

    let payload = decode_jws_payload(&body)?;
    let csr_b64 = payload
        .get("csr")
        .and_then(Value::as_str)
        .ok_or_else(|| CtlError::BadRequest("missing ACME `csr`".into()))?;
    let csr_der = URL_SAFE_NO_PAD
        .decode(csr_b64)
        .map_err(|e| CtlError::BadRequest(format!("invalid csr b64: {e}")))?;
    let csr_pem = pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", csr_der));

    let cn = order
        .dns_names
        .first()
        .cloned()
        .unwrap_or_else(|| "service".to_string());
    let issued = sign_infra_csr(
        state.infra_ca(),
        state.root_ca_cert_pem(),
        &csr_pem,
        &InfraCertRequest {
            org_id: state.org_id(),
            common_name: &cn,
            spiffe_path: &format!("service/acme/{cn}"),
            dns_names: &order.dns_names,
            ip_addrs: &[],
            ttl_days: state.config().pki.service_cert_ttl_days,
            client_auth: false,
        },
    )?;

    order.status = "valid".to_string();
    order.cert_chain_pem = Some(issued.chain_pem.clone());
    put_json(state.store(), &key, &order).await?;

    let cert_rec = IssuedCertRecord {
        serial_hex: issued.serial_hex.clone(),
        subject_cn: cn,
        owner_username: "system:acme".to_string(),
        owner_principal_id: None,
        dns_names: order.dns_names.clone(),
        issued_at: Utc::now(),
        expires_at: issued.expires_at,
        revoked_at: None,
    };
    put_json(
        state.store(),
        &format!("/ucloud/certs/{}", cert_rec.serial_hex),
        &cert_rec,
    )
    .await?;

    let base = external_base_url(&state, &headers);
    let identifiers: Vec<Value> = order
        .dns_names
        .iter()
        .map(|d| json!({"type": "dns", "value": d}))
        .collect();
    Ok((
        StatusCode::OK,
        nonce_headers(),
        Json(json!({
            "status": "valid",
            "identifiers": identifiers,
            "authorizations": [],
            "finalize": format!("{base}/acme/order/{order_id}/finalize"),
            "certificate": format!("{base}/acme/cert/{order_id}"),
        })),
    ))
}

pub async fn get_cert(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    Path(order_id): Path<String>,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let order: AcmeOrder =
        get_json(state.store(), &format!("/ucloud/acme/orders/{order_id}"))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!("ACME cert `{order_id}`"))
            })?;
    let pem = order.cert_chain_pem.ok_or_else(|| {
        CtlError::NotFound("certificate not finalized".into())
    })?;
    let mut headers = nonce_headers();
    headers.insert(
        "Content-Type",
        HeaderValue::from_static("application/pem-certificate-chain"),
    );
    Ok((StatusCode::OK, headers, pem))
}

fn decode_jws_payload(raw_body: &str) -> Result<Value, CtlError> {
    let jws: Value = serde_json::from_str(raw_body)
        .map_err(|e| CtlError::BadRequest(format!("invalid JSON/JWS: {e}")))?;
    if let Some(payload_b64) = jws.get("payload").and_then(Value::as_str) {
        if payload_b64.is_empty() {
            return Ok(json!({}));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| CtlError::BadRequest(e.to_string()))?;
        return serde_json::from_slice(&bytes)
            .map_err(|e| CtlError::BadRequest(e.to_string()));
    }
    Ok(jws)
}

fn external_base_url(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()) {
        return format!("https://{host}");
    }
    format!(
        "https://{}:{}",
        state.node0_wg_ip(),
        state.config().network.api_port
    )
}

fn fresh_nonce() -> String {
    URL_SAFE_NO_PAD.encode(Uuid::now_v7().as_bytes())
}

fn nonce_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&fresh_nonce()) {
        headers.insert("Replay-Nonce", val);
    }
    headers
}
