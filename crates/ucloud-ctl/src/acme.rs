use std::net::IpAddr;

use aws_lc_rs::hmac;
use aws_lc_rs::rsa::PublicKeyComponents;
use aws_lc_rs::signature::{
    UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED,
    ED25519, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512,
};
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ucloud_api::{AcmeDirectory, AcmeDirectoryMeta};
use ucloud_core::{IssuedCertRecord, NodeRecord, NodeState};
use ucloud_pki::{sign_acme_service_csr, InfraCertRequest};
use uuid::Uuid;

use crate::server::PeerSocketAddr;
use crate::state::{AcmeEabCredentials, AppState};
use crate::store::{
    compare_and_put_json, create_json_if_absent, get_json, get_json_with_rev,
    list_json, put_json,
};
use crate::CtlError;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AcmeAccount {
    id: String,
    jwk: Value,
    jwk_thumbprint: String,
    created_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AcmeOrder {
    id: String,
    account_id: String,
    status: String,
    dns_names: Vec<String>,
    cert_chain_pem: Option<String>,
}

#[derive(Deserialize)]
struct JwsEnvelope {
    protected: String,
    payload: String,
    signature: String,
}

struct VerifiedJws {
    protected: Value,
    payload: Value,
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
        meta: Some(AcmeDirectoryMeta {
            external_account_required: true,
        }),
    }))
}

pub async fn new_nonce(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    method: axum::http::Method,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let mut headers = issue_nonce_headers(&state).await?;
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
    let jws = verify_jws_with_embedded_jwk(&state, &body).await?;
    let jwk =
        jws.protected.get("jwk").cloned().ok_or_else(|| {
            CtlError::BadRequest("missing JWK in header".into())
        })?;
    let thumbprint = jwk_thumbprint(&jwk)?;
    let acct_id = thumbprint.clone();
    let acct_key = format!("/ucloud/acme/accounts/{acct_id}");
    let base = external_base_url(&state, &headers);
    let only_existing = jws
        .payload
        .get("onlyReturnExisting")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if get_json::<AcmeAccount>(state.store(), &acct_key)
        .await?
        .is_some()
    {
        let mut resp_headers = issue_nonce_headers(&state).await?;
        insert_location(
            &mut resp_headers,
            &format!("{base}/acme/acct/{acct_id}"),
        );
        return Ok((
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "status": "valid",
                "orders": format!("{base}/acme/acct/{acct_id}/orders"),
            })),
        ));
    }

    if only_existing {
        return Err(CtlError::NotFound("ACME account does not exist".into()));
    }

    // New ACME accounts MUST present a valid RFC 8555 External Account Binding
    // HMAC matching `/ucloud/acme/eab` (stored strictly in cert-manager ns).
    verify_external_account_binding(&state, &jws.payload, &thumbprint).await?;

    let account = AcmeAccount {
        id: acct_id.clone(),
        jwk,
        jwk_thumbprint: thumbprint,
        created_at: Utc::now(),
    };
    put_json(state.store(), &acct_key, &account).await?;

    let mut resp_headers = issue_nonce_headers(&state).await?;
    insert_location(&mut resp_headers, &format!("{base}/acme/acct/{acct_id}"));
    Ok((
        StatusCode::CREATED,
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
    body: String,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let (account, _) = verify_jws_with_account_kid(&state, &body).await?;
    if account.id != acct_id {
        return Err(CtlError::Forbidden("ACME account mismatch".into()));
    }
    let base = external_base_url(&state, &headers);
    Ok((
        StatusCode::OK,
        issue_nonce_headers(&state).await?,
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
    let (account, jws) = verify_jws_with_account_kid(&state, &body).await?;
    let org_domain = &state.config().org_domain;

    let mut dns_names = Vec::new();
    if let Some(idents) =
        jws.payload.get("identifiers").and_then(Value::as_array)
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
        account_id: account.id,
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
    let mut resp_headers = issue_nonce_headers(&state).await?;
    insert_location(
        &mut resp_headers,
        &format!("{base}/acme/order/{order_id}"),
    );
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
    body: String,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let (account, _) = verify_jws_with_account_kid(&state, &body).await?;
    let order: AcmeOrder =
        get_json(state.store(), &format!("/ucloud/acme/orders/{order_id}"))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!("ACME order `{order_id}`"))
            })?;
    if order.account_id != account.id {
        return Err(CtlError::Forbidden("ACME order account mismatch".into()));
    }
    let base = external_base_url(&state, &headers);
    let identifiers: Vec<Value> = order
        .dns_names
        .iter()
        .map(|d| json!({"type": "dns", "value": d}))
        .collect();
    let expires = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
    let mut resp_body = json!({
        "status": order.status,
        "expires": expires,
        "identifiers": identifiers,
        "authorizations": [],
        "finalize": format!("{base}/acme/order/{order_id}/finalize"),
    });
    if order.cert_chain_pem.is_some() {
        resp_body["certificate"] =
            json!(format!("{base}/acme/cert/{order_id}"));
    }
    Ok((
        StatusCode::OK,
        issue_nonce_headers(&state).await?,
        Json(resp_body),
    ))
}

pub async fn finalize_order(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerSocketAddr>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
    body: String,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let (account, jws) = verify_jws_with_account_kid(&state, &body).await?;
    let key = format!("/ucloud/acme/orders/{order_id}");
    let mut order: AcmeOrder =
        get_json(state.store(), &key).await?.ok_or_else(|| {
            CtlError::NotFound(format!("ACME order `{order_id}`"))
        })?;
    if order.account_id != account.id {
        return Err(CtlError::Forbidden("ACME order account mismatch".into()));
    }

    let csr_b64 = jws
        .payload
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
    let issued = sign_acme_service_csr(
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
        owner_node_id: None,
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
        issue_nonce_headers(&state).await?,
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
    body: String,
) -> Result<impl IntoResponse, CtlError> {
    ensure_internal_acme_peer(&state, &peer).await?;
    let (account, _) = verify_jws_with_account_kid(&state, &body).await?;
    let order: AcmeOrder =
        get_json(state.store(), &format!("/ucloud/acme/orders/{order_id}"))
            .await?
            .ok_or_else(|| {
                CtlError::NotFound(format!("ACME cert `{order_id}`"))
            })?;
    if order.account_id != account.id {
        return Err(CtlError::Forbidden("ACME cert account mismatch".into()));
    }
    let pem = order.cert_chain_pem.ok_or_else(|| {
        CtlError::NotFound("certificate not finalized".into())
    })?;
    let mut headers = issue_nonce_headers(&state).await?;
    headers.insert(
        "Content-Type",
        HeaderValue::from_static("application/pem-certificate-chain"),
    );
    Ok((StatusCode::OK, headers, pem))
}

async fn verify_jws_with_embedded_jwk(
    state: &AppState,
    raw_body: &str,
) -> Result<VerifiedJws, CtlError> {
    let env: JwsEnvelope = serde_json::from_str(raw_body)
        .map_err(|e| CtlError::BadRequest(format!("invalid ACME JWS: {e}")))?;
    let protected = decode_b64url_json(&env.protected)?;
    consume_jws_nonce(state, &protected).await?;
    let alg = protected
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| CtlError::BadRequest("missing JWS alg".into()))?;
    let jwk = protected.get("jwk").ok_or_else(|| {
        CtlError::Forbidden("missing JWK in JWS header".into())
    })?;
    verify_jws_signature(alg, jwk, &env)?;
    let payload = decode_jws_payload_field(&env.payload)?;
    Ok(VerifiedJws { protected, payload })
}

async fn verify_jws_with_account_kid(
    state: &AppState,
    raw_body: &str,
) -> Result<(AcmeAccount, VerifiedJws), CtlError> {
    let env: JwsEnvelope = serde_json::from_str(raw_body)
        .map_err(|e| CtlError::BadRequest(format!("invalid ACME JWS: {e}")))?;
    let protected = decode_b64url_json(&env.protected)?;
    consume_jws_nonce(state, &protected).await?;
    let alg = protected
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| CtlError::BadRequest("missing JWS alg".into()))?;
    let kid =
        protected
            .get("kid")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CtlError::Forbidden(
                    "authenticated ACME account kid required".into(),
                )
            })?;
    let acct_id = kid
        .rsplit_once("/acme/acct/")
        .map(|(_, id)| id)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            CtlError::Forbidden("malformed ACME account kid".into())
        })?;
    let account: AcmeAccount =
        get_json(state.store(), &format!("/ucloud/acme/accounts/{acct_id}"))
            .await?
            .ok_or_else(|| {
                CtlError::Forbidden("unknown ACME account".into())
            })?;
    verify_jws_signature(alg, &account.jwk, &env)?;
    let payload = decode_jws_payload_field(&env.payload)?;
    Ok((account, VerifiedJws { protected, payload }))
}

async fn verify_external_account_binding(
    state: &AppState,
    payload: &Value,
    expected_jwk_thumbprint: &str,
) -> Result<(), CtlError> {
    let eab_val = payload.get("externalAccountBinding").ok_or_else(|| {
        CtlError::Forbidden(
            "ACME externalAccountBinding (EAB) is required".into(),
        )
    })?;
    let eab: JwsEnvelope = serde_json::from_value(eab_val.clone())
        .map_err(|_| CtlError::Forbidden("malformed ACME EAB JWS".into()))?;
    let eab_hdr = decode_b64url_json(&eab.protected)?;
    let alg = eab_hdr
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| CtlError::Forbidden("missing EAB alg".into()))?;
    let kid = eab_hdr
        .get("kid")
        .and_then(Value::as_str)
        .ok_or_else(|| CtlError::Forbidden("missing EAB kid".into()))?;

    let creds: AcmeEabCredentials =
        get_json(state.store(), "/ucloud/acme/eab")
            .await?
            .ok_or_else(|| {
                CtlError::Forbidden(
                    "ACME EAB credentials not configured".into(),
                )
            })?;
    if kid != creds.kid {
        return Err(CtlError::Forbidden("invalid ACME EAB key ID".into()));
    }
    let key_bytes = URL_SAFE_NO_PAD
        .decode(&creds.hmac_key_b64url)
        .or_else(|_| B64_STD.decode(&creds.hmac_key_b64url))
        .map_err(|_| {
            CtlError::Internal("corrupt stored ACME EAB key".into())
        })?;
    let hmac_alg = match alg {
        "HS256" => hmac::HMAC_SHA256,
        "HS384" => hmac::HMAC_SHA384,
        "HS512" => hmac::HMAC_SHA512,
        _ => {
            return Err(CtlError::Forbidden(format!(
                "unsupported ACME EAB HMAC algorithm `{alg}`"
            )))
        }
    };
    let signing_input = format!("{}.{}", eab.protected, eab.payload);
    let sig_bytes = URL_SAFE_NO_PAD.decode(&eab.signature).map_err(|_| {
        CtlError::Forbidden("invalid EAB signature b64".into())
    })?;
    let hmac_key = hmac::Key::new(hmac_alg, &key_bytes);
    hmac::verify(&hmac_key, signing_input.as_bytes(), &sig_bytes).map_err(
        |_| CtlError::Forbidden("ACME EAB HMAC verification failed".into()),
    )?;

    let eab_jwk = decode_b64url_json(&eab.payload)?;
    let eab_thumbprint = jwk_thumbprint(&eab_jwk)?;
    if eab_thumbprint != expected_jwk_thumbprint {
        return Err(CtlError::Forbidden(
            "ACME EAB payload JWK does not match account JWK".into(),
        ));
    }
    Ok(())
}

fn verify_jws_signature(
    alg: &str,
    jwk: &Value,
    env: &JwsEnvelope,
) -> Result<(), CtlError> {
    let signing_input = format!("{}.{}", env.protected, env.payload);
    let sig = URL_SAFE_NO_PAD.decode(&env.signature).map_err(|_| {
        CtlError::Forbidden("invalid JWS signature b64".into())
    })?;
    let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or_default();

    match (alg, kty) {
        ("ES256", "EC") => {
            let pub_bytes = decode_ec_jwk_uncompressed(jwk, "P-256", 32)?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pub_bytes)
                .verify(signing_input.as_bytes(), &sig)
                .map_err(|_| {
                    CtlError::Forbidden(
                        "ACME ES256 JWS signature invalid".into(),
                    )
                })
        }
        ("ES384", "EC") => {
            let pub_bytes = decode_ec_jwk_uncompressed(jwk, "P-384", 48)?;
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, pub_bytes)
                .verify(signing_input.as_bytes(), &sig)
                .map_err(|_| {
                    CtlError::Forbidden(
                        "ACME ES384 JWS signature invalid".into(),
                    )
                })
        }
        ("RS256" | "RS384" | "RS512", "RSA") => {
            let n = decode_jwk_b64_field(jwk, "n")?;
            let e = decode_jwk_b64_field(jwk, "e")?;
            let rsa_alg = match alg {
                "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                _ => &RSA_PKCS1_2048_8192_SHA512,
            };
            PublicKeyComponents { n, e }
                .verify(rsa_alg, signing_input.as_bytes(), &sig)
                .map_err(|_| {
                    CtlError::Forbidden(
                        "ACME RSA JWS signature invalid".into(),
                    )
                })
        }
        ("EdDSA", "OKP") => {
            let x = decode_jwk_b64_field(jwk, "x")?;
            UnparsedPublicKey::new(&ED25519, x)
                .verify(signing_input.as_bytes(), &sig)
                .map_err(|_| {
                    CtlError::Forbidden(
                        "ACME EdDSA JWS signature invalid".into(),
                    )
                })
        }
        _ => Err(CtlError::Forbidden(format!(
            "unsupported ACME JWS alg/kty `{alg}`/`{kty}`"
        ))),
    }
}

fn decode_ec_jwk_uncompressed(
    jwk: &Value,
    expected_crv: &str,
    coord_len: usize,
) -> Result<Vec<u8>, CtlError> {
    if jwk.get("crv").and_then(Value::as_str) != Some(expected_crv) {
        return Err(CtlError::Forbidden("JWK curve mismatch".into()));
    }
    let x = decode_jwk_b64_field(jwk, "x")?;
    let y = decode_jwk_b64_field(jwk, "y")?;
    if x.len() > coord_len || y.len() > coord_len {
        return Err(CtlError::Forbidden("JWK EC coordinate too large".into()));
    }
    let mut out = vec![0u8; 1 + coord_len * 2];
    out[0] = 0x04;
    out[(1 + (coord_len - x.len()))..=coord_len].copy_from_slice(&x);
    out[1 + coord_len + (coord_len - y.len())..].copy_from_slice(&y);
    Ok(out)
}

fn decode_jwk_b64_field(
    jwk: &Value,
    field: &str,
) -> Result<Vec<u8>, CtlError> {
    let raw = jwk.get(field).and_then(Value::as_str).ok_or_else(|| {
        CtlError::Forbidden(format!("missing JWK `{field}`"))
    })?;
    URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| CtlError::Forbidden(format!("invalid JWK `{field}` b64")))
}

/// Computes an RFC 7638 JWK SHA-256 thumbprint (`base64url`).
fn jwk_thumbprint(jwk: &Value) -> Result<String, CtlError> {
    let kty = jwk
        .get("kty")
        .and_then(Value::as_str)
        .ok_or_else(|| CtlError::BadRequest("JWK missing kty".into()))?;
    let canonical = match kty {
        "EC" => json!({
            "crv": jwk.get("crv"),
            "kty": "EC",
            "x": jwk.get("x"),
            "y": jwk.get("y"),
        }),
        "RSA" => json!({
            "e": jwk.get("e"),
            "kty": "RSA",
            "n": jwk.get("n"),
        }),
        "OKP" => json!({
            "crv": jwk.get("crv"),
            "kty": "OKP",
            "x": jwk.get("x"),
        }),
        _ => {
            return Err(CtlError::BadRequest(format!(
                "unsupported JWK kty `{kty}`"
            )))
        }
    };
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    Ok(URL_SAFE_NO_PAD.encode(digest.as_ref()))
}

async fn consume_jws_nonce(
    state: &AppState,
    protected: &Value,
) -> Result<(), CtlError> {
    let nonce = protected
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            CtlError::BadRequest("urn:ietf:params:acme:error:badNonce".into())
        })?;
    let key = format!("/ucloud/acme/nonces/{nonce}");
    let Some((used, rev)) =
        get_json_with_rev::<bool>(state.store(), &key).await?
    else {
        return Err(CtlError::BadRequest(
            "urn:ietf:params:acme:error:badNonce".into(),
        ));
    };
    if used {
        return Err(CtlError::BadRequest(
            "urn:ietf:params:acme:error:badNonce".into(),
        ));
    }
    if !compare_and_put_json(state.store(), &key, rev, &true).await? {
        return Err(CtlError::BadRequest(
            "urn:ietf:params:acme:error:badNonce".into(),
        ));
    }
    let _ = state.store().delete(&key).await;
    Ok(())
}

async fn issue_nonce_headers(state: &AppState) -> Result<HeaderMap, CtlError> {
    let raw: [u8; 24] = rand::rng().random();
    let nonce = URL_SAFE_NO_PAD.encode(raw);
    let _ = create_json_if_absent(
        state.store(),
        &format!("/ucloud/acme/nonces/{nonce}"),
        &false,
    )
    .await?;
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&nonce) {
        headers.insert("Replay-Nonce", val);
    }
    Ok(headers)
}

fn decode_b64url_json(b64: &str) -> Result<Value, CtlError> {
    let bytes = URL_SAFE_NO_PAD.decode(b64).map_err(|e| {
        CtlError::BadRequest(format!("invalid base64url: {e}"))
    })?;
    serde_json::from_slice(&bytes)
        .map_err(|e| CtlError::BadRequest(format!("invalid JSON: {e}")))
}

fn decode_jws_payload_field(payload_b64: &str) -> Result<Value, CtlError> {
    if payload_b64.is_empty() {
        return Ok(json!({}));
    }
    decode_b64url_json(payload_b64)
}

fn insert_location(headers: &mut HeaderMap, url: &str) {
    if let Ok(loc) = HeaderValue::from_str(url) {
        headers.insert("Location", loc);
    }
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
