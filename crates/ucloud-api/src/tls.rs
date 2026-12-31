use std::io::Cursor;
use std::sync::{Arc, Once};
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::ApiError;

static CRYPTO_INIT: Once = Once::new();

/// Installs the `aws-lc-rs` rustls crypto provider (TLS 1.3 + ML-KEM hybrid
/// key exchange enabled by default).
pub fn install_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ =
            rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn provider() -> Arc<CryptoProvider> {
    install_crypto_provider();
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Builds a `rustls::ServerConfig` that presents `server_chain_pem` and
/// optionally verifies mTLS client certificates against `client_ca_pem`.
pub fn build_server_tls_config(
    server_chain_pem: &str,
    server_key_pem: &str,
    client_ca_pem: &str,
) -> Result<Arc<ServerConfig>, ApiError> {
    let prov = provider();
    let certs = parse_certs(server_chain_pem)?;
    let key = parse_private_key(server_key_pem)?;
    let roots = build_root_store(client_ca_pem)?;

    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&prov),
    )
    .allow_unauthenticated()
    .build()
    .map_err(|e| ApiError::Tls(e.to_string()))?;

    let mut cfg = ServerConfig::builder_with_provider(prov)
        .with_safe_default_protocol_versions()
        .map_err(|e| ApiError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| ApiError::Tls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds an HTTPS client using public WebPKI roots strictly for downloading
/// external distribution archives and SHA-256-pinned upstream artifacts.
///
/// Never use this client to talk to Cluster 0 controllers (use
/// [`build_pinned_client`] or [`build_mtls_client`] instead).
pub fn build_public_https_client(
    https_only: bool,
    timeout: Duration,
) -> Result<reqwest::Client, ApiError> {
    install_crypto_provider();
    reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(https_only)
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .user_agent(concat!("ucloud/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| ApiError::Http(e.to_string()))
}

/// Builds a `reqwest::Client` pinned exclusively to the org's `ca_bundle_pem`
/// (never trusting system public WebPKI roots).
pub fn build_pinned_client(
    ca_bundle_pem: &str,
) -> Result<reqwest::Client, ApiError> {
    let prov = provider();
    let roots = build_root_store(ca_bundle_pem)?;
    let tls_cfg = ClientConfig::builder_with_provider(prov)
        .with_safe_default_protocol_versions()
        .map_err(|e| ApiError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| ApiError::Http(e.to_string()))
}

/// Builds an mTLS `reqwest::Client` pinned exclusively to `ca_bundle_pem` and
/// authenticating with `client_chain_pem` + `client_key_pem`.
pub fn build_mtls_client(
    ca_bundle_pem: &str,
    client_chain_pem: &str,
    client_key_pem: &str,
) -> Result<reqwest::Client, ApiError> {
    build_mtls_client_with_timeout(
        ca_bundle_pem,
        client_chain_pem,
        client_key_pem,
        Duration::from_secs(30),
    )
}

/// Builds an mTLS `reqwest::Client` with an explicit overall request timeout
/// (used for streaming large artifacts such as `ucloud-ctl` during zero-SSH
/// controller promotion).
pub fn build_mtls_client_with_timeout(
    ca_bundle_pem: &str,
    client_chain_pem: &str,
    client_key_pem: &str,
    timeout: Duration,
) -> Result<reqwest::Client, ApiError> {
    let prov = provider();
    let roots = build_root_store(ca_bundle_pem)?;
    let certs = parse_certs(client_chain_pem)?;
    let key = parse_private_key(client_key_pem)?;
    let tls_cfg = ClientConfig::builder_with_provider(prov)
        .with_safe_default_protocol_versions()
        .map_err(|e| ApiError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| ApiError::Tls(e.to_string()))?;
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .connect_timeout(Duration::from_secs(5))
        .timeout(timeout)
        .build()
        .map_err(|e| ApiError::Http(e.to_string()))
}

fn build_root_store(ca_pem: &str) -> Result<RootCertStore, ApiError> {
    let mut store = RootCertStore::empty();
    let certs = parse_certs(ca_pem)?;
    if certs.is_empty() {
        return Err(ApiError::Tls(
            "CA bundle contained no certificates".into(),
        ));
    }
    for cert in certs {
        store.add(cert).map_err(|e| ApiError::Tls(e.to_string()))?;
    }
    Ok(store)
}

fn parse_certs(
    pem_str: &str,
) -> Result<Vec<CertificateDer<'static>>, ApiError> {
    let mut cursor = Cursor::new(pem_str.as_bytes());
    rustls_pemfile::certs(&mut cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::Tls(e.to_string()))
}

fn parse_private_key(
    pem_str: &str,
) -> Result<PrivateKeyDer<'static>, ApiError> {
    let mut cursor = Cursor::new(pem_str.as_bytes());
    rustls_pemfile::private_key(&mut cursor)
        .map_err(|e| ApiError::Tls(e.to_string()))?
        .ok_or_else(|| {
            ApiError::Tls("PEM contained no private key".to_string())
        })
}

#[cfg(test)]
mod tests {
    use ucloud_bundle::init_organization;
    use ucloud_core::ClusterConfig;

    use super::*;

    #[test]
    fn builds_server_and_mtls_clients_from_org_pki() {
        let cfg = ClusterConfig::with_defaults("acme", "alice", "127.0.0.1");
        let init =
            init_organization(&cfg, Some("very-secure-passphrase")).unwrap();
        let ca_bundle = init.manifest.ca_bundle_pem();

        let srv = build_server_tls_config(
            &init.bootstrap_bundle.controller_cert.chain_pem,
            init.bootstrap_bundle
                .controller_cert
                .key_pem
                .as_deref()
                .unwrap(),
            &ca_bundle,
        );
        assert!(srv.is_ok());

        let pinned = build_pinned_client(&ca_bundle);
        assert!(pinned.is_ok());

        let mtls = build_mtls_client(
            &ca_bundle,
            &init.admin_cert.chain_pem,
            init.admin_cert.key_pem.as_deref().unwrap(),
        );
        assert!(mtls.is_ok());
    }
}
