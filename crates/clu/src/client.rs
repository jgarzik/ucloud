use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use ucloud_api::{build_mtls_client, CertRenewRequest};
use ucloud_pki::{generate_p384_csr, IssuedCertBundle};

use crate::context::LoadedContext;

/// Authenticated mTLS API client pinned to the active Global Manifest.
pub struct CluClient {
    pub ctx: LoadedContext,
    endpoint_override: Option<String>,
}

impl CluClient {
    pub async fn connect(
        ctx: LoadedContext,
        endpoint_override: Option<String>,
    ) -> Result<Self> {
        let ep_override =
            endpoint_override.or_else(|| ctx.meta.endpoint_override.clone());
        let mut client = Self {
            ctx,
            endpoint_override: ep_override,
        };
        if client.ctx.needs_auto_renewal() {
            let _ = client.renew_self_cert().await;
        }
        Ok(client)
    }

    pub fn endpoints(&self) -> Vec<String> {
        if let Some(ep) = &self.endpoint_override {
            return vec![ep.trim_end_matches('/').to_string()];
        }
        self.ctx
            .manifest
            .bootstrap_cache
            .cluster0_endpoints
            .iter()
            .map(|e| e.trim_end_matches('/').to_string())
            .collect()
    }

    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T> {
        let http = self.http_client()?;
        let mut last_err = String::new();
        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    return Ok(resp.json::<T>().await?);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    bail!("{url} returned {status}: {body}");
                }
                Err(err) => {
                    last_err = format!("{url}: {err}");
                }
            }
        }
        bail!("all Cluster 0 endpoints unreachable: {last_err}");
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let http = self.http_client()?;
        let mut last_err = String::new();
        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http.post(&url).json(body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    return Ok(resp.json::<T>().await?);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    bail!("{url} returned {status}: {text}");
                }
                Err(err) => {
                    last_err = format!("{url}: {err}");
                }
            }
        }
        bail!("all Cluster 0 endpoints unreachable: {last_err}");
    }

    pub async fn post_empty<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T> {
        let http = self.http_client()?;
        let mut last_err = String::new();
        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http.post(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    return Ok(resp.json::<T>().await?);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    bail!("{url} returned {status}: {text}");
                }
                Err(err) => {
                    last_err = format!("{url}: {err}");
                }
            }
        }
        bail!("all Cluster 0 endpoints unreachable: {last_err}");
    }

    /// Rotates the local user/admin X.509 cert transparently over mTLS.
    pub async fn renew_self_cert(&mut self) -> Result<IssuedCertBundle> {
        let (csr_pem, new_key_pem) =
            generate_p384_csr(&self.ctx.meta.username, &[], &[])?;
        let cert: IssuedCertBundle = self
            .post_json("/v1/certs/renew", &CertRenewRequest { csr_pem })
            .await
            .context("renewing client certificate")?;
        self.ctx.update_credentials(&cert, &new_key_pem)?;
        Ok(cert)
    }

    fn http_client(&self) -> Result<reqwest::Client> {
        build_mtls_client(
            &self.ctx.manifest.ca_bundle_pem(),
            &self.ctx.cert_chain_pem,
            &self.ctx.key_pem,
        )
        .map_err(Into::into)
    }
}
