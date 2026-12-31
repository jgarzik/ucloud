use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use ucloud_api::{
    build_mtls_client, build_mtls_client_with_timeout, CertRenewRequest,
};
use ucloud_pki::{generate_p384_csr, IssuedCertBundle};
use zeroize::Zeroize;

use crate::context::LoadedContext;

/// Authenticated mTLS API client pinned to the active Global Manifest.
pub struct CluClient {
    pub ctx: LoadedContext,
    endpoint_override: Option<String>,
    last_endpoint: std::sync::Mutex<Option<String>>,
    /// Optional ephemeral elevated cert/key override (`clu sudo`).
    elevation_creds: Option<(String, String)>,
    /// Path of the `tmpfs` cache slot if `elevation_creds` came from the
    /// per-terminal cache (auto-scrubbed if the server rejects it with 401).
    cached_slot_dir: Option<std::path::PathBuf>,
}

impl Drop for CluClient {
    fn drop(&mut self) {
        if let Some((cert, key)) = &mut self.elevation_creds {
            cert.zeroize();
            key.zeroize();
        }
        self.ctx.key_pem.zeroize();
    }
}

impl CluClient {
    pub async fn connect(
        ctx: LoadedContext,
        endpoint_override: Option<String>,
    ) -> Result<Self> {
        let ep_override =
            endpoint_override.or_else(|| ctx.meta.endpoint_override.clone());
        let (elevation_creds, cached_slot_dir) = if let Some(env_creds) =
            load_env_elevation_creds(&ctx.meta.org_name)
        {
            (Some(env_creds), None)
        } else if let Some((creds, dir)) = load_cached_elevation_creds(
            &ctx.meta.org_name,
            &ctx.meta.username,
            ep_override.as_deref(),
        ) {
            (Some(creds), Some(dir))
        } else {
            (None, None)
        };
        let mut client = Self {
            ctx,
            endpoint_override: ep_override,
            last_endpoint: std::sync::Mutex::new(None),
            elevation_creds,
            cached_slot_dir,
        };
        if client.elevation_creds.is_none() && client.ctx.needs_auto_renewal()
        {
            let _ = client.renew_self_cert().await;
        }
        Ok(client)
    }

    /// Connects strictly using the standing (non-elevated) mTLS identity,
    /// ignoring any ambient `UCLOUD_ELEVATION_*` environment variables and
    /// per-terminal `clu sudo` cache slots.
    pub async fn connect_standing(
        ctx: LoadedContext,
        endpoint_override: Option<String>,
    ) -> Result<Self> {
        let ep_override =
            endpoint_override.or_else(|| ctx.meta.endpoint_override.clone());
        let mut client = Self {
            ctx,
            endpoint_override: ep_override,
            last_endpoint: std::sync::Mutex::new(None),
            elevation_creds: None,
            cached_slot_dir: None,
        };
        if client.ctx.needs_auto_renewal() {
            let _ = client.renew_self_cert().await;
        }
        Ok(client)
    }

    /// Returns `true` when this client is authenticated with an active
    /// ephemeral elevation certificate (`clu sudo` or in-memory lease).
    pub fn is_elevated(&self) -> bool {
        self.elevation_creds.is_some()
    }

    /// Returns the explicit endpoint override configured on this client, if any.
    pub fn endpoint_override(&self) -> Option<&str> {
        self.endpoint_override.as_deref()
    }

    /// Returns strictly the WireGuard overlay endpoints (`https://<wg_ip>:<port>`)
    /// advertised in the Global Manifest (never public/external IPs).
    pub fn overlay_endpoints(&self) -> Vec<String> {
        let wg_ips: Vec<String> = self
            .ctx
            .manifest
            .bootstrap_cache
            .wireguard_peers
            .iter()
            .filter(|p| p.is_relay)
            .map(|p| p.wireguard_ip.to_string())
            .collect();
        self.ctx
            .manifest
            .bootstrap_cache
            .cluster0_endpoints
            .iter()
            .map(|raw| raw.trim_end_matches('/').to_string())
            .filter(|ep| wg_ips.iter().any(|ip| ep.contains(ip)))
            .collect()
    }

    /// Performs a `GET` request strictly over WireGuard overlay endpoints
    /// (verifying that the local WireGuard tunnel actually passes traffic).
    pub async fn get_json_over_overlay<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T> {
        let overlay = self.overlay_endpoints();
        if overlay.is_empty() {
            bail!(
                "no WireGuard overlay controller endpoints found in manifest"
            );
        }
        let http = self.http_client()?;
        let mut last_err = String::new();
        for ep in overlay {
            let url = format!("{ep}{path}");
            match http.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    return Ok(resp.json::<T>().await?);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    last_err = format!("{url} returned {status}: {body}");
                }
                Err(err) => {
                    last_err = format!("{url}: {err}");
                }
            }
        }
        bail!("WireGuard overlay endpoints unreachable: {last_err}")
    }

    /// Returns a cloned client pinned to an ephemeral in-memory elevated cert
    /// and private key without modifying on-disk standing credentials.
    pub fn with_override_credentials(
        &self,
        cert_chain_pem: String,
        key_pem: String,
    ) -> Self {
        Self {
            ctx: LoadedContext {
                dir: self.ctx.dir.clone(),
                meta: self.ctx.meta.clone(),
                manifest: self.ctx.manifest.clone(),
                cert_chain_pem: self.ctx.cert_chain_pem.clone(),
                key_pem: self.ctx.key_pem.clone(),
            },
            endpoint_override: self.endpoint_override.clone(),
            last_endpoint: std::sync::Mutex::new(
                self.last_successful_endpoint(),
            ),
            elevation_creds: Some((cert_chain_pem, key_pem)),
            cached_slot_dir: None,
        }
    }

    /// Returns the last Cluster 0 endpoint URL that succeeded on this client.
    pub fn last_successful_endpoint(&self) -> Option<String> {
        self.last_endpoint.lock().ok().and_then(|g| g.clone())
    }

    fn record_endpoint(&self, ep: &str) {
        if let Ok(mut guard) = self.last_endpoint.lock() {
            *guard = Some(ep.to_string());
        }
    }

    pub fn endpoints(&self) -> Vec<String> {
        if let Some(ep) = &self.endpoint_override {
            let list: Vec<String> = ep
                .split(',')
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !list.is_empty() {
                return list;
            }
        }
        // Prefer external/routable endpoints before overlay IPs so off-WG
        // workstations fail over quickly across HA controllers while keeping
        // WireGuard endpoints as fallbacks.
        let wg_ips: Vec<String> = self
            .ctx
            .manifest
            .bootstrap_cache
            .wireguard_peers
            .iter()
            .map(|p| p.wireguard_ip.to_string())
            .collect();
        let mut external = Vec::new();
        let mut overlay = Vec::new();
        for raw in &self.ctx.manifest.bootstrap_cache.cluster0_endpoints {
            let clean = raw.trim_end_matches('/').to_string();
            if wg_ips.iter().any(|ip| clean.contains(ip)) {
                overlay.push(clean);
            } else {
                external.push(clean);
            }
        }
        external.extend(overlay);
        external
    }

    /// Sends a read-only GET using long-lived standing credentials (ignoring
    /// short-lived `clu sudo` elevation certs so long-running watchers such as
    /// `clu upgrade` never fail mid-poll when an elevation lease expires).
    pub async fn get_json_standing<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T> {
        let standing_http = self.standing_http_client()?;
        self.get_json_with_http(&standing_http, path)
            .await
            .map_err(|(_, e)| e)
    }

    /// Sends a read-only GET using standing credentials, returning `Ok(None)`
    /// strictly on HTTP `404 Not Found` (e.g. probing a newer endpoint on a
    /// pre-0.2.2 controller) while surfacing network/auth/5xx errors loudly.
    pub async fn try_get_json_standing<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<Option<T>> {
        let http = self.standing_http_client()?;
        let mut last_err = String::new();
        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    self.record_endpoint(&ep);
                    return Ok(Some(resp.json::<T>().await?));
                }
                Ok(resp)
                    if resp.status() == reqwest::StatusCode::NOT_FOUND =>
                {
                    self.record_endpoint(&ep);
                    return Ok(None);
                }
                Ok(resp) if is_failover_status(resp.status()) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    last_err = format!("{url} returned {status}: {body}");
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    anyhow::bail!("{url} returned {status}: {body}");
                }
                Err(err) => {
                    last_err = format!("{url}: {err}");
                }
            }
        }
        anyhow::bail!("all Cluster 0 endpoints unreachable: {last_err}")
    }

    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T> {
        match self.get_json_with_http(&self.http_client()?, path).await {
            Ok(val) => Ok(val),
            Err((true, _)) if self.cached_slot_dir.is_some() => {
                // Cached terminal lease was revoked or expired server-side:
                // scrub the stale slot and transparently fall back to
                // standing credentials for read-only GETs.
                if let Some(dir) = &self.cached_slot_dir {
                    crate::sudo_cache::wipe_cache_slot_dir(dir);
                }
                let standing_http = self.standing_http_client()?;
                self.get_json_with_http(&standing_http, path)
                    .await
                    .map_err(|(_, e)| e)
            }
            Err((_, err)) => Err(err),
        }
    }

    async fn get_json_with_http<T: DeserializeOwned>(
        &self,
        http: &reqwest::Client,
        path: &str,
    ) -> std::result::Result<T, (bool, anyhow::Error)> {
        let mut last_err = String::new();
        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    self.record_endpoint(&ep);
                    return resp
                        .json::<T>()
                        .await
                        .map_err(|e| (false, e.into()));
                }
                Ok(resp) if is_failover_status(resp.status()) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    last_err = format!("{url} returned {status}: {body}");
                }
                Ok(resp) => {
                    let status = resp.status();
                    let unauth = status == reqwest::StatusCode::UNAUTHORIZED;
                    let body = resp.text().await.unwrap_or_default();
                    return Err((
                        unauth,
                        anyhow::anyhow!("{url} returned {status}: {body}"),
                    ));
                }
                Err(err) => {
                    last_err = format!("{url}: {err}");
                }
            }
        }
        Err((
            false,
            anyhow::anyhow!("all Cluster 0 endpoints unreachable: {last_err}"),
        ))
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.send_json(reqwest::Method::POST, path, body).await
    }

    pub async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.send_json(reqwest::Method::PUT, path, body).await
    }

    pub async fn delete_json<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T> {
        let http = self.http_client()?;
        let mut last_err = String::new();
        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http.delete(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    self.record_endpoint(&ep);
                    return Ok(resp.json::<T>().await?);
                }
                Ok(resp) if is_failover_status(resp.status()) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    last_err = format!("{url} returned {status}: {text}");
                }
                Ok(resp) => {
                    let status = resp.status();
                    if status == reqwest::StatusCode::UNAUTHORIZED {
                        if let Some(dir) = &self.cached_slot_dir {
                            crate::sudo_cache::wipe_cache_slot_dir(dir);
                        }
                    }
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

    async fn send_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let http = self.http_client()?;
        let mut last_err = String::new();
        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http.request(method.clone(), &url).json(body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    self.record_endpoint(&ep);
                    return Ok(resp.json::<T>().await?);
                }
                Ok(resp) if is_failover_status(resp.status()) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    last_err = format!("{url} returned {status}: {text}");
                }
                Ok(resp) => {
                    let status = resp.status();
                    if status == reqwest::StatusCode::UNAUTHORIZED {
                        if let Some(dir) = &self.cached_slot_dir {
                            crate::sudo_cache::wipe_cache_slot_dir(dir);
                        }
                    }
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

    /// Sends a non-idempotent `POST` request (such as `/v1/elevation/leases`
    /// carrying a single-use TOTP code). Fails over to the next endpoint ONLY
    /// on pre-send connection errors (`err.is_connect()`), never after a
    /// timeout or 5xx response once the request was transmitted.
    pub async fn post_json_non_idempotent<
        B: Serialize,
        T: DeserializeOwned,
    >(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.post_json_non_idempotent_with_timeout(
            path,
            body,
            Duration::from_secs(30),
        )
        .await
    }

    /// Sends a non-idempotent `POST` request with a custom per-request HTTP
    /// timeout (for example `/v1/nodes/{id}/promote/commit`, which may drain
    /// Kubernetes workloads synchronously for up to 120 seconds).
    pub async fn post_json_non_idempotent_with_timeout<
        B: Serialize,
        T: DeserializeOwned,
    >(
        &self,
        path: &str,
        body: &B,
        timeout: Duration,
    ) -> Result<T> {
        let http = self.http_client_with_timeout(timeout)?;
        let mut last_err = String::new();
        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http.post(&url).json(body).send().await {
                Ok(resp) if resp.status().is_success() => {
                    self.record_endpoint(&ep);
                    return Ok(resp.json::<T>().await?);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    bail!("{url} returned {status}: {text}");
                }
                Err(err) if err.is_connect() => {
                    last_err = format!("{url}: {err}");
                }
                Err(err) => {
                    bail!(
                        "{url}: {err} (not retrying non-idempotent request \
                         to avoid burning single-use step-up credentials)"
                    );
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
                    self.record_endpoint(&ep);
                    return Ok(resp.json::<T>().await?);
                }
                Ok(resp) if is_failover_status(resp.status()) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    last_err = format!("{url} returned {status}: {text}");
                }
                Ok(resp) => {
                    let status = resp.status();
                    if status == reqwest::StatusCode::UNAUTHORIZED {
                        if let Some(dir) = &self.cached_slot_dir {
                            crate::sudo_cache::wipe_cache_slot_dir(dir);
                        }
                    }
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

    /// Uploads a raw binary/package payload (e.g. `.deb`) over mTLS to every
    /// reachable Cluster 0 controller so HA peers each hold the content-addressed
    /// artifact locally without storing large blobs in `ucloud-etcd`.
    pub async fn post_bytes_all_controllers<T: DeserializeOwned>(
        &self,
        path: &str,
        bytes: &[u8],
    ) -> Result<T> {
        let http = self.http_client_with_timeout(Duration::from_secs(300))?;
        let mut first_ok: Option<T> = None;
        let mut last_err = String::new();
        let mut uploaded_count = 0usize;

        for ep in self.endpoints() {
            let url = format!("{ep}{path}");
            match http
                .post(&url)
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/octet-stream",
                )
                .body(bytes.to_vec())
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    self.record_endpoint(&ep);
                    uploaded_count += 1;
                    if first_ok.is_none() {
                        first_ok = Some(resp.json::<T>().await?);
                    }
                }
                Ok(resp) if is_failover_status(resp.status()) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    last_err = format!("{url} returned {status}: {text}");
                }
                Ok(resp) => {
                    let status = resp.status();
                    if status == reqwest::StatusCode::UNAUTHORIZED {
                        if let Some(dir) = &self.cached_slot_dir {
                            crate::sudo_cache::wipe_cache_slot_dir(dir);
                        }
                    }
                    let text = resp.text().await.unwrap_or_default();
                    bail!("{url} returned {status}: {text}");
                }
                Err(err) => {
                    last_err = format!("{url}: {err}");
                }
            }
        }
        if let Some(ok) = first_ok {
            if uploaded_count > 1 {
                eprintln!(
                    "Staged artifact on {uploaded_count} Cluster 0 controller \
                     endpoints."
                );
            }
            return Ok(ok);
        }
        bail!("failed staging artifact on any controller endpoint: {last_err}")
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

    fn standing_http_client(&self) -> Result<reqwest::Client> {
        build_mtls_client(
            &self.ctx.manifest.ca_bundle_pem(),
            self.ctx.cert_chain_pem.as_str(),
            self.ctx.key_pem.as_str(),
        )
        .map_err(Into::into)
    }

    fn http_client(&self) -> Result<reqwest::Client> {
        self.http_client_with_timeout(Duration::from_secs(30))
    }

    fn http_client_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<reqwest::Client> {
        let (cert, key) = match &self.elevation_creds {
            Some((c, k)) => (c.as_str(), k.as_str()),
            None => {
                (self.ctx.cert_chain_pem.as_str(), self.ctx.key_pem.as_str())
            }
        };
        build_mtls_client_with_timeout(
            &self.ctx.manifest.ca_bundle_pem(),
            cert,
            key,
            timeout,
        )
        .map_err(Into::into)
    }
}

fn load_env_elevation_creds(org_name: &str) -> Option<(String, String)> {
    let env = crate::sudo::active_elevation_for_org(org_name)?;
    let cert = std::fs::read_to_string(&env.cert_path).ok()?;
    let key = std::fs::read_to_string(&env.key_path).ok()?;
    Some((cert, key))
}

fn load_cached_elevation_creds(
    org_name: &str,
    username: &str,
    endpoint: Option<&str>,
) -> Option<((String, String), std::path::PathBuf)> {
    let binding = crate::sudo_cache::SessionBinding::capture_current()?;
    let root = crate::sudo_cache::verified_tmpfs_cache_root(binding.uid)?;
    let slot = crate::sudo_cache::load_matching_slot(
        &root, &binding, org_name, username, endpoint,
    )?;
    let cert = std::fs::read_to_string(&slot.cert_path).ok()?;
    let key = std::fs::read_to_string(&slot.key_path).ok()?;
    Some(((cert, key), slot.dir))
}

fn is_failover_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
            | reqwest::StatusCode::GATEWAY_TIMEOUT
    )
}
