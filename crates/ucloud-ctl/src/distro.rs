//! Cluster Distribution repository management, TUF/Sigstore-verified index
//! caching, pull-through artifact proxy, and `/v1/distro/*` REST handlers.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA256};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use ucloud_api::{
    build_public_https_client, AddDistroSourceRequest,
    DistroArtifactUploadResponse, DistroPackageDetailResponse,
    DistroPackagesResponse, DistroPlanResponse, DistroSourceEntry,
    DistroSourcesResponse, DistroUpdateRequest, DistroUpdateResponse,
    DistroUpgradeRequest, OfflineArchiveBundle, PackageSummaryItem,
    SetDistroChannelRequest, SetPackageConfigRequest,
};
use ucloud_core::{authorize, Action, NodeRecord, NodeRole, NodeState, Role};
use ucloud_distro::{
    combine_source_releases, compare_versions, default_official_source,
    merge_sources, verify_release_and_index, verify_release_only, ArtifactRef,
    Channel, ClusterPackageState, DistroRelease, DistroSource,
    DistroSourceState, InstalledPackageInfo, MergedPackageEntry, PackageIndex,
    PhasedPolicy, ReleaseSignature, SigstoreBundle, SolveMode, TrustPolicy,
    VerifyOptions,
};
use ucloud_pki::DualCmsSignature;

use crate::distro_tx::{
    abort_distro_transaction, create_distro_transaction,
    get_distro_transaction_status, report_distro_phase_result,
    retry_distro_transaction,
};
use crate::k8s::probe_cert_manager_version;
use crate::planning::{plan_for_fleet, plannable_nodes, PlanRequest};
use crate::server::{
    authenticate_caller, effective_node_state, PeerClientCert,
};
use crate::state::AppState;
use crate::storage::probe_longhorn_manager_version;
use crate::store::{get_json, list_json, put_json};
use crate::CtlError;

/// Etcd key storing the ordered list of configured [`DistroSource`]s.
pub const DISTRO_SOURCES_KEY: &str = "/ucloud/distro/sources";
const DISTRO_SOURCE_STATE_PREFIX: &str = "/ucloud/distro/source-state/";
const DISTRO_ARCHIVE_PREFIX: &str = "/ucloud/distro/cached-archives/";
/// Etcd prefix storing per-package persisted hold & configuration state.
pub const DISTRO_PACKAGES_PREFIX: &str = "/ucloud/distro/packages/";

const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
const MAX_DISTRO_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
const REFRESH_INTERVAL_SECS: u64 = 6 * 3600;
const REFRESH_MAX_JITTER_SECS: u64 = 1800;

/// Verified source archive snapshot stored in `ucloud-etcd`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedSourceArchive {
    /// Authenticated `Release.json`.
    pub release: DistroRelease,
    /// Verified `packages.json`.
    pub index: PackageIndex,
    /// Timestamp when this snapshot was stored.
    pub fetched_at: DateTime<Utc>,
}

/// Persisted per-package metadata in `ucloud-etcd`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedPackageRecord {
    /// Package name.
    pub name: String,
    /// Last applied version recorded by the transaction engine (optional for
    /// host packages whose live version is observed via node heartbeats).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    /// Whether upgrades/removals are blocked (`clu pkg hold`).
    #[serde(default)]
    pub held: bool,
    /// Source name that installed or last upgraded this package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    /// Per-package configuration overrides (e.g. Helm values).
    #[serde(default)]
    pub config: BTreeMap<String, serde_json::Value>,
}

/// Query parameters for `GET /v1/distro/plan`.
#[derive(Debug, Default, Deserialize)]
pub struct DistroPlanQuery {
    #[serde(default)]
    pub include_os: bool,
    #[serde(default)]
    pub force_phased: bool,
}

/// Builds the `/v1/distro/*` and node distro-result sub-router.
pub fn distro_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/distro/sources",
            get(get_distro_sources).post(add_distro_source),
        )
        .route("/v1/distro/sources/{name}", delete(delete_distro_source))
        .route("/v1/distro/channel", post(set_distro_channel))
        .route("/v1/distro/update", post(update_distro_index))
        .route("/v1/distro/packages", get(list_distro_packages))
        .route("/v1/distro/packages/{name}", get(get_distro_package_detail))
        .route(
            "/v1/distro/packages/{name}/install",
            post(install_distro_package),
        )
        .route(
            "/v1/distro/packages/{name}/remove",
            post(remove_distro_package),
        )
        .route("/v1/distro/packages/{name}/hold", post(hold_distro_package))
        .route(
            "/v1/distro/packages/{name}/unhold",
            post(unhold_distro_package),
        )
        .route(
            "/v1/distro/packages/{name}/config",
            post(set_distro_package_config),
        )
        .route("/v1/distro/plan", get(get_distro_plan))
        .route("/v1/distro/upgrade", post(start_distro_upgrade))
        .route(
            "/v1/distro/transactions/status",
            get(get_distro_transaction_status),
        )
        .route(
            "/v1/distro/transactions/retry",
            post(retry_distro_transaction),
        )
        .route(
            "/v1/distro/transactions/abort",
            post(abort_distro_transaction),
        )
        .route(
            "/v1/distro/artifacts/{sha256}",
            get(download_distro_artifact)
                .post(upload_distro_artifact)
                .layer(DefaultBodyLimit::max(
                    usize::try_from(MAX_DISTRO_ARTIFACT_BYTES)
                        .unwrap_or(256 * 1024 * 1024),
                )),
        )
        .route(
            "/v1/nodes/{node_id}/distro/result",
            post(report_distro_phase_result),
        )
}

/// Spawns the background read-only index poller (every 6h + deterministic
/// per-org jitter + ETag HTTP 304) so standing users always see fresh package
/// status without needing `clu sudo`.
pub fn spawn_distro_refresh_task(state: AppState) {
    tokio::spawn(async move {
        let jitter_secs = org_refresh_jitter_secs(&state.org_id().to_string());
        // Short initial delay before first quiet background check.
        tokio::time::sleep(Duration::from_secs(15 + (jitter_secs % 60))).await;
        loop {
            if let Err(err) = refresh_all_sources(&state, None, false).await {
                warn!(
                    error = %err,
                    "background Cluster Distribution index refresh failed"
                );
            }
            tokio::time::sleep(Duration::from_secs(
                REFRESH_INTERVAL_SECS + jitter_secs,
            ))
            .await;
        }
    });
}

fn org_refresh_jitter_secs(org_id: &str) -> u64 {
    let h = digest(&SHA256, org_id.as_bytes());
    let raw = u64::from_be_bytes([
        h.as_ref()[0],
        h.as_ref()[1],
        h.as_ref()[2],
        h.as_ref()[3],
        h.as_ref()[4],
        h.as_ref()[5],
        h.as_ref()[6],
        h.as_ref()[7],
    ]);
    raw % REFRESH_MAX_JITTER_SECS
}

fn source_state_key(source: &DistroSource) -> String {
    format!(
        "{DISTRO_SOURCE_STATE_PREFIX}{}/{}",
        source.name,
        source.channel.as_str()
    )
}

/// Loads configured sources, seeding the default official `jgarzik/dist-ucloud`
/// `stable` source on first access (including `v0.2.2 -> v0.3.0` upgrades).
pub async fn ensure_sources(
    state: &AppState,
) -> Result<Vec<DistroSource>, CtlError> {
    if let Some(existing) =
        get_json::<Vec<DistroSource>>(state.store(), DISTRO_SOURCES_KEY)
            .await?
    {
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let defaults = vec![default_official_source(Channel::Stable)];
    put_json(state.store(), DISTRO_SOURCES_KEY, &defaults).await?;
    Ok(defaults)
}

/// Loads the verified cached release and merged multi-repo package index.
pub async fn load_active_catalog(
    state: &AppState,
) -> Result<
    (
        Option<DistroRelease>,
        BTreeMap<String, MergedPackageEntry>,
        Option<DateTime<Utc>>,
        Vec<String>,
    ),
    CtlError,
> {
    let sources = ensure_sources(state).await?;
    let mut pairs: Vec<(DistroSource, CachedSourceArchive)> = Vec::new();
    let mut warnings = Vec::new();
    let now = Utc::now();

    for src in &sources {
        if !src.enabled {
            continue;
        }
        let st_key = source_state_key(src);
        if let Some(st) =
            get_json::<DistroSourceState>(state.store(), &st_key).await?
        {
            if let Some(err) = st.last_error {
                warnings.push(format!("source '{}' error: {err}", src.name));
            }
        }
        let arch_key = format!("{DISTRO_ARCHIVE_PREFIX}{}", src.name);
        if let Some(cached) =
            get_json::<CachedSourceArchive>(state.store(), &arch_key).await?
        {
            if now >= cached.release.valid_until {
                warnings.push(format!(
                    "source '{}' cached release '{}' expired at {}",
                    src.name,
                    cached.release.release_id,
                    cached.release.valid_until.to_rfc3339()
                ));
            }
            pairs.push((src.clone(), cached));
        }
    }

    pairs.sort_by(|(a, _), (b, _)| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });

    let release_pairs: Vec<(&DistroSource, &DistroRelease)> =
        pairs.iter().map(|(s, c)| (s, &c.release)).collect();
    let active_release = combine_source_releases(&release_pairs);
    let last_updated_at = pairs.iter().map(|(_, c)| c.fetched_at).max();
    let index_pairs: Vec<(&DistroSource, &PackageIndex)> =
        pairs.iter().map(|(s, c)| (s, &c.index)).collect();
    let merged = merge_sources(&index_pairs);

    Ok((active_release, merged, last_updated_at, warnings))
}

/// Refreshes one or all enabled sources over HTTPS with ETag HTTP 304 support
/// and fail-closed TUF + Sigstore/dual-key verification.
pub async fn refresh_all_sources(
    state: &AppState,
    source_filter: Option<&str>,
    allow_insecure_local_test: bool,
) -> Result<(Vec<String>, Vec<String>), CtlError> {
    let sources = ensure_sources(state).await?;
    let mut updated = Vec::new();
    let mut warnings = Vec::new();

    for src in &sources {
        if !src.enabled {
            continue;
        }
        if source_filter.is_some_and(|want| want != src.name) {
            continue;
        }
        match refresh_single_source(state, src, allow_insecure_local_test)
            .await
        {
            Ok(()) => updated.push(src.name.clone()),
            Err(err) => {
                let msg = err.to_string();
                record_source_error(state, src, &msg).await?;
                warnings.push(format!("source '{}': {msg}", src.name));
            }
        }
    }
    Ok((updated, warnings))
}

async fn refresh_single_source(
    state: &AppState,
    source: &DistroSource,
    allow_insecure_local_test: bool,
) -> Result<(), CtlError> {
    let st_key = source_state_key(source);
    let mut src_state: DistroSourceState =
        get_json(state.store(), &st_key).await?.unwrap_or_default();
    let now = Utc::now();
    src_state.last_checked_at = Some(now);

    let https_only = !(allow_insecure_local_test
        && matches!(source.trust, TrustPolicy::InsecureLocalTest { .. }));
    let client =
        build_public_https_client(https_only, Duration::from_secs(30))
            .map_err(|e| CtlError::Internal(e.to_string()))?;

    let arch_key = format!("{DISTRO_ARCHIVE_PREFIX}{}", source.name);
    let has_matching_cache =
        get_json::<CachedSourceArchive>(state.store(), &arch_key)
            .await?
            .is_some_and(|c| c.release.channel == source.channel);

    let mut req = client.get(source.release_url());
    if has_matching_cache {
        if let Some(etag) = &src_state.etag {
            req = req.header(header::IF_NONE_MATCH, etag);
        }
    }
    let resp = req.send().await.map_err(|e| {
        CtlError::Internal(format!("fetching {}: {e}", source.release_url()))
    })?;

    if resp.status() == StatusCode::NOT_MODIFIED {
        src_state.last_ok_at = Some(now);
        src_state.last_error = None;
        put_json(state.store(), &st_key, &src_state).await?;
        return Ok(());
    }
    if !resp.status().is_success() {
        return Err(CtlError::Internal(format!(
            "HTTP {} fetching {}",
            resp.status(),
            source.release_url()
        )));
    }
    let new_etag = resp
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let release_bytes = read_bounded_bytes(resp, MAX_INDEX_BYTES).await?;

    let sig_bytes = match source.signature_url() {
        Some(sig_url) => {
            let s_resp = client.get(&sig_url).send().await.map_err(|e| {
                CtlError::Internal(format!("fetching {sig_url}: {e}"))
            })?;
            if !s_resp.status().is_success() {
                return Err(CtlError::Internal(format!(
                    "HTTP {} fetching {sig_url}",
                    s_resp.status()
                )));
            }
            Some(read_bounded_bytes(s_resp, MAX_INDEX_BYTES).await?)
        }
        None => None,
    };

    // Verify Release.json cryptographic signature and TUF header BEFORE
    // trusting packages_index_path or fetching packages.json.
    let verified_rel = preverify_release_header(
        source,
        &src_state,
        &release_bytes,
        sig_bytes.as_deref(),
        allow_insecure_local_test,
    )?;
    let idx_url = source.packages_index_url(&verified_rel);
    let idx_resp =
        client.get(&idx_url).send().await.map_err(|e| {
            CtlError::Internal(format!("fetching {idx_url}: {e}"))
        })?;
    if !idx_resp.status().is_success() {
        return Err(CtlError::Internal(format!(
            "HTTP {} fetching {idx_url}",
            idx_resp.status()
        )));
    }
    let idx_bytes = read_bounded_bytes(idx_resp, MAX_INDEX_BYTES).await?;

    verify_and_persist_archive(
        state,
        source,
        &mut src_state,
        &release_bytes,
        sig_bytes.as_deref(),
        &idx_bytes,
        new_etag,
        allow_insecure_local_test,
    )
    .await
}

fn preverify_release_header(
    source: &DistroSource,
    src_state: &DistroSourceState,
    release_bytes: &[u8],
    sig_bytes: Option<&[u8]>,
    allow_insecure_local_test: bool,
) -> Result<DistroRelease, CtlError> {
    let mut opts =
        VerifyOptions::strict(Utc::now(), src_state.last_seen_serial);
    opts.allow_insecure_local_test = allow_insecure_local_test;
    let parsed_sig = parse_source_signature(&source.trust, sig_bytes)?;
    let (rel, _) =
        verify_release_only(source, release_bytes, parsed_sig.as_ref(), &opts)
            .map_err(|e| CtlError::BadRequest(e.to_string()))?;
    Ok(rel)
}

enum OwnedSignature {
    Sigstore(SigstoreBundle),
    UcloudDual(DualCmsSignature),
    None,
}

impl OwnedSignature {
    fn as_ref(&self) -> ReleaseSignature<'_> {
        match self {
            Self::Sigstore(b) => ReleaseSignature::Sigstore(b),
            Self::UcloudDual(s) => ReleaseSignature::UcloudDual(s),
            Self::None => ReleaseSignature::None,
        }
    }
}

fn parse_source_signature(
    trust: &TrustPolicy,
    sig_bytes: Option<&[u8]>,
) -> Result<OwnedSignature, CtlError> {
    match trust {
        TrustPolicy::SigstoreOidc { .. } => {
            let raw = sig_bytes.ok_or_else(|| {
                CtlError::BadRequest(
                    "missing Release.json.sigstore.json signature".into(),
                )
            })?;
            let bundle = serde_json::from_slice(raw).map_err(|e| {
                CtlError::BadRequest(format!("invalid Sigstore bundle: {e}"))
            })?;
            Ok(OwnedSignature::Sigstore(bundle))
        }
        TrustPolicy::UcloudDualKey { .. } => {
            let raw = sig_bytes.ok_or_else(|| {
                CtlError::BadRequest(
                    "missing Release.json.ucloud-sig.json signature".into(),
                )
            })?;
            let sig = serde_json::from_slice(raw).map_err(|e| {
                CtlError::BadRequest(format!("invalid dual signature: {e}"))
            })?;
            Ok(OwnedSignature::UcloudDual(sig))
        }
        TrustPolicy::InsecureLocalTest { .. } => Ok(OwnedSignature::None),
    }
}

/// Verifies and ingests an offline signed archive bundle (`clu update --from`).
pub async fn ingest_offline_bundle(
    state: &AppState,
    bundle: &OfflineArchiveBundle,
    allow_insecure_local_test: bool,
) -> Result<(), CtlError> {
    let sources = ensure_sources(state).await?;
    let source = sources
        .iter()
        .find(|s| s.name == bundle.source_name)
        .ok_or_else(|| {
            CtlError::NotFound(format!(
                "distro source '{}'",
                bundle.source_name
            ))
        })?;
    let st_key = source_state_key(source);
    let mut src_state: DistroSourceState =
        get_json(state.store(), &st_key).await?.unwrap_or_default();

    let sig_bytes = match &source.trust {
        TrustPolicy::UcloudDualKey { .. } => bundle
            .dual_signature_json
            .as_deref()
            .or(bundle.signature_json.as_deref())
            .map(str::as_bytes),
        TrustPolicy::SigstoreOidc { .. } => {
            bundle.signature_json.as_deref().map(str::as_bytes)
        }
        TrustPolicy::InsecureLocalTest { .. } => None,
    };

    verify_and_persist_archive(
        state,
        source,
        &mut src_state,
        bundle.release_json.as_bytes(),
        sig_bytes,
        bundle.packages_index_json.as_bytes(),
        None,
        allow_insecure_local_test,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn verify_and_persist_archive(
    state: &AppState,
    source: &DistroSource,
    src_state: &mut DistroSourceState,
    release_bytes: &[u8],
    sig_bytes: Option<&[u8]>,
    idx_bytes: &[u8],
    new_etag: Option<String>,
    allow_insecure_local_test: bool,
) -> Result<(), CtlError> {
    let now = Utc::now();
    let mut opts = VerifyOptions::strict(now, src_state.last_seen_serial);
    opts.allow_insecure_local_test = allow_insecure_local_test;

    let parsed_sig = parse_source_signature(&source.trust, sig_bytes)?;
    let verified = verify_release_and_index(
        source,
        release_bytes,
        parsed_sig.as_ref(),
        idx_bytes,
        &opts,
    )
    .map_err(|e| CtlError::BadRequest(e.to_string()))?;

    let serial = verified.release.serial;
    let release_id = verified.release.release_id.clone();

    let arch_key = format!("{DISTRO_ARCHIVE_PREFIX}{}", source.name);
    let cached = CachedSourceArchive {
        release: verified.release,
        index: verified.index,
        fetched_at: now,
    };
    put_json(state.store(), &arch_key, &cached).await?;

    src_state.last_seen_serial = serial;
    if new_etag.is_some() {
        src_state.etag = new_etag;
    }
    src_state.last_ok_at = Some(now);
    src_state.last_checked_at = Some(now);
    src_state.last_error = None;
    let st_key = source_state_key(source);
    put_json(state.store(), &st_key, src_state).await?;

    info!(
        source = %source.name,
        channel = %source.channel,
        release_id = %release_id,
        serial,
        "verified and cached Cluster Distribution archive"
    );
    Ok(())
}

async fn record_source_error(
    state: &AppState,
    source: &DistroSource,
    msg: &str,
) -> Result<(), CtlError> {
    let st_key = source_state_key(source);
    let mut src_state: DistroSourceState =
        get_json(state.store(), &st_key).await?.unwrap_or_default();
    src_state.last_checked_at = Some(Utc::now());
    src_state.last_error = Some(msg.to_string());
    put_json(state.store(), &st_key, &src_state).await
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, CtlError> {
    if let Some(len) = resp.content_length() {
        if len > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
            return Err(CtlError::BadRequest(format!(
                "response size {len} exceeds limit {max_bytes}"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        CtlError::Internal(format!("streaming archive HTTP body: {e}"))
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CtlError::BadRequest(format!(
                "streamed response exceeds limit {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Ensures `artifact` is downloaded, SHA-256 + byte-size verified, and stored
/// in the controller's local pull-through cache (`state.distro_cache_dir()`).
pub async fn ensure_cached_artifact(
    state: &AppState,
    artifact: &ArtifactRef,
    allow_http: bool,
) -> Result<Vec<u8>, CtlError> {
    if !is_valid_sha256_hex(&artifact.sha256) {
        return Err(CtlError::BadRequest(format!(
            "invalid artifact sha256 '{}'",
            artifact.sha256
        )));
    }
    let dest = state
        .distro_cache_dir()
        .join(format!("{}.bin", artifact.sha256));
    if let Ok(existing) = tokio::fs::read(&dest).await {
        if verify_artifact_bytes(&existing, artifact).is_ok() {
            return Ok(existing);
        }
    }

    let max_bytes = usize::try_from(
        artifact
            .size
            .unwrap_or(MAX_DISTRO_ARTIFACT_BYTES)
            .min(MAX_DISTRO_ARTIFACT_BYTES),
    )
    .unwrap_or(256 * 1024 * 1024);

    let mut last_err = String::from("artifact has no download URLs");
    for url in &artifact.urls {
        let is_loopback = allow_http
            && (url.starts_with("http://127.0.0.1")
                || url.starts_with("http://localhost"));
        if !url.starts_with("https://") && !is_loopback {
            last_err = format!("{url}: refusing non-HTTPS artifact URL");
            continue;
        }
        let client =
            build_public_https_client(!is_loopback, Duration::from_secs(180))
                .map_err(|e| CtlError::Internal(e.to_string()))?;
        let resp = match client.get(url).send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("{url}: {e}");
                continue;
            }
        };
        if !resp.status().is_success() {
            last_err = format!("{url}: HTTP {}", resp.status());
            continue;
        }
        let bytes = match read_bounded_bytes(resp, max_bytes).await {
            Ok(b) => b,
            Err(e) => {
                last_err = format!("{url}: {e}");
                continue;
            }
        };
        if let Err(e) = verify_artifact_bytes(&bytes, artifact) {
            last_err = format!("{url}: {e}");
            continue;
        }
        let write_dest = dest.clone();
        let write_bytes = bytes.clone();
        tokio::task::spawn_blocking(move || {
            write_cache_atomic(&write_dest, &write_bytes)
        })
        .await
        .map_err(|e| CtlError::Internal(format!("cache write join: {e}")))?
        .map_err(|e| {
            CtlError::Internal(format!("caching verified artifact: {e}"))
        })?;
        return Ok(bytes);
    }

    Err(CtlError::Internal(format!(
        "failed to fetch verified artifact {}: {last_err}",
        artifact.sha256
    )))
}

fn verify_artifact_bytes(
    bytes: &[u8],
    artifact: &ArtifactRef,
) -> Result<(), String> {
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_len > MAX_DISTRO_ARTIFACT_BYTES {
        return Err(format!("artifact exceeds {MAX_DISTRO_ARTIFACT_BYTES} B"));
    }
    if let Some(expected_size) = artifact.size {
        if actual_len != expected_size {
            return Err(format!(
                "size mismatch: expected {expected_size}, got {actual_len}"
            ));
        }
    }
    let actual_sha = hex::encode(digest(&SHA256, bytes).as_ref());
    if actual_sha != artifact.sha256 {
        return Err(format!(
            "SHA-256 mismatch: expected {}, got {actual_sha}",
            artifact.sha256
        ));
    }
    Ok(())
}

/// Removes unreferenced cached files from `state.distro_cache_dir()`, keeping
/// every digest in `keep_digests`.
pub async fn gc_distro_cache(
    state: &AppState,
    keep_digests: &BTreeSet<String>,
) {
    let dir = state.distro_cache_dir();
    let keep = keep_digests.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !keep.contains(stem) {
                let _ = std::fs::remove_file(&path);
            }
        }
    })
    .await;
}

/// Hydrates live [`ClusterPackageState`] from node heartbeats, Kubernetes
/// probes, and persisted `/ucloud/distro/packages/*` records.
pub async fn hydrate_cluster_package_state(
    state: &AppState,
) -> Result<ClusterPackageState, CtlError> {
    let nodes = plannable_nodes(state).await?;
    package_state_of(state, &nodes).await
}

/// Like [`hydrate_cluster_package_state`], counting only `nodes`.
pub(crate) async fn package_state_of(
    state: &AppState,
    nodes: &[NodeRecord],
) -> Result<ClusterPackageState, CtlError> {
    let mut installed: BTreeMap<String, InstalledPackageInfo> =
        BTreeMap::new();

    // 1. Persisted holds and installed optional packages from etcd.
    let persisted: Vec<PersistedPackageRecord> =
        list_json(state.store(), DISTRO_PACKAGES_PREFIX).await?;
    let mut held_packages = BTreeSet::new();
    for rec in &persisted {
        if rec.held {
            held_packages.insert(rec.name.clone());
        }
        if let Some(ver) = &rec.installed_version {
            installed.insert(
                rec.name.clone(),
                InstalledPackageInfo {
                    version: ver.clone(),
                    held: rec.held,
                    source_name: rec.source_name.clone(),
                },
            );
        }
    }

    let observed = collect_observed_host_versions(state, nodes);
    let hold_map: BTreeMap<String, (bool, Option<String>)> = persisted
        .into_iter()
        .map(|r| (r.name, (r.held, r.source_name)))
        .collect();
    let mut set_observed = |pkg: &str, ver: Option<String>| {
        if let Some(v) = ver {
            let (held, src) =
                hold_map.get(pkg).cloned().unwrap_or((false, None));
            installed.insert(
                pkg.to_string(),
                InstalledPackageInfo {
                    version: v,
                    held,
                    source_name: src,
                },
            );
        }
    };

    let unknown_host_packages = observed.unknown_host_packages;
    if !unknown_host_packages.contains("ucloud-node") {
        set_observed(
            "ucloud-node",
            observed
                .min_ucloud
                .or_else(|| Some(env!("CARGO_PKG_VERSION").to_string())),
        );
    }
    if !unknown_host_packages.contains("ucloud-etcd") {
        set_observed("ucloud-etcd", observed.min_etcd);
    }
    if !unknown_host_packages.contains("k3s") {
        set_observed("k3s", observed.min_k3s);
    }
    set_observed("os-ubuntu-24.04", observed.min_os);

    if let Some((maj, min, pat)) =
        probe_cert_manager_version(state.kubeconfig()).await
    {
        set_observed("cert-manager", Some(format!("v{maj}.{min}.{pat}")));
    }
    if let Some(kc) = state.kubeconfig().filter(|p| p.exists()) {
        if let Ok(Some((maj, min, pat))) =
            probe_longhorn_manager_version(kc).await
        {
            set_observed("longhorn", Some(format!("{maj}.{min}.{pat}")));
        }
    }

    Ok(ClusterPackageState {
        org_id: state.org_id().to_string(),
        installed,
        held_packages,
        unknown_host_packages,
        reboot_required_nodes: observed.reboot_required_nodes,
    })
}

#[derive(Default)]
struct ObservedHostVersions {
    min_ucloud: Option<String>,
    min_etcd: Option<String>,
    min_k3s: Option<String>,
    min_os: Option<String>,
    unknown_host_packages: BTreeSet<String>,
    reboot_required_nodes: Vec<String>,
}

fn collect_observed_host_versions(
    state: &AppState,
    nodes: &[NodeRecord],
) -> ObservedHostVersions {
    let local_id = state.local_node_id();
    let now = Utc::now();
    let mut out = ObservedHostVersions::default();

    for node in nodes {
        // A node that was added but never joined has nothing installed.
        if effective_node_state(node, now, local_id) == NodeState::Revoked
            || node.wireguard_pubkey.is_empty()
        {
            continue;
        }
        if node.reboot_required {
            out.reboot_required_nodes.push(node.hostname.clone());
        }
        if let Some(v) = &node.capabilities.ucloud_version {
            update_min_version(&mut out.min_ucloud, v);
        } else if local_id == Some(&node.node_id) {
            update_min_version(&mut out.min_ucloud, env!("CARGO_PKG_VERSION"));
        } else {
            out.unknown_host_packages.insert("ucloud-node".into());
        }
        if node.role == NodeRole::Controller {
            if let Some(v) = &node.capabilities.etcd_version {
                update_min_version(&mut out.min_etcd, v);
            } else {
                out.unknown_host_packages.insert("ucloud-etcd".into());
            }
        }
        if let Some(k3s_ver) = &node.capabilities.k3s_version {
            update_min_version(
                &mut out.min_k3s,
                normalize_k3s_version(k3s_ver),
            );
        } else {
            out.unknown_host_packages.insert("k3s".into());
        }
        if let Some(ubuntu_ver) =
            extract_ubuntu_version(&node.capabilities.os_pretty_name)
        {
            update_min_version(&mut out.min_os, &ubuntu_ver);
        }
    }
    out
}

/// Returns the version of host `package` that `node` last reported running.
pub(crate) fn reported_host_version<'a>(
    node: &'a NodeRecord,
    package: &str,
) -> Option<&'a str> {
    let caps = &node.capabilities;
    match package {
        "ucloud-node" => caps.ucloud_version.as_deref(),
        "ucloud-etcd" => caps.etcd_version.as_deref(),
        "k3s" => caps.k3s_version.as_deref().map(normalize_k3s_version),
        _ => None,
    }
}

fn normalize_k3s_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("k3s version ") {
        rest.split_whitespace().next().unwrap_or(trimmed)
    } else {
        trimmed.split_whitespace().next().unwrap_or(trimmed)
    }
}

fn extract_ubuntu_version(os_pretty_name: &str) -> Option<String> {
    let lower = os_pretty_name.to_ascii_lowercase();
    let idx = lower.find("ubuntu")?;
    let rest = lower[idx + "ubuntu".len()..].trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if token.contains('.') && token.bytes().any(|b| b.is_ascii_digit()) {
        return Some(token.trim_end_matches('.').to_string());
    }
    if lower.contains("resolute") {
        return Some("26.04".into());
    }
    if lower.contains("noble") {
        return Some("24.04".into());
    }
    if lower.contains("jammy") {
        return Some("22.04".into());
    }
    None
}

fn update_min_version(slot: &mut Option<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return;
    }
    match slot {
        None => *slot = Some(trimmed.to_string()),
        Some(cur) => {
            if compare_versions(trimmed, cur) == Ordering::Less {
                *cur = trimmed.to_string();
            }
        }
    }
}

/// Loads persisted per-package record from `ucloud-etcd`.
pub async fn load_package_record(
    state: &AppState,
    name: &str,
) -> Result<PersistedPackageRecord, CtlError> {
    let key = format!("{DISTRO_PACKAGES_PREFIX}{name}");
    Ok(get_json(state.store(), &key).await?.unwrap_or_else(|| {
        PersistedPackageRecord {
            name: name.to_string(),
            ..Default::default()
        }
    }))
}

/// Saves persisted per-package record in `ucloud-etcd`.
pub async fn save_package_record(
    state: &AppState,
    record: &PersistedPackageRecord,
) -> Result<(), CtlError> {
    let key = format!("{DISTRO_PACKAGES_PREFIX}{}", record.name);
    put_json(state.store(), &key, record).await
}

// ---------------------------------------------------------------------------
// HTTP Handlers
// ---------------------------------------------------------------------------

async fn get_distro_sources(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<DistroSourcesResponse>, CtlError> {
    let _caller = authenticate_caller(&state, &peer).await?;
    let sources = ensure_sources(&state).await?;
    let mut entries = Vec::with_capacity(sources.len());
    for source in sources {
        let st_key = source_state_key(&source);
        let st = get_json::<DistroSourceState>(state.store(), &st_key)
            .await?
            .unwrap_or_default();
        entries.push(DistroSourceEntry { source, state: st });
    }
    let (active_release, _, last_updated_at, warnings) =
        load_active_catalog(&state).await?;
    let health_warning = if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("; "))
    };
    Ok(Json(DistroSourcesResponse {
        sources: entries,
        active_release,
        last_updated_at,
        health_warning,
    }))
}

async fn add_distro_source(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<AddDistroSourceRequest>,
) -> Result<Json<DistroSourcesResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    validate_source_name(&req.source.name)?;
    if matches!(req.source.trust, TrustPolicy::InsecureLocalTest { .. }) {
        return Err(CtlError::BadRequest(
            "InsecureLocalTest trust policy is forbidden via API".into(),
        ));
    }
    if !req.source.base_url.starts_with("https://") {
        return Err(CtlError::BadRequest(
            "distro source base_url must use https://".into(),
        ));
    }

    let mut sources = ensure_sources(&state).await?;
    let prev = sources.iter().find(|s| s.name == req.source.name).cloned();
    sources.retain(|s| s.name != req.source.name);
    let new_src = req.source;
    sources.push(new_src.clone());
    put_json(state.store(), DISTRO_SOURCES_KEY, &sources).await?;

    if let Some(old_src) = prev {
        let _ = state
            .store()
            .delete(&format!("{DISTRO_ARCHIVE_PREFIX}{}", new_src.name))
            .await;
        let reset_serial = old_src.base_url != new_src.base_url
            || old_src.trust != new_src.trust;
        let st_key = source_state_key(&new_src);
        if let Some(mut st) =
            get_json::<DistroSourceState>(state.store(), &st_key).await?
        {
            st.etag = None;
            if reset_serial {
                st.last_seen_serial = 0;
            }
            put_json(state.store(), &st_key, &st).await?;
        }
    }

    get_distro_sources(State(state), Extension(peer)).await
}

async fn delete_distro_source(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<DistroSourcesResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    validate_source_name(&name)?;
    let mut sources = ensure_sources(&state).await?;
    let before = sources.len();
    sources.retain(|s| s.name != name);
    if sources.len() == before {
        return Err(CtlError::NotFound(format!("distro source '{name}'")));
    }
    if sources.is_empty() {
        return Err(CtlError::BadRequest(
            "cannot remove the last remaining distro source".into(),
        ));
    }
    put_json(state.store(), DISTRO_SOURCES_KEY, &sources).await?;
    let _ = state
        .store()
        .delete(&format!("{DISTRO_ARCHIVE_PREFIX}{name}"))
        .await;
    for ch in [Channel::Testing, Channel::Stable] {
        let _ = state
            .store()
            .delete(&format!(
                "{DISTRO_SOURCE_STATE_PREFIX}{name}/{}",
                ch.as_str()
            ))
            .await;
    }
    get_distro_sources(State(state), Extension(peer)).await
}

async fn set_distro_channel(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<SetDistroChannelRequest>,
) -> Result<Json<DistroSourcesResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    let target_name = req.source_name.as_deref().unwrap_or("official");
    validate_source_name(target_name)?;
    let mut sources = ensure_sources(&state).await?;
    let Some(src) = sources.iter_mut().find(|s| s.name == target_name) else {
        return Err(CtlError::NotFound(format!(
            "distro source '{target_name}'"
        )));
    };
    if src.channel != req.channel {
        src.channel = req.channel;
        let target_st_key = source_state_key(src);
        put_json(state.store(), DISTRO_SOURCES_KEY, &sources).await?;
        let _ = state
            .store()
            .delete(&format!("{DISTRO_ARCHIVE_PREFIX}{target_name}"))
            .await;
        if let Some(mut st) =
            get_json::<DistroSourceState>(state.store(), &target_st_key)
                .await?
        {
            st.etag = None;
            put_json(state.store(), &target_st_key, &st).await?;
        }
    }
    get_distro_sources(State(state), Extension(peer)).await
}

async fn update_distro_index(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<DistroUpdateRequest>,
) -> Result<Json<DistroUpdateResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;

    let (updated_sources, warnings) = if let Some(bundle) = &req.offline_bundle
    {
        ingest_offline_bundle(&state, bundle, false).await?;
        (vec![bundle.source_name.clone()], Vec::new())
    } else {
        refresh_all_sources(&state, req.source_name.as_deref(), false).await?
    };

    let (active_release, merged, _, mut catalog_warnings) =
        load_active_catalog(&state).await?;
    let mut all_warnings = warnings;
    all_warnings.append(&mut catalog_warnings);

    let pkg_state = hydrate_cluster_package_state(&state).await?;
    let upgradable_count = merged
        .values()
        .filter(|entry| {
            pkg_state
                .installed
                .get(&entry.spec.name)
                .is_some_and(|cur| {
                    compare_versions(&cur.version, &entry.spec.version)
                        == Ordering::Less
                })
        })
        .count();

    Ok(Json(DistroUpdateResponse {
        updated_sources,
        active_release,
        upgradable_count,
        warnings: all_warnings,
    }))
}

async fn list_distro_packages(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
) -> Result<Json<DistroPackagesResponse>, CtlError> {
    let _caller = authenticate_caller(&state, &peer).await?;
    let (release, merged, _, _) = load_active_catalog(&state).await?;
    let pkg_state = hydrate_cluster_package_state(&state).await?;
    let advisories = release
        .as_ref()
        .map_or(&[][..], |r| r.advisories.as_slice());

    let packages: Vec<PackageSummaryItem> = merged
        .values()
        .map(|entry| {
            let spec = &entry.spec;
            let inst = pkg_state.installed.get(&spec.name);
            let installed_version = inst.map(|i| i.version.clone());
            let upgradable = installed_version.as_deref().is_some_and(|cur| {
                compare_versions(cur, &spec.version) == Ordering::Less
            });
            let matching_adv = advisories
                .iter()
                .filter(|a| a.packages.contains(&spec.name))
                .cloned()
                .collect();
            PackageSummaryItem {
                name: spec.name.clone(),
                installed_version,
                candidate_version: Some(spec.version.clone()),
                priority: spec.priority,
                driver: spec.driver,
                target_scope: spec.target_scope,
                held: inst.is_some_and(|i| i.held),
                upgradable,
                source_name: entry.source_name.clone(),
                summary: spec.summary.clone(),
                advisories: matching_adv,
            }
        })
        .collect();

    Ok(Json(DistroPackagesResponse { release, packages }))
}

async fn get_distro_package_detail(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<DistroPackageDetailResponse>, CtlError> {
    let _caller = authenticate_caller(&state, &peer).await?;
    validate_package_name(&name)?;
    let (_, merged, _, _) = load_active_catalog(&state).await?;
    let pkg_state = hydrate_cluster_package_state(&state).await?;
    let persisted = load_package_record(&state, &name).await?;
    let entry = merged.get(&name);
    if entry.is_none()
        && !pkg_state.installed.contains_key(&name)
        && !persisted.held
        && persisted.config.is_empty()
    {
        return Err(CtlError::NotFound(format!("package '{name}'")));
    }
    Ok(Json(DistroPackageDetailResponse {
        spec: entry.map(|e| e.spec.clone()),
        installed: pkg_state.installed.get(&name).cloned(),
        config: persisted.config,
        source_name: entry.map(|e| e.source_name.clone()),
    }))
}

async fn hold_distro_package(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<DistroPackageDetailResponse>, CtlError> {
    set_package_hold_state(state, peer, name, true).await
}

async fn unhold_distro_package(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<DistroPackageDetailResponse>, CtlError> {
    set_package_hold_state(state, peer, name, false).await
}

async fn set_package_hold_state(
    state: AppState,
    peer: PeerClientCert,
    name: String,
    held: bool,
) -> Result<Json<DistroPackageDetailResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    validate_package_name(&name)?;
    let mut rec = load_package_record(&state, &name).await?;
    rec.held = held;
    save_package_record(&state, &rec).await?;
    get_distro_package_detail(State(state), Extension(peer), AxumPath(name))
        .await
}

/// Recursively merges JSON `overlay` into `base`, preserving unspecified keys
/// inside nested objects while replacing scalars and arrays.
pub(crate) fn deep_merge_json(
    base: &mut serde_json::Value,
    overlay: &serde_json::Value,
) {
    match (base, overlay) {
        (
            serde_json::Value::Object(base_map),
            serde_json::Value::Object(ov_map),
        ) => {
            for (k, v) in ov_map {
                if let Some(existing) = base_map.get_mut(k) {
                    deep_merge_json(existing, v);
                } else {
                    base_map.insert(k.clone(), v.clone());
                }
            }
        }
        (slot, v) => {
            *slot = v.clone();
        }
    }
}

fn set_dotted_config_value(
    root: &mut BTreeMap<String, serde_json::Value>,
    key: &str,
    val: serde_json::Value,
) -> Result<(), CtlError> {
    let parts: Vec<&str> = key.split('.').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(CtlError::BadRequest(format!(
            "invalid config key '{key}'"
        )));
    }
    let mut nested = val;
    for seg in parts[1..].iter().rev() {
        let mut obj = serde_json::Map::new();
        obj.insert((*seg).to_string(), nested);
        nested = serde_json::Value::Object(obj);
    }
    let top = parts[0].to_string();
    if let Some(existing) = root.get_mut(&top) {
        deep_merge_json(existing, &nested);
    } else {
        root.insert(top, nested);
    }
    Ok(())
}

fn unset_dotted_config_value(
    root: &mut BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Result<(), CtlError> {
    let parts: Vec<&str> = key.split('.').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(CtlError::BadRequest(format!(
            "invalid config key '{key}'"
        )));
    }
    if parts.len() == 1 {
        root.remove(parts[0]);
        return Ok(());
    }
    let Some(mut cur) = root.get_mut(parts[0]) else {
        return Ok(());
    };
    for seg in &parts[1..parts.len() - 1] {
        let Some(next) = cur.as_object_mut().and_then(|m| m.get_mut(*seg))
        else {
            return Ok(());
        };
        cur = next;
    }
    if let Some(map) = cur.as_object_mut() {
        map.remove(parts[parts.len() - 1]);
    }
    Ok(())
}

async fn set_distro_package_config(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<SetPackageConfigRequest>,
) -> Result<Json<DistroPackageDetailResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    validate_package_name(&name)?;
    let mut rec = load_package_record(&state, &name).await?;
    for (k, v) in req.values {
        set_dotted_config_value(&mut rec.config, &k, v)?;
    }
    for k in &req.unset {
        unset_dotted_config_value(&mut rec.config, k)?;
    }
    save_package_record(&state, &rec).await?;
    get_distro_package_detail(State(state), Extension(peer), AxumPath(name))
        .await
}

async fn get_distro_plan(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Query(query): Query<DistroPlanQuery>,
) -> Result<Json<DistroPlanResponse>, CtlError> {
    let _caller = authenticate_caller(&state, &peer).await?;
    let (release_opt, merged, _, mut warnings) =
        load_active_catalog(&state).await?;
    let release = release_opt.ok_or_else(|| {
        CtlError::BadRequest(
            "no verified Cluster Distribution index cached yet; run \
             `clu sudo clu update`"
                .into(),
        )
    })?;
    let mode = if query.include_os {
        SolveMode::UpgradeIncludeOs
    } else {
        SolveMode::UpgradeAll
    };
    let phased = if query.force_phased {
        PhasedPolicy::ForceOptIn
    } else {
        PhasedPolicy::Enforce
    };
    let request = PlanRequest {
        release: &release,
        packages: &merged,
        mode: &mode,
        phased,
        just_finished: None,
    };
    let planned = plan_for_fleet(&state, &request).await?;
    warnings.extend(planned.warning);

    Ok(Json(DistroPlanResponse {
        release: Some(release),
        plan: planned.plan,
        warnings,
    }))
}

async fn start_distro_upgrade(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    Json(req): Json<DistroUpgradeRequest>,
) -> Result<Json<ucloud_api::DistroTransaction>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    let mode = if req.include_os {
        SolveMode::UpgradeIncludeOs
    } else {
        SolveMode::UpgradeAll
    };
    let tx = create_distro_transaction(
        &state,
        &caller.username,
        mode,
        req.include_os,
        req.force_phased,
        req.drain_nodes,
    )
    .await?;
    Ok(Json(tx))
}

async fn install_distro_package(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<ucloud_api::DistroTransaction>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    validate_package_name(&name)?;
    let tx = create_distro_transaction(
        &state,
        &caller.username,
        SolveMode::InstallPackage(name),
        false,
        true,
        None,
    )
    .await?;
    Ok(Json(tx))
}

async fn remove_distro_package(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<ucloud_api::DistroTransaction>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    validate_package_name(&name)?;
    let tx = create_distro_transaction(
        &state,
        &caller.username,
        SolveMode::RemovePackage(name),
        false,
        true,
        None,
    )
    .await?;
    Ok(Json(tx))
}

/// `POST /v1/distro/artifacts/{sha256}` — air-gapped artifact pre-seeding by an
/// elevated `OrgAdmin` (`clu update --from DIR`). Verifies the digest matches a
/// verified artifact referenced by the active catalog or transaction before
/// storing it in `state.distro_cache_dir()`.
async fn upload_distro_artifact(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(sha256): AxumPath<String>,
    body: Bytes,
) -> Result<Json<DistroArtifactUploadResponse>, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    authorize(&caller, &Action::UpgradeCluster)?;
    if !is_valid_sha256_hex(&sha256) {
        return Err(CtlError::BadRequest(
            "invalid artifact sha256 (expected 64 lowercase hex chars)".into(),
        ));
    }
    let Some(art) = find_known_artifact_by_sha256(&state, &sha256).await?
    else {
        return Err(CtlError::NotFound(format!(
            "artifact `{sha256}` is not referenced by any verified distro \
             catalog or active transaction"
        )));
    };
    verify_artifact_bytes(&body, &art).map_err(CtlError::BadRequest)?;
    let dest = state.distro_cache_dir().join(format!("{sha256}.bin"));
    let size = u64::try_from(body.len()).unwrap_or(0);
    let write_bytes = body.to_vec();
    tokio::task::spawn_blocking(move || {
        write_cache_atomic(&dest, &write_bytes)
    })
    .await
    .map_err(|e| CtlError::Internal(format!("cache write join: {e}")))?
    .map_err(|e| {
        CtlError::Internal(format!("caching uploaded artifact: {e}"))
    })?;
    info!(
        sha256 = %sha256,
        size,
        by = %caller.username,
        "cached air-gapped Cluster Distribution artifact"
    );
    Ok(Json(DistroArtifactUploadResponse { sha256, size }))
}

/// `GET /v1/distro/artifacts/{sha256}` — serves a SHA-256-verified cached
/// artifact over mTLS to cluster nodes (pull-through proxy).
async fn download_distro_artifact(
    State(state): State<AppState>,
    Extension(peer): Extension<PeerClientCert>,
    AxumPath(sha256): AxumPath<String>,
) -> Result<Response, CtlError> {
    let caller = authenticate_caller(&state, &peer).await?;
    if caller.role != Role::Node && caller.role < Role::OrgAdmin {
        return Err(CtlError::Forbidden(
            "only cluster nodes or org-admin may download cached distro \
             artifacts"
                .into(),
        ));
    }
    if !is_valid_sha256_hex(&sha256) {
        return Err(CtlError::BadRequest(
            "invalid artifact sha256 (expected 64 lowercase hex chars)".into(),
        ));
    }
    let path = state.distro_cache_dir().join(format!("{sha256}.bin"));
    let bytes = if let Ok(existing) = tokio::fs::read(&path).await {
        existing
    } else if let Some(art) =
        find_known_artifact_by_sha256(&state, &sha256).await?
    {
        ensure_cached_artifact(&state, &art, false).await?
    } else {
        return Err(CtlError::NotFound(format!(
            "cached distro artifact `{sha256}`"
        )));
    };
    let actual = hex::encode(digest(&SHA256, &bytes).as_ref());
    if actual != sha256 {
        return Err(CtlError::Internal(format!(
            "cached artifact `{sha256}` failed SHA-256 integrity verification"
        )));
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(bytes))
        .map_err(|e| CtlError::Internal(e.to_string()))
}

async fn find_known_artifact_by_sha256(
    state: &AppState,
    sha256: &str,
) -> Result<Option<ArtifactRef>, CtlError> {
    if let Some(tx) = get_json::<ucloud_api::DistroTransaction>(
        state.store(),
        crate::distro_tx::ACTIVE_DISTRO_TX_KEY,
    )
    .await?
    {
        for phase in &tx.phases {
            if let Some(art) =
                phase.artifacts.values().find(|a| a.sha256 == sha256)
            {
                return Ok(Some(art.clone()));
            }
        }
    }
    let (_, merged, _, _) = load_active_catalog(state).await?;
    for entry in merged.values() {
        for rel in &entry.spec.catalog {
            if let Some(art) =
                rel.artifacts.values().find(|a| a.sha256 == sha256)
            {
                return Ok(Some(art.clone()));
            }
        }
    }
    Ok(None)
}

fn validate_package_name(name: &str) -> Result<(), CtlError> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || name.contains("..")
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'
        })
    {
        return Err(CtlError::BadRequest(format!(
            "invalid package name '{name}'"
        )));
    }
    Ok(())
}

fn validate_source_name(name: &str) -> Result<(), CtlError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CtlError::BadRequest(
            "source name must be 1..=64 ASCII alphanumeric, '-', or '_' chars"
                .into(),
        ));
    }
    Ok(())
}

/// Returns `true` when `s` is 64 lowercase hex characters.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn write_cache_atomic(dest: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
        let _ = std::fs::set_permissions(
            parent,
            std::fs::Permissions::from_mode(0o700),
        );
    }
    let tmp = dest.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ubuntu_lts_versions_including_26_04_resolute() {
        assert_eq!(
            extract_ubuntu_version("Ubuntu 24.04.2 LTS").as_deref(),
            Some("24.04.2")
        );
        assert_eq!(
            extract_ubuntu_version("Ubuntu 26.04 LTS").as_deref(),
            Some("26.04")
        );
        assert_eq!(
            extract_ubuntu_version("Ubuntu 26.04.1 LTS").as_deref(),
            Some("26.04.1")
        );
        assert_eq!(
            extract_ubuntu_version(
                "Ubuntu Resolute Raccoon (development branch)"
            )
            .as_deref(),
            Some("26.04")
        );
        assert_eq!(extract_ubuntu_version("Debian GNU/Linux 12"), None);
        assert_eq!(
            normalize_k3s_version("k3s version v1.37.4+k3s1 (75430119)"),
            "v1.37.4+k3s1"
        );
        assert_eq!(normalize_k3s_version("v1.37.4+k3s1"), "v1.37.4+k3s1");
    }
}
