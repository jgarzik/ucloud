//! Zero-SSH host-side upgrade applier and automatic rollback watchdog for
//! `ucloud-node` (`.deb`), `ucloud-etcd`, and `k3s`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use ucloud_api::{
    build_mtls_client_with_timeout, HeartbeatUpgradeDirective,
    ReportUpgradeResultRequest, UpgradeArchArtifact, UpgradeArtifactSource,
    UpgradeComponent, UpgradeTarget,
};
use ucloud_core::NodeRole;
use ucloud_manifest::GlobalManifest;

use crate::bootstrap::wait_for_ctl_health;
use crate::daemon::NodeStateFile;
use crate::os::{
    deb_arch, run_cmd, write_bytes_mode, write_file_mode, OsDriver,
};

pub(crate) const PENDING_UPGRADE_FILE: &str = "upgrade-pending.json";
const ROLLBACK_REPORT_FILE: &str = "upgrade-rollback-report.json";
pub(crate) const BACKUP_DIR_NAME: &str = "upgrade-backup";
const CURRENT_DEB_CACHE_FILE: &str = "ucloud-node.current.deb";
const PREV_DEB_BACKUP_FILE: &str = "ucloud-node.prev.deb";
const NEW_DEB_STAGED_FILE: &str = "ucloud-node.new.deb";
const MAX_POST_RESTART_HB_FAILURES: u32 = 5;

/// Persisted across `systemctl restart clud` so the newly started `clud`
/// binary either commits the upgrade on its first healthy heartbeat or rolls
/// back to the saved previous `.deb`/binary on repeated heartbeat failure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingCludUpgrade {
    pub plan_id: String,
    pub applied_versions: BTreeMap<String, String>,
    pub consecutive_hb_failures: u32,
    pub is_controller: bool,
    /// When `true`, commit/rollback reports route to
    /// `POST /v1/nodes/{node_id}/distro/result` instead of legacy
    /// `/upgrade/result`.
    #[serde(default)]
    pub is_distro_tx: bool,
}

/// Persisted when the post-restart watchdog rolls back `clud`, so the restored
/// previous `clud` binary reports the rollback to Cluster 0 on startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRollbackReport {
    pub plan_id: String,
    pub error: String,
    #[serde(default)]
    pub is_distro_tx: bool,
}

/// Outcome returned to the daemon loop after processing a heartbeat upgrade
/// directive.
#[derive(Debug, PartialEq, Eq)]
pub enum UpgradeApplyOutcome {
    /// All components completed without needing a `clud` self-restart.
    Completed(BTreeMap<String, String>),
    /// `ucloud-node.deb` was installed and smoke-tested; `clud` must restart
    /// itself so the new binary commits the upgrade on its next heartbeat.
    RestartCludForCommit,
}

#[derive(Debug)]
pub struct UpgradeFailure {
    pub message: String,
    pub rolled_back: bool,
}

pub fn load_pending_upgrade(state_dir: &Path) -> Option<PendingCludUpgrade> {
    let raw =
        std::fs::read_to_string(state_dir.join(PENDING_UPGRADE_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn load_rollback_report(
    state_dir: &Path,
) -> Option<PendingRollbackReport> {
    let raw =
        std::fs::read_to_string(state_dir.join(ROLLBACK_REPORT_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn clear_pending_upgrade(state_dir: &Path) {
    let backup_dir = state_dir.join(BACKUP_DIR_NAME);
    let staged_deb = backup_dir.join(NEW_DEB_STAGED_FILE);
    if staged_deb.is_file() {
        let _ = std::fs::rename(
            &staged_deb,
            state_dir.join(CURRENT_DEB_CACHE_FILE),
        );
    }
    let _ = std::fs::remove_file(state_dir.join(PENDING_UPGRADE_FILE));
    let _ = std::fs::remove_dir_all(&backup_dir);
}

pub fn clear_rollback_report(state_dir: &Path) {
    let _ = std::fs::remove_file(state_dir.join(ROLLBACK_REPORT_FILE));
}

/// Called by the daemon loop whenever `heartbeat_once` fails while a
/// post-restart `PendingCludUpgrade` is active. After
/// `MAX_POST_RESTART_HB_FAILURES` failures, restores `clud.prev` (and
/// `ucloud-ctl.prev` on controllers) and restarts `clud`.
pub fn record_pending_upgrade_hb_failure(
    state_dir: &Path,
    err_summary: &str,
) -> bool {
    let Some(mut pending) = load_pending_upgrade(state_dir) else {
        return false;
    };
    pending.consecutive_hb_failures += 1;
    let pending_path = state_dir.join(PENDING_UPGRADE_FILE);
    if pending.consecutive_hb_failures < MAX_POST_RESTART_HB_FAILURES {
        let _ = write_file_mode(
            &pending_path,
            &serde_json::to_string_pretty(&pending).unwrap_or_default(),
            0o600,
        );
        return false;
    }

    warn!(
        plan_id = %pending.plan_id,
        failures = pending.consecutive_hb_failures,
        "new clud binary failed heartbeat watchdog; rolling back to previous binary"
    );
    let backup_dir = state_dir.join(BACKUP_DIR_NAME);
    let _ = restore_ucloud_binaries_from_backup(
        &backup_dir,
        pending.is_controller,
    );
    let _ = std::fs::remove_file(&pending_path);
    let report = PendingRollbackReport {
        plan_id: pending.plan_id,
        error: format!(
            "post-restart clud heartbeat watchdog failed {} times ({err_summary}); \
             automatically rolled back",
            pending.consecutive_hb_failures
        ),
        is_distro_tx: pending.is_distro_tx,
    };
    let _ = write_file_mode(
        &state_dir.join(ROLLBACK_REPORT_FILE),
        &serde_json::to_string_pretty(&report).unwrap_or_default(),
        0o600,
    );
    let _ = run_cmd("systemctl", &["restart", "--no-block", "clud"]);
    true
}

/// Posts a node upgrade result to Cluster 0, falling back across manifest
/// controller endpoints if the primary endpoint is mid-restart.
pub async fn post_upgrade_result(
    client: &reqwest::Client,
    primary_ep: &str,
    manifest: &GlobalManifest,
    node_id: &ucloud_core::NodeId,
    req: &ReportUpgradeResultRequest,
) -> bool {
    let mut endpoints = vec![primary_ep.trim_end_matches('/').to_string()];
    for ep in &manifest.bootstrap_cache.cluster0_endpoints {
        let clean = ep.trim_end_matches('/').to_string();
        if !endpoints.contains(&clean) {
            endpoints.push(clean);
        }
    }
    for ep in endpoints {
        let url = format!("{ep}/v1/nodes/{node_id}/upgrade/result");
        match client.post(&url).json(req).send().await {
            Ok(r) if r.status().is_success() => return true,
            Ok(r)
                if r.status() == reqwest::StatusCode::NOT_FOUND
                    || r.status() == reqwest::StatusCode::CONFLICT =>
            {
                warn!(
                    url = %url,
                    status = %r.status(),
                    "upgrade result rejected as stale/absent; clearing local \
                     pending marker"
                );
                return true;
            }
            Ok(r) => {
                warn!(
                    url = %url,
                    status = %r.status(),
                    "Cluster 0 rejected upgrade result report"
                );
            }
            Err(err) => {
                warn!(
                    url = %url,
                    error = %err,
                    "failed posting upgrade result report"
                );
            }
        }
    }
    false
}

/// Executes all targets inside a `HeartbeatUpgradeDirective` in order
/// (`Etcd` -> `K3s` -> `UcloudNodeDeb`), verifying every SHA-256 digest and
/// rolling back cleanly on any health-check failure.
pub async fn execute_upgrade_directive(
    driver: &dyn OsDriver,
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &NodeStateFile,
    directive: &HeartbeatUpgradeDirective,
) -> std::result::Result<UpgradeApplyOutcome, UpgradeFailure> {
    let arch = deb_arch();
    let backup_dir = state_dir.join(BACKUP_DIR_NAME);
    if let Err(err) = std::fs::create_dir_all(&backup_dir) {
        return Err(UpgradeFailure {
            message: format!("creating backup dir: {err}"),
            rolled_back: false,
        });
    }

    let mut applied_versions = BTreeMap::new();
    let mut deb_target: Option<&UpgradeTarget> = None;

    for target in &directive.targets {
        match target.component {
            UpgradeComponent::UcloudNodeDeb => {
                deb_target = Some(target);
            }
            UpgradeComponent::Etcd => {
                if state.role != NodeRole::Controller {
                    continue;
                }
                let art = select_arch_artifact(target, arch)?;
                let bytes =
                    fetch_verified_artifact(ep, manifest, state_dir, art)
                        .await
                        .map_err(|e| UpgradeFailure {
                            message: format!(
                                "downloading etcd {}: {e}",
                                target.version
                            ),
                            rolled_back: false,
                        })?;
                apply_etcd_upgrade(&bytes, &backup_dir, manifest, state)
                    .await?;
                applied_versions
                    .insert("etcd".to_string(), target.version.clone());
            }
            UpgradeComponent::K3s => {
                let art = select_arch_artifact(target, arch)?;
                let bytes =
                    fetch_verified_artifact(ep, manifest, state_dir, art)
                        .await
                        .map_err(|e| UpgradeFailure {
                            message: format!(
                                "downloading k3s {}: {e}",
                                target.version
                            ),
                            rolled_back: false,
                        })?;
                apply_k3s_upgrade(driver, &bytes, &backup_dir, state).await?;
                applied_versions
                    .insert("k3s".to_string(), target.version.clone());
            }
        }
    }

    if let Some(target) = deb_target {
        return apply_legacy_deb_target(
            ep,
            manifest,
            state_dir,
            state,
            &directive.plan_id,
            target,
            arch,
            &backup_dir,
            applied_versions,
        )
        .await;
    }

    let _ = std::fs::remove_dir_all(&backup_dir);
    Ok(UpgradeApplyOutcome::Completed(applied_versions))
}

#[allow(clippy::too_many_arguments)]
async fn apply_legacy_deb_target(
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &NodeStateFile,
    plan_id: &str,
    target: &UpgradeTarget,
    arch: &str,
    backup_dir: &Path,
    mut applied_versions: BTreeMap<String, String>,
) -> std::result::Result<UpgradeApplyOutcome, UpgradeFailure> {
    let art = select_arch_artifact(target, arch)?;
    let bytes = fetch_verified_artifact(ep, manifest, state_dir, art)
        .await
        .map_err(|e| UpgradeFailure {
            message: format!(
                "downloading ucloud-node {}: {e}",
                target.version
            ),
            rolled_back: false,
        })?;
    apply_ucloud_node_deb_upgrade(
        plan_id, &bytes, backup_dir, manifest, state,
    )
    .await?;
    applied_versions.insert("ucloud-node".to_string(), target.version.clone());
    let pending = PendingCludUpgrade {
        plan_id: plan_id.to_string(),
        applied_versions,
        consecutive_hb_failures: 0,
        is_controller: state.role == NodeRole::Controller,
        is_distro_tx: false,
    };
    if let Err(err) = write_file_mode(
        &state_dir.join(PENDING_UPGRADE_FILE),
        &serde_json::to_string_pretty(&pending).unwrap_or_default(),
        0o600,
    ) {
        let _ = restore_ucloud_binaries_from_backup(
            backup_dir,
            state.role == NodeRole::Controller,
        );
        return Err(UpgradeFailure {
            message: format!("writing upgrade-pending.json: {err}"),
            rolled_back: true,
        });
    }
    Ok(UpgradeApplyOutcome::RestartCludForCommit)
}

fn select_arch_artifact<'a>(
    target: &'a UpgradeTarget,
    arch: &str,
) -> std::result::Result<&'a UpgradeArchArtifact, UpgradeFailure> {
    target.artifacts.get(arch).ok_or_else(|| UpgradeFailure {
        message: format!(
            "upgrade target `{}` ({}) has no artifact for architecture `{arch}`",
            target.component, target.version
        ),
        rolled_back: false,
    })
}

async fn fetch_verified_artifact(
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    art: &UpgradeArchArtifact,
) -> Result<Vec<u8>> {
    let bytes = match &art.source {
        UpgradeArtifactSource::Staged { artifact_id } => {
            download_staged_artifact(ep, manifest, state_dir, artifact_id)
                .await?
        }
        UpgradeArtifactSource::Url { url } => download_https_url(url)?,
    };
    verify_sha256_bytes(&bytes, &art.sha256)?;
    Ok(bytes)
}

async fn download_staged_artifact(
    primary_ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    artifact_id: &str,
) -> Result<Vec<u8>> {
    let cert_pem = std::fs::read_to_string(state_dir.join("node.crt"))?;
    let key_pem = std::fs::read_to_string(state_dir.join("node.key"))?;
    let client = build_mtls_client_with_timeout(
        &manifest.ca_bundle_pem(),
        &cert_pem,
        &key_pem,
        Duration::from_secs(300),
    )?;

    let mut endpoints = vec![primary_ep.trim_end_matches('/').to_string()];
    for ep in &manifest.bootstrap_cache.cluster0_endpoints {
        let clean = ep.trim_end_matches('/').to_string();
        if !endpoints.contains(&clean) {
            endpoints.push(clean);
        }
    }

    let mut last_err = String::new();
    for ep in endpoints {
        let url = format!("{ep}/v1/upgrades/artifacts/{artifact_id}");
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                return Ok(resp.bytes().await?.to_vec());
            }
            Ok(resp) => {
                last_err = format!("{url}: HTTP {}", resp.status());
            }
            Err(err) => {
                last_err = format!("{url}: {err}");
            }
        }
    }
    bail!("could not download staged artifact `{artifact_id}`: {last_err}")
}

fn download_https_url(url: &str) -> Result<Vec<u8>> {
    if !url.starts_with("https://") {
        bail!("refusing non-HTTPS upgrade URL: {url}");
    }
    let tmp = std::env::temp_dir()
        .join(format!("ucloud-upg-dl-{}.tmp", std::process::id()));
    let tmp_s = tmp.to_string_lossy().to_string();
    let res =
        run_cmd("curl", &["-fsSL", "--max-time", "300", url, "-o", &tmp_s]);
    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    let bytes = std::fs::read(&tmp)
        .with_context(|| format!("reading downloaded file {}", tmp.display()));
    let _ = std::fs::remove_file(&tmp);
    bytes
}

pub fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> Result<()> {
    let actual = hex::encode(Sha256::digest(bytes));
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual != expected {
        bail!("SHA-256 mismatch: expected {expected}, got {actual}");
    }
    Ok(())
}

pub(crate) async fn apply_ucloud_node_deb_upgrade(
    plan_id: &str,
    deb_bytes: &[u8],
    backup_dir: &Path,
    manifest: &GlobalManifest,
    state: &NodeStateFile,
) -> std::result::Result<(), UpgradeFailure> {
    if !deb_bytes.starts_with(b"!<arch>\n") {
        return Err(UpgradeFailure {
            message: "artifact is not a valid Debian .deb archive".into(),
            rolled_back: false,
        });
    }

    backup_ucloud_binaries(backup_dir).map_err(|e| UpgradeFailure {
        message: format!("backing up existing binaries: {e}"),
        rolled_back: false,
    })?;

    let deb_path =
        std::env::temp_dir().join(format!("ucloud-node-{plan_id}.deb"));
    if let Err(err) = write_bytes_mode(&deb_path, deb_bytes, 0o644) {
        return Err(UpgradeFailure {
            message: format!("staging .deb file: {err}"),
            rolled_back: false,
        });
    }

    let install_res = install_deb_with_lock_retry(&deb_path);
    if install_res.is_ok() {
        // Retain staged .deb until commit so future rollbacks restore dpkg DB.
        let _ = write_bytes_mode(
            &backup_dir.join(NEW_DEB_STAGED_FILE),
            deb_bytes,
            0o600,
        );
    }
    let _ = std::fs::remove_file(&deb_path);
    if let Err(err) = install_res {
        let _ = restore_ucloud_binaries_from_backup(
            backup_dir,
            state.role == NodeRole::Controller,
        );
        return Err(UpgradeFailure {
            message: format!("dpkg -i ucloud-node failed: {err}"),
            rolled_back: true,
        });
    }
    let _ = run_cmd("apt-mark", &["hold", "ucloud-node"]);

    if let Err(err) = smoke_test_installed_ucloud(state.role) {
        warn!(error = %err, "new ucloud-node binary failed smoke check; rolling back");
        let _ = restore_ucloud_binaries_from_backup(
            backup_dir,
            state.role == NodeRole::Controller,
        );
        return Err(UpgradeFailure {
            message: format!(
                "new ucloud-node binary failed pre-restart smoke check ({err}); \
                 rolled back"
            ),
            rolled_back: true,
        });
    }

    if state.role == NodeRole::Controller {
        info!("restarting ucloud-ctl and verifying local /v1/health");
        let restart_ok =
            run_cmd("systemctl", &["restart", "ucloud-ctl"]).is_ok();
        let healthy = restart_ok
            && wait_for_ctl_health(
                manifest,
                state.wireguard_ip,
                state.api_port,
            )
            .await
            .is_ok();
        if !healthy {
            warn!("upgraded ucloud-ctl failed /v1/health; rolling back");
            let _ = restore_ucloud_binaries_from_backup(backup_dir, true);
            let _ = wait_for_ctl_health(
                manifest,
                state.wireguard_ip,
                state.api_port,
            )
            .await;
            return Err(UpgradeFailure {
                message: "upgraded ucloud-ctl failed /v1/health check; \
                          automatically rolled back"
                    .into(),
                rolled_back: true,
            });
        }
    }
    // Host-level k3s reservations reconciliation runs on startup of the newly
    // installed `clud` binary (before upgrade commit) so N-1 -> N upgrades
    // always apply the new release's drop-in config.
    Ok(())
}

fn backup_ucloud_binaries(backup_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(backup_dir)?;
    let prev_deb_dst = backup_dir.join(PREV_DEB_BACKUP_FILE);
    let _ = std::fs::remove_file(&prev_deb_dst);
    if let Some(state_dir) = backup_dir.parent() {
        let cur_deb = state_dir.join(CURRENT_DEB_CACHE_FILE);
        if cur_deb.is_file() && cached_deb_matches_installed_version(&cur_deb)
        {
            let _ = std::fs::copy(&cur_deb, &prev_deb_dst);
        }
    }
    for name in ["clud", "ucloud-ctl"] {
        let src = resolve_existing_bin(name);
        if let Some(p) = src {
            std::fs::copy(&p, backup_dir.join(format!("{name}.prev")))
                .with_context(|| format!("backing up {}", p.display()))?;
        }
    }
    Ok(())
}

fn cached_deb_matches_installed_version(deb_path: &Path) -> bool {
    let Ok(installed_out) = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "ucloud-node"])
        .output()
    else {
        return false;
    };
    if !installed_out.status.success() {
        return false;
    }
    let installed_ver = String::from_utf8_lossy(&installed_out.stdout)
        .trim()
        .to_string();
    if installed_ver.is_empty() {
        return false;
    }
    let Ok(deb_out) = Command::new("dpkg-deb")
        .args(["-f", &deb_path.to_string_lossy(), "Version"])
        .output()
    else {
        return false;
    };
    if !deb_out.status.success() {
        return false;
    }
    let deb_ver = String::from_utf8_lossy(&deb_out.stdout).trim().to_string();
    !deb_ver.is_empty() && deb_ver == installed_ver
}

fn resolve_existing_bin(name: &str) -> Option<PathBuf> {
    for base in ["/usr/bin", "/usr/local/bin"] {
        let p = PathBuf::from(base).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

pub(crate) fn restore_ucloud_binaries_from_backup(
    backup_dir: &Path,
    restart_ctl: bool,
) -> Result<()> {
    // Prefer restoring the cached previous .deb via dpkg so the dpkg package
    // database stays 100% consistent with the running binaries.
    let prev_deb = backup_dir.join(PREV_DEB_BACKUP_FILE);
    let mut restored_via_dpkg = false;
    if prev_deb.is_file() {
        match install_deb_with_lock_retry(&prev_deb) {
            Ok(()) => {
                let _ = run_cmd("apt-mark", &["hold", "ucloud-node"]);
                restored_via_dpkg = true;
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "dpkg rollback with cached previous .deb failed; falling \
                     back to raw binary restore"
                );
            }
        }
    }
    if !restored_via_dpkg {
        for name in ["clud", "ucloud-ctl"] {
            let prev = backup_dir.join(format!("{name}.prev"));
            if !prev.is_file() {
                continue;
            }
            let bytes = std::fs::read(&prev)?;
            let usr_bin = PathBuf::from("/usr/bin").join(name);
            let local_bin = PathBuf::from("/usr/local/bin").join(name);
            if usr_bin.exists() {
                write_bytes_mode(&usr_bin, &bytes, 0o755)?;
            }
            if local_bin.exists()
                && !std::fs::symlink_metadata(&local_bin)
                    .is_ok_and(|m| m.file_type().is_symlink())
            {
                write_bytes_mode(&local_bin, &bytes, 0o755)?;
            }
        }
    }
    if restart_ctl {
        let _ = run_cmd("systemctl", &["restart", "ucloud-ctl"]);
    }
    Ok(())
}

fn install_deb_with_lock_retry(deb_path: &Path) -> Result<()> {
    let deb_s = deb_path.to_string_lossy().to_string();
    let mut last_err = String::new();
    for _ in 0..10 {
        let out = Command::new("dpkg")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["--force-confdef", "--force-confold", "-i", &deb_s])
            .output()
            .context("spawning dpkg -i")?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        if stderr.contains("lock") {
            last_err = stderr;
            std::thread::sleep(Duration::from_secs(3));
            continue;
        }
        bail!("{stderr}");
    }
    bail!("timed out waiting for dpkg lock: {last_err}")
}

fn smoke_test_installed_ucloud(role: NodeRole) -> Result<()> {
    run_cmd("/usr/local/bin/clud", &["--version"])?;
    run_cmd("/usr/local/bin/clud", &["capabilities"])?;
    if role == NodeRole::Controller {
        run_cmd("/usr/local/bin/ucloud-ctl", &["--version"])?;
    }
    Ok(())
}

struct FileBackup {
    path: PathBuf,
    original: Option<Vec<u8>>,
}

impl FileBackup {
    fn capture(path: &Path) -> Self {
        let original = std::fs::read(path).ok();
        Self {
            path: path.to_path_buf(),
            original,
        }
    }

    fn restore(&self) {
        match &self.original {
            Some(bytes) => {
                if let Err(err) = write_bytes_mode(&self.path, bytes, 0o644) {
                    warn!(
                        path = %self.path.display(),
                        error = %err,
                        "failed to restore config file during rollback"
                    );
                }
            }
            None => {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

fn extract_and_verify_etcd_tarball(
    tgz_bytes: &[u8],
    work: &Path,
) -> std::result::Result<(PathBuf, PathBuf), UpgradeFailure> {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work).map_err(|err| UpgradeFailure {
        message: format!("creating etcd stage dir: {err}"),
        rolled_back: false,
    })?;
    let tgz_path = work.join("etcd.tgz");
    write_bytes_mode(&tgz_path, tgz_bytes, 0o644).map_err(|err| {
        UpgradeFailure {
            message: format!("writing etcd tarball: {err}"),
            rolled_back: false,
        }
    })?;
    if let Err(err) = run_cmd(
        "tar",
        &[
            "-xzf",
            &tgz_path.to_string_lossy(),
            "-C",
            &work.to_string_lossy(),
        ],
    ) {
        let _ = std::fs::remove_dir_all(work);
        return Err(UpgradeFailure {
            message: format!("extracting etcd tarball: {err}"),
            rolled_back: false,
        });
    }
    let pair = find_extracted_etcd_bins(work).map_err(|err| {
        let _ = std::fs::remove_dir_all(work);
        UpgradeFailure {
            message: err.to_string(),
            rolled_back: false,
        }
    })?;
    if let Err(err) = run_cmd(&pair.0.to_string_lossy(), &["--version"]) {
        let _ = std::fs::remove_dir_all(work);
        return Err(UpgradeFailure {
            message: format!("new etcd failed --version smoke check: {err}"),
            rolled_back: false,
        });
    }
    Ok(pair)
}

pub(crate) async fn apply_etcd_upgrade(
    tgz_bytes: &[u8],
    backup_dir: &Path,
    manifest: &GlobalManifest,
    state: &NodeStateFile,
) -> std::result::Result<(), UpgradeFailure> {
    let work = backup_dir.join("etcd-stage");
    let (new_etcd, new_etcdctl) =
        extract_and_verify_etcd_tarball(tgz_bytes, &work)?;

    // Backup current etcd/etcdctl binaries.
    let _ = std::fs::copy("/usr/local/bin/etcd", backup_dir.join("etcd.prev"));
    let _ = std::fs::copy(
        "/usr/local/bin/etcdctl",
        backup_dir.join("etcdctl.prev"),
    );

    let swap_ok = std::fs::read(&new_etcd)
        .and_then(|b| {
            write_bytes_mode(Path::new("/usr/local/bin/etcd"), &b, 0o755)
                .map_err(std::io::Error::other)
        })
        .and_then(|()| std::fs::read(&new_etcdctl))
        .and_then(|b| {
            write_bytes_mode(Path::new("/usr/local/bin/etcdctl"), &b, 0o755)
                .map_err(std::io::Error::other)
        });
    let _ = std::fs::remove_dir_all(&work);
    if let Err(err) = swap_ok {
        restore_binary_pair(
            backup_dir,
            "etcd",
            "/usr/local/bin/etcd",
            Some(("etcdctl", "/usr/local/bin/etcdctl")),
        );
        let _ = run_cmd("systemctl", &["restart", "ucloud-etcd"]);
        return Err(UpgradeFailure {
            message: format!("installing new etcd binary: {err}"),
            rolled_back: true,
        });
    }

    let etcd_unit_path = Path::new("/etc/systemd/system/ucloud-etcd.service");
    let etcd_unit_backup = FileBackup::capture(etcd_unit_path);
    match crate::bootstrap::ensure_etcd_unit_tls13(etcd_unit_path) {
        Ok(true) => {
            if let Err(err) = run_cmd("systemctl", &["daemon-reload"]) {
                warn!(
                    error = %err,
                    "systemctl daemon-reload failed after updating ucloud-etcd.service"
                );
            }
        }
        Ok(false) => {}
        Err(err) => {
            warn!(
                error = %err,
                "failed to patch ucloud-etcd.service with TLS 1.3 minimum"
            );
        }
    }

    let restarted = run_cmd("systemctl", &["restart", "ucloud-etcd"]).is_ok();
    let healthy = restarted
        && wait_for_ctl_health(manifest, state.wireguard_ip, state.api_port)
            .await
            .is_ok();
    if !healthy {
        warn!("upgraded ucloud-etcd failed health verification; rolling back");
        restore_binary_pair(
            backup_dir,
            "etcd",
            "/usr/local/bin/etcd",
            Some(("etcdctl", "/usr/local/bin/etcdctl")),
        );
        etcd_unit_backup.restore();
        let _ = run_cmd("systemctl", &["daemon-reload"]);
        let _ = run_cmd("systemctl", &["restart", "ucloud-etcd"]);
        return Err(UpgradeFailure {
            message: "upgraded ucloud-etcd failed post-restart health check; \
                      automatically rolled back"
                .into(),
            rolled_back: true,
        });
    }
    Ok(())
}

fn find_extracted_etcd_bins(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_dir() {
            let e = p.join("etcd");
            let c = p.join("etcdctl");
            if e.is_file() && c.is_file() {
                return Ok((e, c));
            }
        }
    }
    bail!("etcd tarball did not contain expected etcd and etcdctl binaries")
}

pub(crate) async fn apply_k3s_upgrade(
    driver: &dyn OsDriver,
    k3s_bytes: &[u8],
    backup_dir: &Path,
    state: &NodeStateFile,
) -> std::result::Result<(), UpgradeFailure> {
    let staged = backup_dir.join("k3s.new");
    if let Err(err) = write_bytes_mode(&staged, k3s_bytes, 0o755) {
        return Err(UpgradeFailure {
            message: format!("staging k3s binary: {err}"),
            rolled_back: false,
        });
    }
    if let Err(err) = run_cmd(&staged.to_string_lossy(), &["--version"]) {
        let _ = std::fs::remove_file(&staged);
        return Err(UpgradeFailure {
            message: format!(
                "new k3s binary failed --version smoke check: {err}"
            ),
            rolled_back: false,
        });
    }

    let _ = std::fs::copy("/usr/local/bin/k3s", backup_dir.join("k3s.prev"));
    if let Err(err) =
        write_bytes_mode(Path::new("/usr/local/bin/k3s"), k3s_bytes, 0o755)
    {
        let _ = std::fs::remove_file(&staged);
        return Err(UpgradeFailure {
            message: format!("installing k3s binary: {err}"),
            rolled_back: false,
        });
    }
    let _ = std::fs::remove_file(&staged);
    let res_backup = FileBackup::capture(Path::new(
        crate::bootstrap::K3S_RESERVATIONS_DROPIN_PATH,
    ));
    let tls_backup = (state.role == NodeRole::Controller).then(|| {
        FileBackup::capture(Path::new(
            crate::bootstrap::K3S_SERVER_TLS_DROPIN_PATH,
        ))
    });
    if let Err(err) = crate::bootstrap::ensure_k3s_reservations_config() {
        warn!(error = %err, "failed to write k3s reservations drop-in");
    }
    if state.role == NodeRole::Controller {
        if let Err(err) = crate::bootstrap::ensure_k3s_server_tls_config() {
            warn!(error = %err, "failed to write k3s server TLS drop-in");
        }
    }

    let unit = match state.role {
        NodeRole::Controller => "k3s",
        NodeRole::Worker => "k3s-agent",
    };
    let restarted = run_cmd("systemctl", &["restart", unit]).is_ok();
    let mut healthy = false;
    if restarted {
        for _ in 0..30 {
            if driver.is_k3s_active(state.role)
                && (state.role == NodeRole::Worker
                    || run_cmd("k3s", &["kubectl", "get", "--raw", "/readyz"])
                        .is_ok())
            {
                healthy = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    if !healthy {
        warn!(unit, "upgraded k3s failed health check; rolling back");
        restore_binary_pair(backup_dir, "k3s", "/usr/local/bin/k3s", None);
        res_backup.restore();
        if let Some(b) = &tls_backup {
            b.restore();
        }
        let _ = run_cmd("systemctl", &["restart", unit]);
        return Err(UpgradeFailure {
            message: format!(
                "upgraded {unit} failed post-restart health check; \
                 automatically rolled back"
            ),
            rolled_back: true,
        });
    }
    Ok(())
}

fn restore_binary_pair(
    backup_dir: &Path,
    primary_name: &str,
    primary_dest: &str,
    secondary: Option<(&str, &str)>,
) {
    if let Ok(bytes) =
        std::fs::read(backup_dir.join(format!("{primary_name}.prev")))
    {
        let _ = write_bytes_mode(Path::new(primary_dest), &bytes, 0o755);
    }
    if let Some((sec_name, sec_dest)) = secondary {
        if let Ok(bytes) =
            std::fs::read(backup_dir.join(format!("{sec_name}.prev")))
        {
            let _ = write_bytes_mode(Path::new(sec_dest), &bytes, 0o755);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_sha256_accepts_match_and_rejects_tampering() {
        let data = b"!<arch>\nfake-deb";
        let digest = hex::encode(Sha256::digest(data));
        assert!(verify_sha256_bytes(data, &digest).is_ok());
        assert!(verify_sha256_bytes(data, &digest.to_uppercase()).is_ok());
        assert!(verify_sha256_bytes(
            data,
            "0000000000000000000000000000000000000000000000000000000000000000"
        )
        .is_err());
    }

    #[test]
    fn pending_upgrade_watchdog_counts_failures_before_rollback() {
        let tmp = std::env::temp_dir()
            .join(format!("clud-upg-wd-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let pending = PendingCludUpgrade {
            plan_id: "upg_test".into(),
            applied_versions: BTreeMap::new(),
            consecutive_hb_failures: 0,
            is_controller: false,
            is_distro_tx: false,
        };
        write_file_mode(
            &tmp.join(PENDING_UPGRADE_FILE),
            &serde_json::to_string_pretty(&pending).unwrap(),
            0o600,
        )
        .unwrap();

        for _ in 1..MAX_POST_RESTART_HB_FAILURES {
            assert!(!record_pending_upgrade_hb_failure(&tmp, "net err"));
            assert!(load_pending_upgrade(&tmp).is_some());
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn file_backup_restores_original_content_and_removes_newly_created_files()
    {
        let tmp = std::env::temp_dir()
            .join(format!("clud-file-backup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let existing = tmp.join("existing.service");
        std::fs::write(&existing, "old-content").unwrap();
        let b1 = FileBackup::capture(&existing);
        std::fs::write(&existing, "new-content").unwrap();
        b1.restore();
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "old-content");

        let created = tmp.join("new-dropin.yaml");
        let b2 = FileBackup::capture(&created);
        std::fs::write(&created, "added").unwrap();
        b2.restore();
        assert!(!created.exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
