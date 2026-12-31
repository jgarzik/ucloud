//! Host-side Cluster Distribution package drivers (`OsApt`, `HostDeb`,
//! `HostBinary`, `NodeReboot`) executed by `clud` on heartbeat directives.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use ucloud_api::{
    build_mtls_client_with_timeout, build_public_https_client,
    HeartbeatDistroDirective, ReportDistroPhaseResultRequest,
};
use ucloud_core::NodeRole;
use ucloud_distro::{ArtifactRef, OsPackageSpec, PackageDriver};
use ucloud_manifest::GlobalManifest;

use crate::daemon::NodeStateFile;
use crate::os::{deb_arch, run_cmd, write_file_mode, OsDriver};
use crate::upgrade::{
    apply_etcd_upgrade, apply_k3s_upgrade, apply_ucloud_node_deb_upgrade,
    restore_ucloud_binaries_from_backup, PendingCludUpgrade,
    UpgradeApplyOutcome, UpgradeFailure, BACKUP_DIR_NAME,
    PENDING_UPGRADE_FILE,
};

const PENDING_REBOOT_FILE: &str = "distro-reboot-pending.json";

/// Persisted across a coordinated `NodeReboot` phase so `clud` verifies
/// `boot_id` changed after reboot and commits the phase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDistroReboot {
    pub phase_token: String,
    pub pre_reboot_boot_id: Option<String>,
}

/// Posts a host distro phase result to Cluster 0 with HA failover.
pub async fn post_distro_phase_result(
    client: &reqwest::Client,
    primary_ep: &str,
    manifest: &GlobalManifest,
    node_id: &ucloud_core::NodeId,
    req: &ReportDistroPhaseResultRequest,
) -> bool {
    let mut endpoints = vec![primary_ep.trim_end_matches('/').to_string()];
    for ep in &manifest.bootstrap_cache.cluster0_endpoints {
        let clean = ep.trim_end_matches('/').to_string();
        if !endpoints.contains(&clean) {
            endpoints.push(clean);
        }
    }
    for ep in endpoints {
        let url = format!("{ep}/v1/nodes/{node_id}/distro/result");
        match client.post(&url).json(req).send().await {
            Ok(r) if r.status().is_success() => return true,
            Ok(r) => {
                warn!(
                    url = %url,
                    status = %r.status(),
                    "Cluster 0 rejected distro phase result report"
                );
            }
            Err(err) => {
                warn!(
                    url = %url,
                    error = %err,
                    "failed posting distro phase result report"
                );
            }
        }
    }
    false
}

/// Flushes any pending post-reboot commit marker once `boot_id` has advanced
/// and k3s is active.
pub async fn flush_pending_distro_reboot(
    driver: &dyn OsDriver,
    client: &reqwest::Client,
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &NodeStateFile,
) -> Option<String> {
    let path = state_dir.join(PENDING_REBOOT_FILE);
    let raw = std::fs::read_to_string(&path).ok()?;
    let pending: PendingDistroReboot = serde_json::from_str(&raw).ok()?;
    let cur_boot_id = driver.read_boot_id();
    if cur_boot_id.is_some() && cur_boot_id == pending.pre_reboot_boot_id {
        return None;
    }
    if !driver.is_k3s_active(state.role) {
        return None;
    }
    let (reboot_required, _) = driver.detect_reboot_required();
    let req = ReportDistroPhaseResultRequest {
        phase_token: pending.phase_token.clone(),
        succeeded: true,
        rolled_back: false,
        error: None,
        applied_versions: BTreeMap::new(),
        reboot_required,
    };
    if post_distro_phase_result(client, ep, manifest, &state.node_id, &req)
        .await
    {
        let _ = std::fs::remove_file(&path);
    }
    Some(pending.phase_token)
}

/// Executes a typed host package phase received in a heartbeat response.
pub async fn apply_distro_directive(
    driver: &dyn OsDriver,
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &NodeStateFile,
    directive: &HeartbeatDistroDirective,
) -> std::result::Result<UpgradeApplyOutcome, UpgradeFailure> {
    let backup_dir = state_dir.join(BACKUP_DIR_NAME);
    if let Err(err) = std::fs::create_dir_all(&backup_dir) {
        return Err(UpgradeFailure {
            message: format!("creating backup dir: {err}"),
            rolled_back: false,
        });
    }

    let arch = deb_arch();
    let mut applied_versions = BTreeMap::new();

    match directive.driver {
        PackageDriver::OsApt => apply_os_apt_directive(
            directive,
            &backup_dir,
            &mut applied_versions,
        ),
        PackageDriver::HostDeb => {
            apply_host_deb_directive(
                ep,
                manifest,
                state_dir,
                state,
                directive,
                &backup_dir,
                arch,
                &mut applied_versions,
            )
            .await
        }
        PackageDriver::HostBinary => {
            apply_host_binary_directive(
                driver,
                ep,
                manifest,
                state_dir,
                state,
                directive,
                &backup_dir,
                arch,
                &mut applied_versions,
            )
            .await
        }
        PackageDriver::NodeReboot => {
            apply_node_reboot_directive(driver, state_dir, directive)
        }
        other => Err(UpgradeFailure {
            message: format!(
                "unsupported host package driver '{other:?}' for {}",
                directive.package
            ),
            rolled_back: false,
        }),
    }
}

fn apply_os_apt_directive(
    directive: &HeartbeatDistroDirective,
    backup_dir: &Path,
    applied_versions: &mut BTreeMap<String, String>,
) -> std::result::Result<UpgradeApplyOutcome, UpgradeFailure> {
    let os_spec =
        directive.os_spec.as_ref().ok_or_else(|| UpgradeFailure {
            message: "OsApt directive missing os_spec".into(),
            rolled_back: false,
        })?;
    apply_os_apt_phase(os_spec, directive.upgrade_os_packages).map_err(
        |e| UpgradeFailure {
            message: format!("OsApt phase failed: {e}"),
            rolled_back: false,
        },
    )?;
    if let Some(v) = &directive.target_version {
        applied_versions.insert(directive.package.clone(), v.clone());
    }
    let _ = std::fs::remove_dir_all(backup_dir);
    Ok(UpgradeApplyOutcome::Completed(std::mem::take(
        applied_versions,
    )))
}

#[allow(clippy::too_many_arguments)]
async fn apply_host_deb_directive(
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &NodeStateFile,
    directive: &HeartbeatDistroDirective,
    backup_dir: &Path,
    arch: &str,
    applied_versions: &mut BTreeMap<String, String>,
) -> std::result::Result<UpgradeApplyOutcome, UpgradeFailure> {
    let art = select_arch_artifact(directive, arch)?;
    let bytes = fetch_verified_distro_artifact(ep, manifest, state_dir, art)
        .await
        .map_err(|e| UpgradeFailure {
            message: format!("downloading {} .deb: {e}", directive.package),
            rolled_back: false,
        })?;
    apply_ucloud_node_deb_upgrade(
        &directive.phase_token,
        &bytes,
        backup_dir,
        manifest,
        state,
    )
    .await?;
    if let Some(v) = &directive.target_version {
        applied_versions.insert(directive.package.clone(), v.clone());
    }
    let pending = PendingCludUpgrade {
        plan_id: directive.phase_token.clone(),
        applied_versions: std::mem::take(applied_versions),
        consecutive_hb_failures: 0,
        is_controller: state.role == NodeRole::Controller,
        is_distro_tx: true,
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

#[allow(clippy::too_many_arguments)]
async fn apply_host_binary_directive(
    driver: &dyn OsDriver,
    ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    state: &NodeStateFile,
    directive: &HeartbeatDistroDirective,
    backup_dir: &Path,
    arch: &str,
    applied_versions: &mut BTreeMap<String, String>,
) -> std::result::Result<UpgradeApplyOutcome, UpgradeFailure> {
    if directive.package == "ucloud-etcd" && state.role != NodeRole::Controller
    {
        return Ok(UpgradeApplyOutcome::Completed(BTreeMap::new()));
    }
    let art = select_arch_artifact(directive, arch)?;
    let bytes = fetch_verified_distro_artifact(ep, manifest, state_dir, art)
        .await
        .map_err(|e| UpgradeFailure {
            message: format!("downloading {}: {e}", directive.package),
            rolled_back: false,
        })?;
    match directive.package.as_str() {
        "ucloud-etcd" => {
            apply_etcd_upgrade(&bytes, backup_dir, manifest, state).await?;
        }
        "k3s" => {
            apply_k3s_upgrade(driver, &bytes, backup_dir, state).await?;
        }
        other => {
            return Err(UpgradeFailure {
                message: format!("unsupported HostBinary package '{other}'"),
                rolled_back: false,
            });
        }
    }
    if let Some(v) = &directive.target_version {
        applied_versions.insert(directive.package.clone(), v.clone());
    }
    let _ = std::fs::remove_dir_all(backup_dir);
    Ok(UpgradeApplyOutcome::Completed(std::mem::take(
        applied_versions,
    )))
}

fn apply_node_reboot_directive(
    driver: &dyn OsDriver,
    state_dir: &Path,
    directive: &HeartbeatDistroDirective,
) -> std::result::Result<UpgradeApplyOutcome, UpgradeFailure> {
    let (reboot_needed, _) = driver.detect_reboot_required();
    if !reboot_needed {
        return Ok(UpgradeApplyOutcome::Completed(BTreeMap::new()));
    }
    let marker = PendingDistroReboot {
        phase_token: directive.phase_token.clone(),
        pre_reboot_boot_id: driver.read_boot_id(),
    };
    write_file_mode(
        &state_dir.join(PENDING_REBOOT_FILE),
        &serde_json::to_string_pretty(&marker).unwrap_or_default(),
        0o600,
    )
    .map_err(|e| UpgradeFailure {
        message: format!("writing distro-reboot-pending.json: {e}"),
        rolled_back: false,
    })?;
    info!(
        phase = %directive.phase_token,
        "triggering coordinated OS reboot for Cluster Distribution phase"
    );
    driver.trigger_reboot().map_err(|e| UpgradeFailure {
        message: format!("triggering reboot: {e}"),
        rolled_back: false,
    })?;
    Ok(UpgradeApplyOutcome::RestartCludForCommit)
}

fn apply_os_apt_phase(
    spec: &OsPackageSpec,
    upgrade_os_packages: bool,
) -> Result<()> {
    validate_host_os_release(spec)?;
    let _ = run_cmd("apt-mark", &["hold", "ucloud-node"]);
    run_apt_with_retry(&["update", "-qq"])?;
    if !spec.required_apt_packages.is_empty() {
        let mut args = vec![
            "install",
            "-y",
            "--no-install-recommends",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ];
        for pkg in &spec.required_apt_packages {
            args.push(pkg.as_str());
        }
        run_apt_with_retry(&args)?;
    }
    if upgrade_os_packages {
        run_apt_with_retry(&[
            "upgrade",
            "-y",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ])?;
    }
    for module in &spec.kernel_modules {
        let _ = run_cmd("modprobe", &[module.as_str()]);
    }
    Ok(())
}

fn validate_host_os_release(spec: &OsPackageSpec) -> Result<()> {
    let raw = std::fs::read_to_string("/etc/os-release")
        .context("reading /etc/os-release")?;
    let mut id = String::new();
    let mut codename = String::new();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_ascii_lowercase();
        } else if let Some(v) = line.strip_prefix("VERSION_CODENAME=") {
            codename = v.trim_matches('"').to_ascii_lowercase();
        }
    }
    if !spec.distro_id.is_empty() && id != spec.distro_id.to_ascii_lowercase()
    {
        bail!(
            "host OS ID '{id}' does not match required distro '{}'",
            spec.distro_id
        );
    }
    if !spec.codenames.is_empty()
        && !spec
            .codenames
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&codename))
    {
        bail!(
            "host OS codename '{codename}' not in supported codenames {:?}",
            spec.codenames
        );
    }
    Ok(())
}

fn run_apt_with_retry(args: &[&str]) -> Result<()> {
    let mut last_err = String::new();
    for _ in 0..8 {
        let out = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(args)
            .output()
            .with_context(|| format!("spawning apt-get {args:?}"))?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        if stderr.contains("lock") {
            last_err = stderr;
            std::thread::sleep(Duration::from_secs(3));
            continue;
        }
        bail!("apt-get {args:?} failed: {stderr}");
    }
    bail!("apt-get lock busy after retries: {last_err}")
}

fn select_arch_artifact<'a>(
    directive: &'a HeartbeatDistroDirective,
    arch: &str,
) -> std::result::Result<&'a ArtifactRef, UpgradeFailure> {
    directive
        .artifacts
        .get(arch)
        .or_else(|| directive.artifacts.get("noarch"))
        .ok_or_else(|| UpgradeFailure {
            message: format!(
                "package '{}' has no verified artifact for arch '{arch}'",
                directive.package
            ),
            rolled_back: false,
        })
}

/// Downloads a verified artifact preferring Cluster 0's mTLS pull-through
/// cache (`/v1/distro/artifacts/{sha256}`), falling back to canonical HTTPS
/// URLs if needed, and enforcing exact `size` + `sha256`.
async fn fetch_verified_distro_artifact(
    primary_ep: &str,
    manifest: &GlobalManifest,
    state_dir: &Path,
    art: &ArtifactRef,
) -> Result<Vec<u8>> {
    let cert_pem = std::fs::read_to_string(state_dir.join("node.crt"))
        .context("reading node.crt")?;
    let key_pem = std::fs::read_to_string(state_dir.join("node.key"))
        .context("reading node.key")?;
    let mtls = build_mtls_client_with_timeout(
        &manifest.ca_bundle_pem(),
        &cert_pem,
        &key_pem,
        Duration::from_secs(180),
    )
    .context("building mTLS artifact client")?;

    let mut endpoints = vec![primary_ep.trim_end_matches('/').to_string()];
    for ep in &manifest.bootstrap_cache.cluster0_endpoints {
        let clean = ep.trim_end_matches('/').to_string();
        if !endpoints.contains(&clean) {
            endpoints.push(clean);
        }
    }

    for ep in endpoints {
        let url = format!("{ep}/v1/distro/artifacts/{}", art.sha256);
        if let Ok(resp) = mtls.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(bytes) = resp.bytes().await {
                    let v = bytes.to_vec();
                    if verify_exact_artifact(&v, art).is_ok() {
                        return Ok(v);
                    }
                }
            }
        }
    }

    // Fallback: direct canonical/mirror URLs with strict SHA-256 + size check.
    let allow_http = art.urls.iter().any(|u| {
        u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost")
    });
    let public =
        build_public_https_client(!allow_http, Duration::from_secs(180))
            .context("building HTTPS fallback client")?;
    let mut last_err = String::from("no artifact URLs available");
    for url in &art.urls {
        match public.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let bytes = resp.bytes().await?.to_vec();
                verify_exact_artifact(&bytes, art)?;
                return Ok(bytes);
            }
            Ok(resp) => {
                last_err = format!("{url}: HTTP {}", resp.status());
            }
            Err(err) => {
                last_err = format!("{url}: {err}");
            }
        }
    }
    bail!(
        "failed downloading verified artifact {}: {last_err}",
        art.sha256
    )
}

fn verify_exact_artifact(bytes: &[u8], art: &ArtifactRef) -> Result<()> {
    if let Some(expected_size) = art.size {
        let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if actual_size != expected_size {
            bail!(
                "artifact size mismatch: expected {expected_size}, got \
                 {actual_size}"
            );
        }
    }
    let actual_sha = hex::encode(Sha256::digest(bytes));
    if actual_sha != art.sha256 {
        bail!(
            "artifact SHA-256 mismatch: expected {}, got {actual_sha}",
            art.sha256
        );
    }
    Ok(())
}
