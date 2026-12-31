//! Zero-SSH cluster upgrade CLI commands (`clu cluster upgrade`), built-in
//! pinned `k3s`/`etcd` SHA-256 catalog, and GitHub Release `.deb` resolver.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ucloud_api::{
    ClusterUpgradePlan, CreateUpgradePlanRequest,
    StageUpgradeArtifactResponse, UpgradeArchArtifact, UpgradeArtifactSource,
    UpgradeComponent, UpgradePlanState, UpgradeStatusResponse, UpgradeTarget,
};

use crate::client::CluClient;
use crate::context::load_active_context;
use crate::format::print_table;

/// Pinned official `k3s` releases `(version, sha256_amd64, sha256_arm64)`.
/// Includes each minor step from `v1.31` through `v1.37` so existing clusters
/// can step one Kubernetes minor version at a time with verified digests.
const PINNED_K3S_CATALOG: &[(&str, &str, &str)] = &[
    (
        "v1.37.4+k3s1",
        "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107",
        "01b36617b995c4f796072a711c52eb82631cb7340e0de07884b80ff6125118f0",
    ),
    (
        "v1.36.8+k3s1",
        "6f549a6b19f92a3626de9490ac63ae5286504e42de05aca58de85a7d95ac0ae8",
        "dff6dde891bb7f08b23b78380e000514688c02253843a3790e3ea917ddb1c233",
    ),
    (
        "v1.35.12+k3s1",
        "441bc6a6df0a6a6dae20a7519ac574b4c460676c5e910bdfe4e4218c74e33d24",
        "9897d9a2f17870384a4360368b9b73d1ab15b719d870c2c6d750ccba6267e333",
    ),
    (
        "v1.34.13+k3s1",
        "b9a7c47aab81db66d0253378ddea0d06f8a6dca4dace7a26db3f00fa2f0e3717",
        "bad32c0c798bce0e883216ed755bbfb3c6a9fbd9b9f1dee32a6be16d256ad033",
    ),
    (
        "v1.33.13+k3s2",
        "1572f0f23bd5a844bd405b71875877aacacc7ab79e279d3d73735654c37c7735",
        "cf6afb3944f9ecf120fa2837b542479018c08f9ea1d1d181d4a68445e7717a8d",
    ),
    (
        "v1.32.13+k3s1",
        "4aaf9825a92dc885856baab578f18e1881e8d381d42578bcbdabd5d7b7285865",
        "66b5f9991fe6973169b3eb6e2200022474bb7242d702ada825fa467991717d3a",
    ),
    (
        "v1.31.6+k3s1",
        "9f82f06b4cf318fcf4eeda3f4fedaa10c0cebc418b1a047e72b104f5ea7874c5",
        "1909a4904e5b426e2aac50ef1a72821a9a03e744ea896f26b7e415a490fdfac6",
    ),
];

/// Pinned official `etcd` releases `(version, sha256_amd64, sha256_arm64)`.
const PINNED_ETCD_CATALOG: &[(&str, &str, &str)] = &[
    (
        "v3.5.37",
        "0efac60d0d5546b1745a52856fd7d3317b1485a2b5f4abbed0f45a2d39cd8974",
        "36cb9db788a32623dcdd2695d2f69eed46ea308907e00d37fe057710bf841aa0",
    ),
    (
        "v3.5.17",
        "eff6ac621d41711085d0f38fab17d8fa3705f6326c3ff11301a1f5a71fc94edd",
        "7d717a62520bf39fa1115dfbb1df79479ff74b5eda0914f4132bfa60a48b9549",
    ),
];

#[derive(Debug, Deserialize)]
struct ReleaseManifest {
    version: String,
    artifacts: Vec<ReleaseArtifactEntry>,
}

#[derive(Debug, Deserialize)]
struct ReleaseArtifactEntry {
    package: String,
    filename: String,
    arch: String,
    sha256: String,
}

pub struct ClusterUpgradeOpts {
    pub org: Option<String>,
    pub endpoint: Option<String>,
    pub version: Option<String>,
    pub repo: Option<String>,
    pub debs: Vec<PathBuf>,
    pub k3s_version: Option<String>,
    pub k3s_sha256_amd64: Option<String>,
    pub k3s_sha256_arm64: Option<String>,
    pub etcd_version: Option<String>,
    pub etcd_sha256_amd64: Option<String>,
    pub etcd_sha256_arm64: Option<String>,
    pub drain: Option<bool>,
    pub no_wait: bool,
    pub skip_provenance: bool,
}

pub async fn cmd_cluster_upgrade(opts: ClusterUpgradeOpts) -> Result<()> {
    let ctx = load_active_context(opts.org.as_deref())?;
    let client = CluClient::connect(ctx, opts.endpoint).await?;

    let mut targets = Vec::new();
    if !opts.debs.is_empty() {
        targets.push(stage_local_deb_target(&client, &opts.debs).await?);
    } else if let Some(ver) = &opts.version {
        targets.push(resolve_github_release_deb_target(
            ver,
            opts.repo.as_deref(),
            opts.skip_provenance,
        )?);
    }

    if let Some(k3s_ver) = &opts.k3s_version {
        targets.push(build_k3s_upgrade_target(
            k3s_ver,
            opts.k3s_sha256_amd64.as_deref(),
            opts.k3s_sha256_arm64.as_deref(),
        )?);
    }

    if let Some(etcd_ver) = &opts.etcd_version {
        targets.push(build_etcd_upgrade_target(
            etcd_ver,
            opts.etcd_sha256_amd64.as_deref(),
            opts.etcd_sha256_arm64.as_deref(),
        )?);
    }

    if targets.is_empty() {
        bail!(
            "specify at least one upgrade target: `--version <vX.Y.Z>`, \
             `--deb <ucloud-node.deb>`, `--k3s-version <ver>`, or \
             `--etcd-version <ver>`"
        );
    }

    let plan: ClusterUpgradePlan = client
        .post_json(
            "/v1/upgrades/plan",
            &CreateUpgradePlanRequest {
                targets,
                drain_nodes: opts.drain,
            },
        )
        .await?;

    println!(
        "Started zero-SSH rolling upgrade plan `{}` ({} nodes, drain={}):",
        plan.plan_id,
        plan.nodes.len(),
        plan.drain_nodes
    );
    print_upgrade_plan(&plan);

    if opts.no_wait {
        println!("Monitor progress with `clu cluster upgrade status`.");
        return Ok(());
    }

    watch_upgrade_until_terminal(&client, &plan.plan_id).await
}

pub async fn cmd_cluster_upgrade_status(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: UpgradeStatusResponse =
        client.get_json("/v1/upgrades/status").await?;

    if let Some(active) = &resp.active_plan {
        println!("Active Upgrade Plan:");
        print_upgrade_plan(active);
    } else {
        println!("Active Upgrade Plan: none");
    }

    if let Some(last) = &resp.last_plan {
        println!("\nLast Completed/Aborted Plan:");
        print_upgrade_plan(last);
    }
    Ok(())
}

pub async fn cmd_cluster_upgrade_abort(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let plan: ClusterUpgradePlan =
        client.post_empty("/v1/upgrades/abort").await?;
    println!("Aborted upgrade plan `{}`.", plan.plan_id);
    Ok(())
}

pub async fn cmd_cluster_upgrade_retry(
    org: Option<&str>,
    endpoint: Option<String>,
    no_wait: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let plan: ClusterUpgradePlan =
        client.post_empty("/v1/upgrades/retry").await?;
    println!("Resumed upgrade plan `{}`:", plan.plan_id);
    print_upgrade_plan(&plan);
    if !no_wait {
        watch_upgrade_until_terminal(&client, &plan.plan_id).await?;
    }
    Ok(())
}

async fn watch_upgrade_until_terminal(
    client: &CluClient,
    plan_id: &str,
) -> Result<()> {
    let mut last_snapshot = String::new();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let Ok(st) = client
            .get_json::<UpgradeStatusResponse>("/v1/upgrades/status")
            .await
        else {
            // Brief transient disconnect while a controller restarts ucloud-ctl.
            continue;
        };

        if let Some(active) = st.active_plan.filter(|p| p.plan_id == plan_id) {
            let snap = summarize_phases(&active);
            if snap != last_snapshot {
                println!("  progress: {snap}");
                last_snapshot = snap;
            }
            if active.state == UpgradePlanState::Paused {
                println!(
                    "\nUpgrade plan `{plan_id}` PAUSED (circuit breaker):"
                );
                print_upgrade_plan(&active);
                bail!(
                    "upgrade paused: {}",
                    active
                        .pause_reason
                        .as_deref()
                        .unwrap_or("node upgrade failed")
                );
            }
            continue;
        }

        if let Some(last) = st.last_plan.filter(|p| p.plan_id == plan_id) {
            println!("\nUpgrade plan `{plan_id}` {}:", last.state);
            print_upgrade_plan(&last);
            if last.state == UpgradePlanState::Completed {
                return Ok(());
            }
            bail!("upgrade plan `{plan_id}` ended with state {}", last.state);
        }
    }
}

fn summarize_phases(plan: &ClusterUpgradePlan) -> String {
    plan.nodes
        .iter()
        .map(|n| format!("{}={}", n.hostname, n.phase))
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_upgrade_plan(plan: &ClusterUpgradePlan) {
    let targets_s = plan
        .targets
        .iter()
        .map(|t| format!("{}@{}", t.component, t.version))
        .collect::<Vec<_>>()
        .join(", ");
    println!("  Plan ID:  {}", plan.plan_id);
    println!("  State:    {}", plan.state);
    println!("  Targets:  {targets_s}");
    println!("  By:       {}", plan.created_by);
    if let Some(reason) = &plan.pause_reason {
        println!("  Reason:   {reason}");
    }
    let rows: Vec<Vec<String>> = plan
        .nodes
        .iter()
        .map(|n| {
            let role = match n.role {
                ucloud_core::NodeRole::Controller => "controller",
                ucloud_core::NodeRole::Worker => "worker",
            };
            let rb = if n.rolled_back { "yes" } else { "-" };
            let err = n.error.as_deref().unwrap_or("-");
            vec![
                n.hostname.clone(),
                role.to_string(),
                n.phase.to_string(),
                rb.to_string(),
                err.to_string(),
            ]
        })
        .collect();
    print_table(&["NODE", "ROLE", "PHASE", "ROLLED BACK", "NOTES"], &rows);
}

async fn stage_local_deb_target(
    client: &CluClient,
    deb_paths: &[PathBuf],
) -> Result<UpgradeTarget> {
    let mut artifacts = BTreeMap::new();
    let mut resolved_version: Option<String> = None;

    for path in deb_paths {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading {}", path.display()))?;
        if !bytes.starts_with(b"!<arch>\n") {
            bail!("{} is not a valid Debian .deb archive", path.display());
        }
        let (pkg, version, arch) = inspect_deb_metadata(path)?;
        if pkg != "ucloud-node" {
            bail!(
                "{} is Debian package `{pkg}`, expected `ucloud-node`",
                path.display()
            );
        }
        if let Some(prev) = &resolved_version {
            if prev != &version {
                bail!(
                    "mismatched ucloud-node versions across --deb inputs \
                     (`{prev}` vs `{version}`)"
                );
            }
        } else {
            resolved_version = Some(version.clone());
        }

        let local_sha = hex::encode(Sha256::digest(&bytes));
        println!(
            "Staging {} ({arch}, v{version}, sha256={}...) over mTLS...",
            path.display(),
            &local_sha[..12]
        );
        let staged: StageUpgradeArtifactResponse = client
            .post_bytes_all_controllers("/v1/upgrades/stage", &bytes)
            .await?;
        if staged.sha256 != local_sha {
            bail!(
                "controller reported SHA-256 {} for {}, expected {local_sha}",
                staged.sha256,
                path.display()
            );
        }
        artifacts.insert(
            arch,
            UpgradeArchArtifact {
                sha256: staged.sha256,
                source: UpgradeArtifactSource::Staged {
                    artifact_id: staged.artifact_id,
                },
            },
        );
    }

    Ok(UpgradeTarget {
        component: UpgradeComponent::UcloudNodeDeb,
        version: resolved_version.unwrap_or_else(|| "local".to_string()),
        artifacts,
    })
}

/// Inspects `(package, version, arch)` of a `.deb` via `dpkg-deb -f` when
/// available, falling back to parsing `<pkg>_<version>_<arch>.deb`.
pub fn inspect_deb_metadata(path: &Path) -> Result<(String, String, String)> {
    if let Ok(out) = Command::new("dpkg-deb")
        .args([
            "-f",
            &path.to_string_lossy(),
            "Package",
            "Version",
            "Architecture",
        ])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut pkg = None;
            let mut ver = None;
            let mut arch = None;
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("Package:") {
                    pkg = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("Version:") {
                    ver = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("Architecture:") {
                    arch = Some(v.trim().to_string());
                }
            }
            if let (Some(p), Some(v), Some(a)) = (pkg, ver, arch) {
                return Ok((p, v, a));
            }
        }
    }
    parse_deb_filename(path)
}

fn parse_deb_filename(path: &Path) -> Result<(String, String, String)> {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .context("invalid .deb filename")?;
    let parts: Vec<&str> = stem.split('_').collect();
    if parts.len() != 3 {
        bail!(
            "cannot determine Package/Version/Architecture from `{}`; \
             expected `<pkg>_<version>_<arch>.deb`",
            path.display()
        );
    }
    Ok((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
    ))
}

fn resolve_release_repo(explicit: Option<&str>) -> Result<String> {
    if let Some(r) = explicit {
        return Ok(r.trim().to_string());
    }
    if let Ok(r) = std::env::var("UCLOUD_RELEASE_REPO") {
        if !r.trim().is_empty() {
            return Ok(r.trim().to_string());
        }
    }
    if let Some(r) = option_env!("UCLOUD_RELEASE_REPO") {
        if !r.trim().is_empty() {
            return Ok(r.trim().to_string());
        }
    }
    bail!(
        "GitHub release repository not specified; pass `--repo <owner/repo>` \
         or set `UCLOUD_RELEASE_REPO`"
    )
}

fn resolve_github_release_deb_target(
    version: &str,
    repo_opt: Option<&str>,
    skip_provenance: bool,
) -> Result<UpgradeTarget> {
    let repo = resolve_release_repo(repo_opt)?;
    let tag = if version.starts_with('v') {
        version.to_string()
    } else {
        format!("v{version}")
    };
    let manifest_url = format!(
        "https://github.com/{repo}/releases/download/{tag}/release-manifest.json"
    );
    let raw = curl_fetch_text(&manifest_url)
        .with_context(|| format!("fetching {manifest_url}"))?;

    if !skip_provenance {
        verify_release_manifest_provenance(&repo, &raw)?;
    }

    parse_release_manifest_deb_target(&repo, &tag, &raw)
}

/// Parses and validates a GitHub Release `release-manifest.json` into a
/// multi-arch `ucloud-node` `.deb` `UpgradeTarget`.
pub fn parse_release_manifest_deb_target(
    repo: &str,
    tag: &str,
    raw: &str,
) -> Result<UpgradeTarget> {
    let manifest: ReleaseManifest =
        serde_json::from_str(raw).context("parsing release-manifest.json")?;
    let mut artifacts = BTreeMap::new();
    for entry in &manifest.artifacts {
        if entry.package != "ucloud-node" {
            continue;
        }
        let sha = entry.sha256.trim().to_ascii_lowercase();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(
                "invalid SHA-256 digest `{}` for `{}` in release `{tag}`",
                entry.sha256,
                entry.filename
            );
        }
        if entry.filename.is_empty()
            || entry.filename.contains('/')
            || entry.filename.contains('\\')
            || entry.filename.contains("..")
        {
            bail!(
                "unsafe artifact filename `{}` in release `{tag}`",
                entry.filename
            );
        }
        let url = format!(
            "https://github.com/{repo}/releases/download/{tag}/{}",
            entry.filename
        );
        artifacts.insert(
            entry.arch.clone(),
            UpgradeArchArtifact {
                sha256: sha,
                source: UpgradeArtifactSource::Url { url },
            },
        );
    }
    if artifacts.is_empty() {
        bail!("release `{tag}` manifest contains no `ucloud-node` artifacts");
    }
    Ok(UpgradeTarget {
        component: UpgradeComponent::UcloudNodeDeb,
        version: manifest.version,
        artifacts,
    })
}

fn verify_release_manifest_provenance(
    repo: &str,
    manifest_raw: &str,
) -> Result<()> {
    let has_gh = Command::new("gh")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_gh {
        bail!(
            "`gh` CLI not found for Keyless Sigstore OIDC provenance \
             verification; install GitHub CLI (`gh`) or pass \
             `--skip-provenance` to verify by SHA-256 only"
        );
    }
    let tmp = std::env::temp_dir()
        .join(format!("clu-rel-manifest-{}.json", std::process::id()));
    std::fs::write(&tmp, manifest_raw)?;
    let out = Command::new("gh")
        .args([
            "attestation",
            "verify",
            &tmp.to_string_lossy(),
            "--repo",
            repo,
        ])
        .output()
        .context("running `gh attestation verify`")?;
    let _ = std::fs::remove_file(&tmp);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "Keyless Sigstore OIDC provenance verification failed for \
             `{repo}`: {stderr}"
        );
    }
    println!("Verified Keyless Sigstore OIDC build provenance for `{repo}`.");
    Ok(())
}

fn curl_fetch_text(url: &str) -> Result<String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "60", url])
        .output()
        .with_context(|| format!("spawning curl for {url}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("curl {url} failed: {stderr}");
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn build_k3s_upgrade_target(
    version: &str,
    sha_amd64: Option<&str>,
    sha_arm64: Option<&str>,
) -> Result<UpgradeTarget> {
    let pinned = PINNED_K3S_CATALOG.iter().find(|(v, _, _)| *v == version);
    let amd64 = sha_amd64.or_else(|| pinned.map(|p| p.1));
    let arm64 = sha_arm64.or_else(|| pinned.map(|p| p.2));
    if amd64.is_none() && arm64.is_none() {
        bail!(
            "k3s `{version}` is not in the built-in pinned SHA-256 catalog; \
             supply `--k3s-sha256-amd64 <hex>` and/or `--k3s-sha256-arm64 <hex>`"
        );
    }
    let encoded_ver = version.replace('+', "%2B");
    let mut artifacts = BTreeMap::new();
    if let Some(s) = amd64 {
        artifacts.insert(
            "amd64".to_string(),
            UpgradeArchArtifact {
                sha256: s.trim().to_ascii_lowercase(),
                source: UpgradeArtifactSource::Url {
                    url: format!(
                        "https://github.com/k3s-io/k3s/releases/download/\
                         {encoded_ver}/k3s"
                    ),
                },
            },
        );
    }
    if let Some(s) = arm64 {
        artifacts.insert(
            "arm64".to_string(),
            UpgradeArchArtifact {
                sha256: s.trim().to_ascii_lowercase(),
                source: UpgradeArtifactSource::Url {
                    url: format!(
                        "https://github.com/k3s-io/k3s/releases/download/\
                         {encoded_ver}/k3s-arm64"
                    ),
                },
            },
        );
    }
    Ok(UpgradeTarget {
        component: UpgradeComponent::K3s,
        version: version.to_string(),
        artifacts,
    })
}

pub fn build_etcd_upgrade_target(
    version: &str,
    sha_amd64: Option<&str>,
    sha_arm64: Option<&str>,
) -> Result<UpgradeTarget> {
    let pinned = PINNED_ETCD_CATALOG.iter().find(|(v, _, _)| *v == version);
    let amd64 = sha_amd64.or_else(|| pinned.map(|p| p.1));
    let arm64 = sha_arm64.or_else(|| pinned.map(|p| p.2));
    if amd64.is_none() && arm64.is_none() {
        bail!(
            "etcd `{version}` is not in the built-in pinned SHA-256 catalog; \
             supply `--etcd-sha256-amd64 <hex>` and/or `--etcd-sha256-arm64 <hex>`"
        );
    }
    let mut artifacts = BTreeMap::new();
    if let Some(s) = amd64 {
        artifacts.insert(
            "amd64".to_string(),
            UpgradeArchArtifact {
                sha256: s.trim().to_ascii_lowercase(),
                source: UpgradeArtifactSource::Url {
                    url: format!(
                        "https://github.com/etcd-io/etcd/releases/download/\
                         {version}/etcd-{version}-linux-amd64.tar.gz"
                    ),
                },
            },
        );
    }
    if let Some(s) = arm64 {
        artifacts.insert(
            "arm64".to_string(),
            UpgradeArchArtifact {
                sha256: s.trim().to_ascii_lowercase(),
                source: UpgradeArtifactSource::Url {
                    url: format!(
                        "https://github.com/etcd-io/etcd/releases/download/\
                         {version}/etcd-{version}-linux-arm64.tar.gz"
                    ),
                },
            },
        );
    }
    Ok(UpgradeTarget {
        component: UpgradeComponent::Etcd,
        version: version.to_string(),
        artifacts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_catalog_resolves_tested_k3s_and_etcd_and_rejects_unpinned() {
        for ver in [
            "v1.31.6+k3s1",
            "v1.32.13+k3s1",
            "v1.33.13+k3s2",
            "v1.34.13+k3s1",
            "v1.35.12+k3s1",
            "v1.36.8+k3s1",
            "v1.37.4+k3s1",
        ] {
            let k3s = build_k3s_upgrade_target(ver, None, None).unwrap();
            assert_eq!(k3s.artifacts.len(), 2);
            let encoded = ver.replace('+', "%2B");
            assert!(matches!(
                &k3s.artifacts["amd64"].source,
                UpgradeArtifactSource::Url { url }
                    if url.contains(&format!("{encoded}/k3s"))
            ));
        }
        assert!(build_k3s_upgrade_target("v1.99.0+k3s1", None, None).is_err());

        let custom = build_k3s_upgrade_target(
            "v1.32.0+k3s1",
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            None,
        )
        .unwrap();
        assert_eq!(custom.artifacts.len(), 1);

        let etcd = build_etcd_upgrade_target("v3.5.37", None, None).unwrap();
        assert_eq!(etcd.artifacts.len(), 2);
        let etcd_old =
            build_etcd_upgrade_target("v3.5.17", None, None).unwrap();
        assert_eq!(etcd_old.artifacts.len(), 2);
        assert!(build_etcd_upgrade_target("v3.99.0", None, None).is_err());
    }

    #[test]
    fn parses_standard_deb_filename_metadata() {
        let (pkg, ver, arch) =
            parse_deb_filename(Path::new("/tmp/ucloud-node_0.2.0_arm64.deb"))
                .unwrap();
        assert_eq!(pkg, "ucloud-node");
        assert_eq!(ver, "0.2.0");
        assert_eq!(arch, "arm64");
        assert!(parse_deb_filename(Path::new("bad.deb")).is_err());
    }

    #[test]
    fn parses_release_manifest_and_rejects_bad_sha_or_path_traversal() {
        let sha_amd = "a".repeat(64);
        let sha_arm = "b".repeat(64);
        let valid = format!(
            r#"{{
                "version": "0.2.0",
                "artifacts": [
                    {{"package":"ucloud-node","arch":"amd64","filename":"ucloud-node_0.2.0_amd64.deb","sha256":"{sha_amd}"}},
                    {{"package":"ucloud-node","arch":"arm64","filename":"ucloud-node_0.2.0_arm64.deb","sha256":"{sha_arm}"}},
                    {{"package":"ucloud-cli","arch":"amd64","filename":"ucloud-cli_0.2.0_amd64.deb","sha256":"{sha_amd}"}}
                ]
            }}"#
        );
        let target = parse_release_manifest_deb_target(
            "example/ucloud",
            "v0.2.0",
            &valid,
        )
        .unwrap();
        assert_eq!(target.version, "0.2.0");
        assert_eq!(target.artifacts.len(), 2);
        assert_eq!(target.artifacts["amd64"].sha256, sha_amd);
        assert_eq!(target.artifacts["arm64"].sha256, sha_arm);

        let bad_sha = r#"{
            "version": "0.2.0",
            "artifacts": [
                {"package":"ucloud-node","arch":"amd64","filename":"ucloud-node_0.2.0_amd64.deb","sha256":"not-hex"}
            ]
        }"#;
        assert!(parse_release_manifest_deb_target(
            "example/ucloud",
            "v0.2.0",
            bad_sha
        )
        .is_err());

        let traversal = format!(
            r#"{{
                "version": "0.2.0",
                "artifacts": [
                    {{"package":"ucloud-node","arch":"amd64","filename":"../evil.deb","sha256":"{sha_amd}"}}
                ]
            }}"#
        );
        assert!(parse_release_manifest_deb_target(
            "example/ucloud",
            "v0.2.0",
            &traversal
        )
        .is_err());
    }
}
