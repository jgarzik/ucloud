//! Zero-SSH cluster upgrade CLI commands (`clu upgrade` / `clu cluster upgrade`),
//! single-command full-BOM convergence, and GitHub Release `.deb` resolver.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ucloud_api::{
    ClusterBomResponse, ClusterUpgradePlan, CreateUpgradePlanRequest,
    StageUpgradeArtifactResponse, UpgradeArchArtifact, UpgradeArtifactSource,
    UpgradeComponent, UpgradePlanState, UpgradeStatusResponse, UpgradeTarget,
};
use ucloud_core::platform_bom::{
    parse_semver_triple, platform_bom, PlatformBomSummary,
};

use crate::client::CluClient;
use crate::context::load_active_context;
use crate::format::print_table;

#[derive(Debug, Deserialize)]
struct ReleaseManifest {
    version: String,
    artifacts: Vec<ReleaseArtifactEntry>,
    #[serde(default)]
    platform_bom: Option<PlatformBomSummary>,
}

#[derive(Debug, Deserialize)]
struct ReleaseArtifactEntry {
    package: String,
    filename: String,
    arch: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
}

pub struct ClusterUpgradeOpts {
    pub org: Option<String>,
    pub endpoint: Option<String>,
    pub check: bool,
    pub ucloud_only: bool,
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

/// Read-only `clu upgrade --check` preview (like `apt list --upgradable`).
async fn cmd_cluster_upgrade_check(
    client: &CluClient,
    opts: &ClusterUpgradeOpts,
) -> Result<()> {
    let bom_opt: Option<ClusterBomResponse> =
        client.try_get_json_standing("/v1/upgrades/bom").await?;
    let repo = resolve_release_repo(
        opts.repo.as_deref(),
        bom_opt.as_ref().map(|b| b.default_release_repo.as_str()),
    );

    let (target_tag, upstream_manifest) = match &opts.version {
        Some(v) => {
            let tag = normalize_release_tag(v);
            let m = fetch_release_manifest_unchecked(&repo, &tag).ok();
            (Some(tag), m)
        }
        None => match resolve_latest_github_release_tag(&repo) {
            Ok(tag) => {
                let m = fetch_release_manifest_unchecked(&repo, &tag).ok();
                (Some(tag), m)
            }
            Err(err) => {
                eprintln!(
                    "Warning: could not query latest GitHub release from \
                     {repo}: {err}"
                );
                (None, None)
            }
        },
    };

    if let Some(tag) = &target_tag {
        print_local_cli_version_hint(tag);
    }

    let fallback_bom = platform_bom().summary(env!("CARGO_PKG_VERSION"));
    let target_bom = upstream_manifest
        .as_ref()
        .and_then(|m| m.platform_bom.as_ref())
        .or_else(|| bom_opt.as_ref().map(|b| &b.target_bom))
        .unwrap_or(&fallback_bom);
    let target_ucloud = upstream_manifest
        .as_ref()
        .map(|m| m.version.as_str())
        .or_else(|| target_tag.as_deref().map(|t| t.trim_start_matches('v')))
        .unwrap_or(target_bom.ucloud_version.as_str());

    let Some(bom) = bom_opt.as_ref() else {
        println!("Target upstream release: v{target_ucloud} (from {repo})");
        println!(
            "Note: controller is running a pre-0.2.2 release without \
             `/v1/upgrades/bom`; run `clu sudo clu upgrade` to upgrade \
             ucloud-node and converge the platform stack automatically."
        );
        return Ok(());
    };

    render_upgrade_check_table(&repo, bom, target_ucloud, target_bom);
    Ok(())
}

fn render_upgrade_check_table(
    repo: &str,
    bom: &ClusterBomResponse,
    target_ucloud: &str,
    target_bom: &PlatformBomSummary,
) {
    let fmt_list = |v: &[String]| {
        if v.is_empty() {
            "unknown".to_string()
        } else {
            v.join(", ")
        }
    };
    let ucloud_needs = !bom.current_ucloud_versions.is_empty()
        && bom
            .current_ucloud_versions
            .iter()
            .any(|v| !is_version_at_least(v, target_ucloud));
    let k3s_notes = if bom.k3s_steps_remaining.is_empty() {
        "up to date".to_string()
    } else {
        format!(
            "{} automatic minor step(s): {}",
            bom.k3s_steps_remaining.len(),
            bom.k3s_steps_remaining.join(" -> ")
        )
    };
    let rows = vec![
        vec![
            "ucloud-node".to_string(),
            fmt_list(&bom.current_ucloud_versions),
            target_ucloud.to_string(),
            if ucloud_needs {
                format!("{} node(s)", bom.active_node_count)
            } else {
                "up to date".to_string()
            },
        ],
        vec![
            "ucloud-etcd".to_string(),
            fmt_list(&bom.current_etcd_versions),
            target_bom.etcd_version.clone(),
            format!("{} controller(s), no drain", bom.active_controller_count),
        ],
        vec![
            "k3s".to_string(),
            fmt_list(&bom.current_k3s_versions),
            target_bom.k3s_version.clone(),
            k3s_notes,
        ],
        vec![
            "cert-manager".to_string(),
            bom.current_cert_manager_version
                .clone()
                .unwrap_or_else(|| "not installed".to_string()),
            target_bom.cert_manager_version.clone(),
            "auto-reconciled when k3s >= 1.34".to_string(),
        ],
        vec![
            "longhorn".to_string(),
            bom.current_longhorn_version
                .clone()
                .unwrap_or_else(|| "not installed".to_string()),
            format!("v{}", target_bom.longhorn_version),
            "auto-stepped (1.12 -> 1.13 when k3s >= 1.34)".to_string(),
        ],
    ];
    println!("Cluster upgrade check (release source: {repo}):");
    print_table(&["COMPONENT", "CURRENT", "TARGET", "NOTES"], &rows);
    if !ucloud_needs && bom.platform_converged {
        println!("\nCluster is already up to date (v{target_ucloud}).");
    } else {
        println!(
            "\nRun `clu sudo clu upgrade` to apply all pending phases \
             automatically."
        );
    }
}

pub async fn cmd_cluster_upgrade(opts: ClusterUpgradeOpts) -> Result<()> {
    let ctx = load_active_context(opts.org.as_deref())?;
    let client = CluClient::connect(ctx, opts.endpoint.clone()).await?;

    if opts.check {
        return cmd_cluster_upgrade_check(&client, &opts).await;
    }

    let explicit_components =
        opts.k3s_version.is_some() || opts.etcd_version.is_some();
    let explicit_deb_or_ver = !opts.debs.is_empty() || opts.version.is_some();

    // Explicit low-level override mode (`--k3s-version`, `--etcd-version`,
    // `--deb`, or `--version`).
    if explicit_components || explicit_deb_or_ver {
        return run_explicit_upgrade(&client, &opts).await;
    }

    // Default lights-out mode: `clu sudo clu upgrade` resolves the latest
    // GitHub Release and converges ucloud-node + full Platform BOM durably!
    run_lights_out_upgrade(&client, &opts).await
}

async fn run_explicit_upgrade(
    client: &CluClient,
    opts: &ClusterUpgradeOpts,
) -> Result<()> {
    let mut targets = Vec::new();
    if !opts.debs.is_empty() {
        targets.push(stage_local_deb_target(client, &opts.debs).await?);
    } else if let Some(ver) = &opts.version {
        let tag = normalize_release_tag(ver);
        print_local_cli_version_hint(&tag);
        targets.push(resolve_github_release_deb_target(
            &tag,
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

    let explicit_components =
        opts.k3s_version.is_some() || opts.etcd_version.is_some();
    // Local `--deb` upgrades (e.g. air-gapped or local testing) default to
    // `.deb`-only so they never unexpectedly fetch upstream GitHub `etcd`/`k3s`
    // binaries; GitHub Release `--version` upgrades converge the BOM unless
    // `--ucloud-only` is passed.
    let converge_platform =
        opts.debs.is_empty() && !explicit_components && !opts.ucloud_only;
    let bom_opt = if converge_platform {
        client
            .try_get_json_standing::<ClusterBomResponse>("/v1/upgrades/bom")
            .await?
    } else {
        None
    };
    let legacy_ctrl =
        converge_platform && controllers_need_legacy_handoff(bom_opt.as_ref());

    let plan: ClusterUpgradePlan = client
        .post_json(
            "/v1/upgrades/plan",
            &CreateUpgradePlanRequest {
                targets,
                drain_nodes: opts.drain,
                converge_platform: converge_platform && !legacy_ctrl,
            },
        )
        .await?;

    submit_and_watch_plan(client, &plan, opts, legacy_ctrl).await
}

/// First `ucloud-node` release whose controllers persist `converge_platform`
/// and `drain_override` on `ClusterUpgradePlan` during heartbeats.
const MULTI_PHASE_MIN_VERSION: &str = "0.2.2";

/// Returns `true` when the CLI must use the two-step legacy handoff (upgrade
/// `ucloud-node` first, then trigger platform convergence) because the
/// responding controller lacks `/v1/upgrades/bom` OR the fleet still has any
/// pre-`0.2.2` controller/node that could strip `converge_platform` if it
/// rewrote the plan during a heartbeat.
fn controllers_need_legacy_handoff(
    bom_opt: Option<&ClusterBomResponse>,
) -> bool {
    let Some(bom) = bom_opt else {
        return true;
    };
    bom.current_ucloud_versions
        .iter()
        .any(|v| !is_version_at_least(v, MULTI_PHASE_MIN_VERSION))
}

async fn run_lights_out_upgrade(
    client: &CluClient,
    opts: &ClusterUpgradeOpts,
) -> Result<()> {
    let bom_opt: Option<ClusterBomResponse> =
        client.try_get_json_standing("/v1/upgrades/bom").await?;
    let repo = resolve_release_repo(
        opts.repo.as_deref(),
        bom_opt.as_ref().map(|b| b.default_release_repo.as_str()),
    );

    let latest_tag = resolve_latest_github_release_tag(&repo)?;
    let latest_ver = latest_tag.trim_start_matches('v').to_string();
    print_local_cli_version_hint(&latest_tag);

    let legacy_ctrl = controllers_need_legacy_handoff(bom_opt.as_ref());
    let ucloud_already_current = bom_opt.as_ref().is_some_and(|b| {
        !b.current_ucloud_versions.is_empty()
            && b.current_ucloud_versions
                .iter()
                .all(|v| is_version_at_least(v, &latest_ver))
    });

    if ucloud_already_current {
        if opts.ucloud_only
            || bom_opt.as_ref().is_some_and(|b| b.platform_converged)
        {
            println!("Cluster is already up to date ({latest_tag}).");
            return Ok(());
        }
        let plan: ClusterUpgradePlan = client
            .post_json(
                "/v1/upgrades/plan",
                &CreateUpgradePlanRequest {
                    targets: Vec::new(),
                    drain_nodes: opts.drain,
                    converge_platform: true,
                },
            )
            .await?;
        if plan.state == UpgradePlanState::Completed && plan.nodes.is_empty() {
            println!("Cluster is already up to date ({latest_tag}).");
            return Ok(());
        }
        return submit_and_watch_plan(client, &plan, opts, false).await;
    }

    let deb_target = resolve_github_release_deb_target(
        &latest_tag,
        Some(&repo),
        opts.skip_provenance,
    )?;
    let plan: ClusterUpgradePlan = client
        .post_json(
            "/v1/upgrades/plan",
            &CreateUpgradePlanRequest {
                targets: vec![deb_target],
                drain_nodes: opts.drain,
                converge_platform: !opts.ucloud_only && !legacy_ctrl,
            },
        )
        .await?;

    submit_and_watch_plan(
        client,
        &plan,
        opts,
        legacy_ctrl && !opts.ucloud_only,
    )
    .await
}

async fn submit_and_watch_plan(
    client: &CluClient,
    plan: &ClusterUpgradePlan,
    opts: &ClusterUpgradeOpts,
    handoff_after_legacy_phase1: bool,
) -> Result<()> {
    println!(
        "Started zero-SSH rolling upgrade plan `{}` ({} nodes, drain={}):",
        plan.plan_id,
        plan.nodes.len(),
        plan.drain_nodes
    );
    print_upgrade_plan(plan);

    if plan.converge_platform {
        println!(
            "Safe to disconnect: the cluster executes all phases durably in \
             the background (check anytime with `clu upgrade status`)."
        );
    }

    if opts.no_wait {
        if handoff_after_legacy_phase1 {
            println!(
                "Note: controller is upgrading from a pre-0.2.2 release; \
                 run `clu sudo clu upgrade` once phase 1 finishes to converge \
                 remaining platform components."
            );
        } else {
            println!("Monitor progress with `clu upgrade status`.");
        }
        return Ok(());
    }

    watch_upgrade_until_terminal(client, &plan.plan_id).await?;

    // One-time bridge when upgrading a pre-0.2.2 controller: Phase 1 just
    // installed ucloud-ctl >= 0.2.2, so now hand off durable multi-phase
    // platform convergence (`etcd` + `k3s` hops + add-on gates) to it!
    if handoff_after_legacy_phase1 {
        println!(
            "\nPhase 1 (`ucloud-node`) complete; handing off remaining \
             platform convergence (`etcd`, `k3s`, `cert-manager`, `Longhorn`) \
             to the upgraded controller..."
        );
        let follow_up =
            post_platform_convergence_with_retry(client, opts.drain).await?;
        if follow_up.state == UpgradePlanState::Completed
            && follow_up.nodes.is_empty()
        {
            println!("Cluster platform is already converged.");
            return Ok(());
        }
        print_upgrade_plan(&follow_up);
        println!(
            "Safe to disconnect: the cluster executes all remaining phases \
             durably in the background (check anytime with \
             `clu upgrade status`)."
        );
        watch_upgrade_until_terminal(client, &follow_up.plan_id).await?;
    }

    Ok(())
}

async fn post_platform_convergence_with_retry(
    client: &CluClient,
    drain: Option<bool>,
) -> Result<ClusterUpgradePlan> {
    let req = CreateUpgradePlanRequest {
        targets: Vec::new(),
        drain_nodes: drain,
        converge_platform: true,
    };
    let mut last_err = String::new();
    for attempt in 0..6 {
        match client.post_json("/v1/upgrades/plan", &req).await {
            Ok(plan) => return Ok(plan),
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("401")
                    || msg.contains("403")
                    || msg.contains("certificate")
                    || msg.contains("expired")
                {
                    bail!(
                        "Phase 1 (`ucloud-node`) succeeded, but the `clu sudo` \
                         elevation lease expired before handing off platform \
                         convergence ({msg}). Run `clu sudo clu upgrade` to \
                         start the remaining platform phases."
                    );
                }
                last_err = msg;
                if attempt < 5 {
                    tokio::time::sleep(std::time::Duration::from_secs(5))
                        .await;
                }
            }
        }
    }
    bail!(
        "Phase 1 (`ucloud-node`) succeeded, but starting platform convergence \
         failed after retries ({last_err}). Run `clu sudo clu upgrade` to \
         continue."
    )
}

pub async fn cmd_cluster_upgrade_status(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let resp: UpgradeStatusResponse =
        client.get_json_standing("/v1/upgrades/status").await?;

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
            .get_json_standing::<UpgradeStatusResponse>("/v1/upgrades/status")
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
            if let Some(outcome) = active_plan_terminal_outcome(&active) {
                if active.state == UpgradePlanState::Paused {
                    println!(
                        "\nUpgrade plan `{plan_id}` PAUSED (circuit breaker):"
                    );
                } else {
                    println!("\nUpgrade plan `{plan_id}` {}:", active.state);
                }
                print_upgrade_plan(&active);
                return outcome;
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

fn active_plan_terminal_outcome(
    active: &ClusterUpgradePlan,
) -> Option<Result<()>> {
    match active.state {
        UpgradePlanState::Completed => Some(Ok(())),
        UpgradePlanState::Paused => Some(Err(anyhow::anyhow!(
            "upgrade paused: {}",
            active
                .pause_reason
                .as_deref()
                .unwrap_or("node upgrade failed")
        ))),
        UpgradePlanState::Aborted => Some(Err(anyhow::anyhow!(
            "upgrade plan `{}` ended with state {}",
            active.plan_id,
            active.state
        ))),
        UpgradePlanState::Running | UpgradePlanState::WaitingAddons => None,
    }
}

fn summarize_phases(plan: &ClusterUpgradePlan) -> String {
    let prefix = if plan.total_phases > 1 {
        let label = plan.phase_label.as_deref().unwrap_or("");
        format!(
            "[phase {}/{} {label}] ",
            plan.phase_index, plan.total_phases
        )
    } else {
        String::new()
    };
    if plan.state == UpgradePlanState::WaitingAddons {
        let why = plan
            .addon_wait_reason
            .as_deref()
            .unwrap_or("waiting for add-ons");
        return format!("{prefix}waiting-addons: {why}");
    }
    let nodes = plan
        .nodes
        .iter()
        .map(|n| format!("{}={}", n.hostname, n.phase))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{prefix}{nodes}")
}

fn print_upgrade_plan(plan: &ClusterUpgradePlan) {
    let targets_s = if plan.targets.is_empty() {
        plan.phase_label
            .clone()
            .unwrap_or_else(|| "(none)".to_string())
    } else {
        plan.targets
            .iter()
            .map(|t| format!("{}@{}", t.component, t.version))
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!("  Plan ID:  {}", plan.plan_id);
    println!("  State:    {}", plan.state);
    if plan.total_phases > 1 {
        let label = plan.phase_label.as_deref().unwrap_or("-");
        println!(
            "  Phase:    {}/{} ({label})",
            plan.phase_index, plan.total_phases
        );
    }
    println!("  Targets:  {targets_s}");
    println!("  By:       {}", plan.created_by);
    if let Some(wait) = &plan.addon_wait_reason {
        println!("  Waiting:  {wait}");
    }
    if !plan.pending_phases.is_empty() {
        let queued = plan
            .pending_phases
            .iter()
            .map(|p| p.label.as_str())
            .collect::<Vec<_>>()
            .join(" -> ");
        println!("  Queued:   {queued}");
    }
    if let Some(reason) = &plan.pause_reason {
        println!("  Reason:   {reason}");
    }
    if plan.nodes.is_empty() {
        return;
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

fn is_version_at_least(current: &str, target: &str) -> bool {
    match (parse_semver_triple(current), parse_semver_triple(target)) {
        (Some(cur), Some(tgt)) => cur >= tgt,
        _ => current.trim() == target.trim(),
    }
}

fn normalize_release_tag(version: &str) -> String {
    let trimmed = version.trim();
    if trimmed.starts_with('v') {
        trimmed.to_string()
    } else {
        format!("v{trimmed}")
    }
}

fn print_local_cli_version_hint(target_tag: &str) {
    let local = env!("CARGO_PKG_VERSION");
    if let (Some(loc), Some(tgt)) =
        (parse_semver_triple(local), parse_semver_triple(target_tag))
    {
        if loc < tgt {
            println!(
                "Note: local `clu` CLI is v{local}; upstream release \
                 {target_tag} is available."
            );
        }
    }
}

fn resolve_release_repo(
    explicit: Option<&str>,
    server_default: Option<&str>,
) -> String {
    if let Some(r) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return r.to_string();
    }
    if let Ok(r) = std::env::var("UCLOUD_RELEASE_REPO") {
        if !r.trim().is_empty() {
            return r.trim().to_string();
        }
    }
    if let Some(r) = option_env!("UCLOUD_RELEASE_REPO") {
        if !r.trim().is_empty() {
            return r.trim().to_string();
        }
    }
    if let Some(r) = server_default.map(str::trim).filter(|s| !s.is_empty()) {
        return r.to_string();
    }
    platform_bom().default_release_repo.clone()
}

fn resolve_latest_github_release_tag(repo: &str) -> Result<String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let raw = curl_fetch_text(&url)
        .with_context(|| format!("fetching latest release from {url}"))?;
    let parsed: GithubLatestRelease = serde_json::from_str(&raw)
        .with_context(|| format!("parsing GitHub release JSON from {url}"))?;
    if parsed.tag_name.trim().is_empty() {
        bail!("GitHub release metadata from {url} returned an empty tag_name");
    }
    Ok(parsed.tag_name.trim().to_string())
}

fn fetch_release_manifest_unchecked(
    repo: &str,
    tag: &str,
) -> Result<ReleaseManifest> {
    let manifest_url = format!(
        "https://github.com/{repo}/releases/download/{tag}/release-manifest.json"
    );
    let raw = curl_fetch_text(&manifest_url)
        .with_context(|| format!("fetching {manifest_url}"))?;
    serde_json::from_str(&raw).context("parsing release-manifest.json")
}

fn resolve_github_release_deb_target(
    version: &str,
    repo_opt: Option<&str>,
    skip_provenance: bool,
) -> Result<UpgradeTarget> {
    let repo = resolve_release_repo(repo_opt, None);
    let tag = normalize_release_tag(version);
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
    let pinned = platform_bom().find_k3s(version);
    let amd64 = sha_amd64.or_else(|| pinned.map(|p| p.sha256_amd64.as_str()));
    let arm64 = sha_arm64.or_else(|| pinned.map(|p| p.sha256_arm64.as_str()));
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
    let pinned = platform_bom().find_etcd(version);
    let amd64 = sha_amd64.or_else(|| pinned.map(|p| p.sha256_amd64.as_str()));
    let arm64 = sha_arm64.or_else(|| pinned.map(|p| p.sha256_arm64.as_str()));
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

    #[test]
    fn resolves_default_release_repo_and_formats_multi_phase_progress() {
        assert_eq!(normalize_release_tag("0.2.2"), "v0.2.2");
        assert_eq!(normalize_release_tag("v0.2.2"), "v0.2.2");
        assert!(is_version_at_least("0.2.2", "0.2.1"));
        assert!(is_version_at_least("0.2.2", "0.2.2"));
        assert!(!is_version_at_least("0.2.1", "0.2.2"));
        assert_eq!(
            resolve_release_repo(Some("custom/ucloud"), Some("srv/ucloud")),
            "custom/ucloud"
        );
        assert_eq!(
            resolve_release_repo(None, Some("srv/ucloud")),
            "srv/ucloud"
        );
        assert_eq!(resolve_release_repo(None, None), "jgarzik/ucloud");

        let mut plan = ClusterUpgradePlan {
            plan_id: "upg_test".into(),
            state: UpgradePlanState::WaitingAddons,
            targets: Vec::new(),
            created_by: "alice".into(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            nodes: Vec::new(),
            pause_reason: None,
            drain_nodes: false,
            drain_override: None,
            converge_platform: true,
            phase_index: 3,
            total_phases: 6,
            phase_label: Some("k3s v1.34.13+k3s1".into()),
            pending_phases: Vec::new(),
            addon_wait_started_at: Some(chrono::Utc::now()),
            addon_wait_reason: Some(
                "cert-manager v1.17.1 -> v1.22.0 upgrade pending".into(),
            ),
        };
        let summary = summarize_phases(&plan);
        assert!(summary.contains("[phase 3/6 k3s v1.34.13+k3s1]"));
        assert!(summary.contains("waiting-addons:"));
        assert!(summary.contains("cert-manager"));
        assert!(active_plan_terminal_outcome(&plan).is_none());

        plan.state = UpgradePlanState::Completed;
        assert!(active_plan_terminal_outcome(&plan)
            .expect("completed active plan is terminal")
            .is_ok());

        plan.state = UpgradePlanState::Paused;
        assert!(active_plan_terminal_outcome(&plan)
            .expect("paused active plan is terminal")
            .is_err());

        plan.state = UpgradePlanState::Aborted;
        assert!(active_plan_terminal_outcome(&plan)
            .expect("aborted active plan is terminal")
            .is_err());

        // Finding 10: mixed fleets containing any pre-0.2.2 node must trigger
        // the two-step legacy handoff so an old controller cannot strip
        // `converge_platform` during a heartbeat rewrite.
        assert!(controllers_need_legacy_handoff(None));
        let mut bom = ClusterBomResponse {
            default_release_repo: "jgarzik/ucloud".into(),
            target_bom: ucloud_core::platform_bom::platform_bom()
                .summary("0.2.2"),
            current_ucloud_versions: vec!["0.2.1".into(), "0.2.2".into()],
            current_etcd_versions: vec!["v3.5.37".into()],
            current_k3s_versions: vec!["v1.36.8+k3s1".into()],
            current_cert_manager_version: None,
            current_longhorn_version: None,
            active_node_count: 2,
            active_controller_count: 2,
            k3s_steps_remaining: vec!["v1.37.4+k3s1".into()],
            platform_converged: false,
        };
        assert!(controllers_need_legacy_handoff(Some(&bom)));
        bom.current_ucloud_versions = vec!["0.2.2".into()];
        assert!(!controllers_need_legacy_handoff(Some(&bom)));
        bom.current_ucloud_versions = vec!["0.3.0".into()];
        assert!(!controllers_need_legacy_handoff(Some(&bom)));
    }
}
