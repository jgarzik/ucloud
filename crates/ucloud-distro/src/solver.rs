//! Declarative dependency graph, phased-rollout gate, and multi-hop upgrade
//! solver for the Ulti-cloud Cluster Distribution.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::DistroError;
use crate::schema::{
    Advisory, ArtifactRef, DistroRelease, DistroSource, DrainPolicy,
    OsPackageSpec, PackageDriver, PackageIndex, PackagePriority,
    PackageReleaseEntry, PackageSpec, StepPolicy, TargetScope,
    VersionConstraint,
};
use crate::version::{
    compare_versions, parse_major_minor, satisfies_constraint,
};

/// One package entry resolved across ordered multi-repo sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedPackageEntry {
    /// Winning source name.
    pub source_name: String,
    /// Winning source priority.
    pub source_priority: i32,
    /// Resolved package specification.
    pub spec: PackageSpec,
}

/// Installed state for one cluster package.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackageInfo {
    /// Minimum currently installed version across applicable targets (used to
    /// guarantee multi-hop convergence without skipping steps).
    pub version: String,
    /// Whether the package is currently held (`clu pkg hold`).
    #[serde(default)]
    pub held: bool,
    /// Optional source name that installed this package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
}

/// Snapshot of current cluster package state supplied to [`solve_plan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterPackageState {
    /// Organization ID string (used for deterministic Ubuntu-style phased
    /// rollout bucketing).
    pub org_id: String,
    /// Installed packages keyed by package name.
    pub installed: BTreeMap<String, InstalledPackageInfo>,
    /// Explicitly held package names (applies even if not yet observed as
    /// installed, matching `apt-mark hold`).
    #[serde(default)]
    pub held_packages: BTreeSet<String>,
    /// Host packages whose live installed version is unknown on one or more
    /// active nodes. Planning refuses to upgrade or install them rather than
    /// skipping `MinorByMinor` steps or planning accidental downgrades.
    #[serde(default)]
    pub unknown_host_packages: BTreeSet<String>,
    /// Hostnames currently reporting `/var/run/reboot-required`.
    #[serde(default)]
    pub reboot_required_nodes: Vec<String>,
}

/// Requested package operation mode for the solver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SolveMode {
    /// Converge all installed essential/standard/optional packages (excluding
    /// workstation-only CLI and optional OS reboot unless needed).
    UpgradeAll,
    /// Converge all packages plus host OS security updates and coordinated
    /// node reboots for hosts reporting `reboot-required`.
    UpgradeIncludeOs,
    /// Install a specific optional or standard package (and its dependencies).
    InstallPackage(String),
    /// Remove a non-essential package after checking reverse dependencies.
    RemovePackage(String),
}

/// Whether to enforce Ubuntu-style `phased_percent` rollout bucketing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhasedPolicy {
    /// Respect `phased_percent` (`hash(org_id || release_id) % 100`).
    Enforce,
    /// Admin explicitly opted in (`--force-phased`).
    ForceOptIn,
}

/// One concrete, driver-dispatched phase inside a solved upgrade transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedPhase {
    /// Zero-based phase index in execution order.
    pub phase_index: usize,
    /// Package name being installed, upgraded, or removed.
    pub package: String,
    /// Previously installed version, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_version: Option<String>,
    /// Target version for this phase (`None` for removal or node reboot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_version: Option<String>,
    /// Whether this phase removes the package rather than installing/upgrading.
    #[serde(default)]
    pub is_removal: bool,
    /// Typed Rust driver executing this phase.
    pub driver: PackageDriver,
    /// Rollout scope across cluster nodes.
    pub target_scope: TargetScope,
    /// Kubernetes drain policy.
    pub drain_policy: DrainPolicy,
    /// Whether HA controller quorum is required before each controller.
    pub quorum_gate: bool,
    /// Whether this phase may set `/var/run/reboot-required`.
    pub triggers_reboot: bool,
    /// Architecture-keyed verified artifact references for this step.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifacts: BTreeMap<String, ArtifactRef>,
    /// Host OS spec when `driver == PackageDriver::OsApt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_spec: Option<OsPackageSpec>,
    /// Helm chart name when `driver == PackageDriver::HelmChart`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chart_name: Option<String>,
    /// Target Kubernetes namespace for cluster add-ons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s_namespace: Option<String>,
    /// Human-readable rationale for `clu upgrade --check` output.
    pub reason: String,
}

/// Complete transaction plan produced by [`solve_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolvePlan {
    /// Release ID that produced this plan.
    pub release_id: String,
    /// `true` when running `ucloud-node < Release.min_ucloud_version` and only
    /// Phase 1 (`ucloud-node`) was planned; the restarted controller will
    /// re-solve the remaining graph automatically.
    pub requires_self_upgrade_first: bool,
    /// `true` when `phased_percent` deferred this cluster's rollout.
    pub deferred_by_phased_rollout: bool,
    /// Deterministic bucket `0..100` for this `org_id` + `release_id`.
    pub phased_bucket: u8,
    /// Effective phased rollout percentage (`0..=100`).
    pub phased_percent: u8,
    /// Ordered execution phases.
    pub phases: Vec<PlannedPhase>,
    /// Held packages skipped during planning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_held: Vec<String>,
    /// Yanked package versions refused during planning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_yanked: Vec<String>,
    /// Advisories carried by the release.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<Advisory>,
}

/// Computes the deterministic Ubuntu-style phased rollout bucket (`0..100`)
/// from `org_id` and `release_id`.
#[must_use]
pub fn phased_bucket(org_id: &str, release_id: &str) -> u8 {
    let mut hasher = Sha256::new();
    hasher.update(org_id.as_bytes());
    hasher.update(b":");
    hasher.update(release_id.as_bytes());
    let digest = hasher.finalize();
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    u8::try_from(raw % 100).expect("modulo 100 fits in u8")
}

/// Merges multiple enabled [`DistroSource`] indexes by descending source
/// priority (tie-breaking lexicographically by source name).
#[must_use]
pub fn merge_sources(
    sources: &[(&DistroSource, &PackageIndex)],
) -> BTreeMap<String, MergedPackageEntry> {
    let mut ordered: Vec<(&DistroSource, &PackageIndex)> = sources
        .iter()
        .copied()
        .filter(|(src, _)| src.enabled)
        .collect();
    ordered.sort_by(|(a, _), (b, _)| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut merged = BTreeMap::new();
    for (src, idx) in ordered {
        for pkg in &idx.packages {
            merged.entry(pkg.name.clone()).or_insert_with(|| {
                MergedPackageEntry {
                    source_name: src.name.clone(),
                    source_priority: src.priority,
                    spec: pkg.clone(),
                }
            });
        }
    }
    merged
}

/// Combines release metadata across multiple enabled [`DistroSource`]s so a
/// higher-priority overlay mirror can never disable official recalls or weaken
/// TUF / rollout constraints.
///
/// The highest-priority source provides identity fields (`release_id`,
/// `channel`, `serial`, `repo`), while safety fields combine conservatively:
/// - `yanked` is the deduplicated union across every enabled source;
/// - `min_ucloud_version` is the highest required version across all sources;
/// - `phased_percent` is the lowest percentage across all sources;
/// - `valid_until` is the earliest expiration timestamp across all sources;
/// - `advisories` is the deduplicated union by advisory `id`.
#[must_use]
pub fn combine_source_releases(
    sources: &[(&DistroSource, &DistroRelease)],
) -> Option<DistroRelease> {
    let mut ordered: Vec<(&DistroSource, &DistroRelease)> = sources
        .iter()
        .copied()
        .filter(|(src, _)| src.enabled)
        .collect();
    ordered.sort_by(|(a, _), (b, _)| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });

    let (_, first) = ordered.first()?;
    let mut combined = (*first).clone();

    let mut seen_yanked: BTreeSet<(String, String)> = combined
        .yanked
        .iter()
        .map(|y| (y.package.clone(), y.version.clone()))
        .collect();
    let mut seen_advisories: BTreeSet<String> =
        combined.advisories.iter().map(|a| a.id.clone()).collect();

    for (_, rel) in ordered.iter().skip(1) {
        if compare_versions(
            &rel.min_ucloud_version,
            &combined.min_ucloud_version,
        ) == Ordering::Greater
        {
            combined
                .min_ucloud_version
                .clone_from(&rel.min_ucloud_version);
        }
        if rel.phased_percent < combined.phased_percent {
            combined.phased_percent = rel.phased_percent;
        }
        if rel.valid_until < combined.valid_until {
            combined.valid_until = rel.valid_until;
        }
        for y in &rel.yanked {
            if seen_yanked.insert((y.package.clone(), y.version.clone())) {
                combined.yanked.push(y.clone());
            }
        }
        for adv in &rel.advisories {
            if seen_advisories.insert(adv.id.clone()) {
                combined.advisories.push(adv.clone());
            }
        }
    }
    Some(combined)
}

#[derive(Debug, Clone)]
struct StepNode {
    id: usize,
    pkg_name: String,
    from_version: Option<String>,
    to_version: String,
    spec: PackageSpec,
    entry: Option<PackageReleaseEntry>,
    reason: String,
}

/// Solves a declarative, cycle-checked, multi-hop execution plan from `release`
/// and `merged` packages against the cluster's `state`.
///
/// # Errors
///
/// Returns [`DistroError::DependencyError`] on circular dependencies or
/// unsatisfiable version constraints, [`DistroError::PolicyViolation`] on
/// essential package removals or yanked targets, or
/// [`DistroError::PackageNotFound`] for unknown requested packages.
pub fn solve_plan(
    release: &DistroRelease,
    merged: &BTreeMap<String, MergedPackageEntry>,
    state: &ClusterPackageState,
    mode: &SolveMode,
    phased: PhasedPolicy,
) -> Result<SolvePlan, DistroError> {
    validate_catalog_invariants(merged)?;

    let bucket = phased_bucket(&state.org_id, &release.release_id);
    if matches!(mode, SolveMode::RemovePackage(_)) {
        return solve_removal(release, merged, state, mode, bucket);
    }

    if phased == PhasedPolicy::Enforce
        && matches!(mode, SolveMode::UpgradeAll | SolveMode::UpgradeIncludeOs)
        && bucket >= release.phased_percent
    {
        return Ok(SolvePlan {
            release_id: release.release_id.clone(),
            requires_self_upgrade_first: false,
            deferred_by_phased_rollout: true,
            phased_bucket: bucket,
            phased_percent: release.phased_percent,
            phases: Vec::new(),
            skipped_held: Vec::new(),
            blocked_yanked: Vec::new(),
            advisories: release.advisories.clone(),
        });
    }

    let mut skipped_held = Vec::new();
    let mut blocked_yanked = Vec::new();

    // Break the self-upgrade circularity: if running ucloud-node is below
    // Release.min_ucloud_version, plan ONLY ucloud-node first so the restarted
    // controller re-solves the full graph with the new schema/drivers.
    if let Some(self_plan) = maybe_plan_self_upgrade_first(
        release,
        merged,
        state,
        bucket,
        &mut skipped_held,
        &mut blocked_yanked,
    )? {
        return Ok(self_plan);
    }

    let selected = select_target_packages(merged, state, mode)?;
    let step_graph = collect_step_nodes(
        release,
        merged,
        state,
        &selected,
        mode,
        phased,
        bucket,
        &mut skipped_held,
        &mut blocked_yanked,
    )?;

    if !blocked_yanked.is_empty() {
        return Err(DistroError::PolicyViolation(format!(
            "refusing to deploy yanked package version(s): {}",
            blocked_yanked.join(", ")
        )));
    }

    let ordered_ids =
        topo_sort_steps(&step_graph.nodes, &step_graph.pkg_step_ids, state)?;
    let mut ordered_phases =
        build_planned_phases(&step_graph.nodes, ordered_ids);
    maybe_append_reboot_phase(&mut ordered_phases, state, mode);

    Ok(SolvePlan {
        release_id: release.release_id.clone(),
        requires_self_upgrade_first: false,
        deferred_by_phased_rollout: false,
        phased_bucket: bucket,
        phased_percent: release.phased_percent,
        phases: ordered_phases,
        skipped_held,
        blocked_yanked,
        advisories: release.advisories.clone(),
    })
}

struct StepGraph {
    nodes: Vec<StepNode>,
    pkg_step_ids: BTreeMap<String, Vec<usize>>,
}

#[allow(clippy::too_many_arguments)]
fn collect_step_nodes(
    release: &DistroRelease,
    merged: &BTreeMap<String, MergedPackageEntry>,
    state: &ClusterPackageState,
    selected: &BTreeSet<String>,
    mode: &SolveMode,
    phased: PhasedPolicy,
    bucket: u8,
    skipped_held: &mut Vec<String>,
    blocked_yanked: &mut Vec<String>,
) -> Result<StepGraph, DistroError> {
    let mut nodes: Vec<StepNode> = Vec::new();
    let mut pkg_step_ids: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for pkg_name in selected {
        let entry = merged
            .get(pkg_name)
            .ok_or_else(|| DistroError::PackageNotFound(pkg_name.clone()))?;
        let spec = &entry.spec;
        if spec.target_scope == TargetScope::Workstation {
            continue;
        }

        let installed = state.installed.get(pkg_name);
        let is_held = installed.is_some_and(|info| info.held)
            || state.held_packages.contains(pkg_name);
        if is_held {
            if matches!(mode, SolveMode::InstallPackage(ref n) if n == pkg_name)
            {
                return Err(DistroError::PolicyViolation(format!(
                    "package '{pkg_name}' is held; run `clu pkg unhold \
                     {pkg_name}` first"
                )));
            }
            skipped_held.push(pkg_name.clone());
            continue;
        }
        if state.unknown_host_packages.contains(pkg_name) {
            return Err(DistroError::PolicyViolation(format!(
                "cannot plan host package '{pkg_name}': live installed \
                 version is unknown on one or more active nodes; wait for \
                 node heartbeats to report capabilities before upgrading"
            )));
        }

        if let Some(pkg_pct) = spec.phased_percent {
            if phased == PhasedPolicy::Enforce && bucket >= pkg_pct {
                continue;
            }
        }

        let steps = expand_package_steps(
            release,
            spec,
            installed.map(|i| i.version.as_str()),
            mode,
            blocked_yanked,
        )?;
        for (from_v, to_v, rel_entry, reason) in steps {
            let id = nodes.len();
            pkg_step_ids.entry(pkg_name.clone()).or_default().push(id);
            nodes.push(StepNode {
                id,
                pkg_name: pkg_name.clone(),
                from_version: from_v,
                to_version: to_v,
                spec: spec.clone(),
                entry: rel_entry,
                reason,
            });
        }
    }
    Ok(StepGraph {
        nodes,
        pkg_step_ids,
    })
}

fn build_planned_phases(
    nodes: &[StepNode],
    ordered_ids: Vec<usize>,
) -> Vec<PlannedPhase> {
    ordered_ids
        .into_iter()
        .enumerate()
        .map(|(phase_index, node_id)| {
            let node = &nodes[node_id];
            PlannedPhase {
                phase_index,
                package: node.pkg_name.clone(),
                from_version: node.from_version.clone(),
                to_version: Some(node.to_version.clone()),
                is_removal: false,
                driver: node.spec.driver,
                target_scope: node.spec.target_scope,
                drain_policy: node.spec.drain_policy,
                quorum_gate: node.spec.quorum_gate,
                triggers_reboot: node.spec.triggers_reboot,
                artifacts: node
                    .entry
                    .as_ref()
                    .map(|e| e.artifacts.clone())
                    .unwrap_or_default(),
                os_spec: node.spec.os_spec.clone(),
                chart_name: node.spec.chart_name.clone(),
                k8s_namespace: node.spec.k8s_namespace.clone(),
                reason: node.reason.clone(),
            }
        })
        .collect()
}

fn maybe_append_reboot_phase(
    phases: &mut Vec<PlannedPhase>,
    state: &ClusterPackageState,
    mode: &SolveMode,
) {
    if matches!(mode, SolveMode::UpgradeIncludeOs)
        && (!state.reboot_required_nodes.is_empty()
            || phases.iter().any(|p| p.triggers_reboot))
    {
        phases.push(PlannedPhase {
            phase_index: phases.len(),
            package: "node-reboot".into(),
            from_version: None,
            to_version: None,
            is_removal: false,
            driver: PackageDriver::NodeReboot,
            target_scope: TargetScope::ControllersFirstThenWorkers,
            drain_policy: DrainPolicy::Always,
            quorum_gate: true,
            triggers_reboot: true,
            artifacts: BTreeMap::new(),
            os_spec: None,
            chart_name: None,
            k8s_namespace: None,
            reason: "coordinated reboot for pending OS/kernel updates".into(),
        });
    }
}

fn maybe_plan_self_upgrade_first(
    release: &DistroRelease,
    merged: &BTreeMap<String, MergedPackageEntry>,
    state: &ClusterPackageState,
    bucket: u8,
    skipped_held: &mut Vec<String>,
    blocked_yanked: &mut Vec<String>,
) -> Result<Option<SolvePlan>, DistroError> {
    if state.unknown_host_packages.contains("ucloud-node")
        && !state.held_packages.contains("ucloud-node")
    {
        return Err(DistroError::PolicyViolation(
            "cannot plan ucloud-node self-upgrade: live ucloud-node version \
             is unknown on one or more active nodes; wait for heartbeats"
                .into(),
        ));
    }
    let Some(cur_ucloud) = state.installed.get("ucloud-node") else {
        return Ok(None);
    };
    if compare_versions(&cur_ucloud.version, &release.min_ucloud_version)
        != Ordering::Less
    {
        return Ok(None);
    }
    if cur_ucloud.held || state.held_packages.contains("ucloud-node") {
        skipped_held.push("ucloud-node".into());
        return Err(DistroError::PolicyViolation(format!(
            "release '{}' requires ucloud-node >= {}, but ucloud-node is held \
             at {}",
            release.release_id, release.min_ucloud_version, cur_ucloud.version
        )));
    }
    let ucloud_pkg = merged
        .get("ucloud-node")
        .ok_or_else(|| DistroError::PackageNotFound("ucloud-node".into()))?;
    let spec = &ucloud_pkg.spec;
    if compare_versions(&spec.version, &release.min_ucloud_version)
        == Ordering::Less
    {
        return Err(DistroError::DependencyError(format!(
            "release '{}' requires ucloud-node >= {}, but catalog only offers \
             {}",
            release.release_id, release.min_ucloud_version, spec.version
        )));
    }
    if is_yanked(release, &spec.name, &spec.version) {
        blocked_yanked.push(format!("{}@{}", spec.name, spec.version));
        return Err(DistroError::PolicyViolation(format!(
            "required ucloud-node {} is yanked",
            spec.version
        )));
    }
    let rel_entry = spec.target_release().cloned();
    let phase = PlannedPhase {
        phase_index: 0,
        package: spec.name.clone(),
        from_version: Some(cur_ucloud.version.clone()),
        to_version: Some(spec.version.clone()),
        is_removal: false,
        driver: spec.driver,
        target_scope: spec.target_scope,
        drain_policy: spec.drain_policy,
        quorum_gate: spec.quorum_gate,
        triggers_reboot: spec.triggers_reboot,
        artifacts: rel_entry
            .as_ref()
            .map(|e| e.artifacts.clone())
            .unwrap_or_default(),
        os_spec: None,
        chart_name: None,
        k8s_namespace: None,
        reason: format!(
            "self-upgrade ucloud-node first (release requires >= {}); \
             restarted controller will re-solve remaining phases",
            release.min_ucloud_version
        ),
    };
    Ok(Some(SolvePlan {
        release_id: release.release_id.clone(),
        requires_self_upgrade_first: true,
        deferred_by_phased_rollout: false,
        phased_bucket: bucket,
        phased_percent: release.phased_percent,
        phases: vec![phase],
        skipped_held: skipped_held.clone(),
        blocked_yanked: blocked_yanked.clone(),
        advisories: release.advisories.clone(),
    }))
}

fn solve_removal(
    release: &DistroRelease,
    merged: &BTreeMap<String, MergedPackageEntry>,
    state: &ClusterPackageState,
    mode: &SolveMode,
    bucket: u8,
) -> Result<SolvePlan, DistroError> {
    let SolveMode::RemovePackage(pkg_name) = mode else {
        unreachable!("solve_removal called with non-removal mode");
    };
    let entry = merged
        .get(pkg_name)
        .ok_or_else(|| DistroError::PackageNotFound(pkg_name.clone()))?;
    if entry.spec.priority == PackagePriority::Essential {
        return Err(DistroError::PolicyViolation(format!(
            "cannot remove essential package '{pkg_name}'"
        )));
    }
    let Some(installed) = state.installed.get(pkg_name) else {
        return Err(DistroError::PolicyViolation(format!(
            "package '{pkg_name}' is not installed"
        )));
    };
    if installed.held || state.held_packages.contains(pkg_name) {
        return Err(DistroError::PolicyViolation(format!(
            "package '{pkg_name}' is held; unhold before removing"
        )));
    }

    // Check reverse dependencies among other installed packages (both
    // package-level and version-specific release-entry constraints).
    for (other_name, other_inst) in &state.installed {
        if other_name == pkg_name {
            continue;
        }
        let Some(other) = merged.get(other_name) else {
            continue;
        };
        let entry_deps = other
            .spec
            .find_release(&other_inst.version)
            .or_else(|| other.spec.target_release());
        let depends_on_target = other
            .spec
            .pre_depends
            .iter()
            .chain(&other.spec.depends)
            .chain(
                entry_deps
                    .iter()
                    .flat_map(|e| e.pre_depends.iter().chain(&e.depends)),
            )
            .any(|c| c.package == *pkg_name);
        if depends_on_target {
            return Err(DistroError::DependencyError(format!(
                "cannot remove '{pkg_name}': installed package '{other_name}' \
                 depends on it"
            )));
        }
    }

    let phase = PlannedPhase {
        phase_index: 0,
        package: pkg_name.clone(),
        from_version: Some(installed.version.clone()),
        to_version: None,
        is_removal: true,
        driver: entry.spec.driver,
        target_scope: entry.spec.target_scope,
        drain_policy: entry.spec.drain_policy,
        quorum_gate: entry.spec.quorum_gate,
        triggers_reboot: false,
        artifacts: BTreeMap::new(),
        os_spec: entry.spec.os_spec.clone(),
        chart_name: entry.spec.chart_name.clone(),
        k8s_namespace: entry.spec.k8s_namespace.clone(),
        reason: format!("remove package {pkg_name}"),
    };

    Ok(SolvePlan {
        release_id: release.release_id.clone(),
        requires_self_upgrade_first: false,
        deferred_by_phased_rollout: false,
        phased_bucket: bucket,
        phased_percent: release.phased_percent,
        phases: vec![phase],
        skipped_held: Vec::new(),
        blocked_yanked: Vec::new(),
        advisories: release.advisories.clone(),
    })
}

fn select_target_packages(
    merged: &BTreeMap<String, MergedPackageEntry>,
    state: &ClusterPackageState,
    mode: &SolveMode,
) -> Result<BTreeSet<String>, DistroError> {
    let mut selected = BTreeSet::new();
    match mode {
        SolveMode::UpgradeAll | SolveMode::UpgradeIncludeOs => {
            for (name, entry) in merged {
                if entry.spec.target_scope == TargetScope::Workstation {
                    continue;
                }
                if entry.spec.priority == PackagePriority::Essential
                    || state.installed.contains_key(name)
                {
                    selected.insert(name.clone());
                }
            }
        }
        SolveMode::InstallPackage(name) => {
            let entry = merged
                .get(name)
                .ok_or_else(|| DistroError::PackageNotFound(name.clone()))?;
            if entry.spec.target_scope == TargetScope::Workstation {
                return Err(DistroError::PolicyViolation(format!(
                    "package '{name}' is workstation-only; use `clu pkg \
                     self-update`"
                )));
            }
            selected.insert(name.clone());
        }
        SolveMode::RemovePackage(_) => {}
    }

    // Transitive closure over pre_depends and depends so installing an optional
    // package pulls in any missing host OS or cluster prerequisites.
    let mut queue: Vec<String> = selected.iter().cloned().collect();
    while let Some(cur) = queue.pop() {
        let Some(entry) = merged.get(&cur) else {
            continue;
        };
        let mut all_deps: Vec<&VersionConstraint> = entry
            .spec
            .pre_depends
            .iter()
            .chain(&entry.spec.depends)
            .collect();
        if let Some(rel) = entry.spec.target_release() {
            all_deps.extend(rel.pre_depends.iter().chain(&rel.depends));
        }
        for dep in all_deps {
            if !merged.contains_key(&dep.package) {
                return Err(DistroError::DependencyError(format!(
                    "package '{cur}' depends on unknown package '{}'",
                    dep.package
                )));
            }
            let already_ok = state
                .installed
                .get(&dep.package)
                .is_some_and(|i| satisfies_constraint(&i.version, dep));
            if !already_ok && selected.insert(dep.package.clone()) {
                queue.push(dep.package.clone());
            }
        }
    }
    Ok(selected)
}

type ExpandedStep =
    (Option<String>, String, Option<PackageReleaseEntry>, String);

fn expand_package_steps(
    release: &DistroRelease,
    spec: &PackageSpec,
    installed: Option<&str>,
    mode: &SolveMode,
    blocked_yanked: &mut Vec<String>,
) -> Result<Vec<ExpandedStep>, DistroError> {
    if is_yanked(release, &spec.name, &spec.version) {
        blocked_yanked.push(format!("{}@{}", spec.name, spec.version));
        return Ok(Vec::new());
    }

    if let Some(cur) = installed {
        match compare_versions(cur, &spec.version) {
            Ordering::Equal | Ordering::Greater => {
                // In UpgradeIncludeOs mode, re-run OsApt driver to apply
                // Ubuntu security updates and kernel upgrades even when the
                // host is at or ahead of the catalog's point release.
                if spec.driver == PackageDriver::OsApt
                    && matches!(mode, SolveMode::UpgradeIncludeOs)
                {
                    return Ok(vec![(
                        Some(cur.to_string()),
                        cur.to_string(),
                        spec.target_release().cloned(),
                        "reconcile Ubuntu OS security updates and host prereqs"
                            .into(),
                    )]);
                }
                // Never silently downgrade an already newer installed version.
                return Ok(Vec::new());
            }
            Ordering::Less => {}
        }
    }

    if spec.step_policy == StepPolicy::MinorByMinor {
        if let (Some(cur), Some(cur_mm), Some(tgt_mm)) = (
            installed,
            installed.and_then(parse_major_minor),
            parse_major_minor(&spec.version),
        ) {
            if cur_mm.0 < tgt_mm.0 {
                return Err(DistroError::DependencyError(format!(
                    "package '{}' cannot cross major version {} -> {} under \
                     minor-by-minor policy",
                    spec.name, cur_mm.0, tgt_mm.0
                )));
            }
            if cur_mm.0 == tgt_mm.0 && cur_mm.1 < tgt_mm.1 {
                let mut steps = Vec::new();
                let mut prev = cur.to_string();
                for minor in (cur_mm.1 + 1)..=tgt_mm.1 {
                    let entry = if minor == tgt_mm.1 {
                        spec.target_release()
                    } else {
                        spec.catalog
                            .iter()
                            .filter(|e| {
                                parse_major_minor(&e.version)
                                    == Some((tgt_mm.0, minor))
                            })
                            .max_by(|a, b| {
                                compare_versions(&a.version, &b.version)
                            })
                    }
                    .ok_or_else(|| {
                        DistroError::DependencyError(format!(
                            "package '{}' missing intermediate minor step \
                             {}.{minor} in catalog",
                            spec.name, tgt_mm.0
                        ))
                    })?;
                    if is_yanked(release, &spec.name, &entry.version) {
                        blocked_yanked
                            .push(format!("{}@{}", spec.name, entry.version));
                        return Ok(Vec::new());
                    }
                    steps.push((
                        Some(prev.clone()),
                        entry.version.clone(),
                        Some(entry.clone()),
                        format!(
                            "minor step {} {prev} -> {}",
                            spec.name, entry.version
                        ),
                    ));
                    prev.clone_from(&entry.version);
                }
                return Ok(steps);
            }
        }
    }

    let rel_entry = spec.target_release().cloned();
    let reason = match installed {
        Some(cur) => {
            format!("upgrade {} {cur} -> {}", spec.name, spec.version)
        }
        None => format!("install {} {}", spec.name, spec.version),
    };
    Ok(vec![(
        installed.map(str::to_string),
        spec.version.clone(),
        rel_entry,
        reason,
    )])
}

fn topo_sort_steps(
    nodes: &[StepNode],
    pkg_step_ids: &BTreeMap<String, Vec<usize>>,
    state: &ClusterPackageState,
) -> Result<Vec<usize>, DistroError> {
    let n = nodes.len();
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut indeg = vec![0usize; n];

    let mut add_edge = |from: usize, to: usize| {
        if from != to && adj[from].insert(to) {
            indeg[to] += 1;
        }
    };

    // 1. Intra-package monotonic step chain (v1 -> v2 -> ...).
    for ids in pkg_step_ids.values() {
        for pair in ids.windows(2) {
            add_edge(pair[0], pair[1]);
        }
    }

    // 2. Declarative pre_depends & depends constraints (package-level and
    //    release-step-level).
    for node in nodes {
        let mut constraints: Vec<&VersionConstraint> = node
            .spec
            .pre_depends
            .iter()
            .chain(&node.spec.depends)
            .collect();
        if let Some(entry) = &node.entry {
            constraints.extend(entry.pre_depends.iter().chain(&entry.depends));
        }

        for c in constraints {
            let cur_installed =
                state.installed.get(&c.package).map(|i| i.version.as_str());
            let cur_satisfies =
                cur_installed.is_some_and(|v| satisfies_constraint(v, c));

            if let Some(dep_ids) = pkg_step_ids.get(&c.package) {
                if let Some(&first_satisfying) = dep_ids.iter().find(|&&id| {
                    satisfies_constraint(&nodes[id].to_version, c)
                }) {
                    // Always order prerequisite step strictly before dependent
                    // step if not already satisfied, OR if it's a strict
                    // pre_depends on a package that is itself upgrading now.
                    let is_pre_dep = node
                        .spec
                        .pre_depends
                        .iter()
                        .chain(
                            node.entry
                                .iter()
                                .flat_map(|e| e.pre_depends.iter()),
                        )
                        .any(|p| p == c);
                    if !cur_satisfies || is_pre_dep {
                        add_edge(first_satisfying, node.id);
                    }
                } else if !cur_satisfies {
                    return Err(DistroError::DependencyError(format!(
                        "step '{}@{}' requires '{}' ({:?}), which no planned \
                         step satisfies",
                        node.pkg_name, node.to_version, c.package, c
                    )));
                }
            } else if !cur_satisfies {
                return Err(DistroError::DependencyError(format!(
                    "step '{}@{}' requires '{}' ({:?}), which is neither \
                     installed nor planned",
                    node.pkg_name, node.to_version, c.package, c
                )));
            }
        }
    }

    // Check `breaks` constraints against final planned/installed versions.
    check_breaks_conflicts(nodes, pkg_step_ids, state)?;

    // 3. Deterministic Kahn's algorithm with priority tie-breaking:
    //    OsApt -> HostDeb -> HostBinary (controllers-only before k3s) ->
    //    K8sManifest -> HelmChart -> NodeReboot.
    let mut ready: BTreeSet<(u8, u8, String, usize)> = BTreeSet::new();
    for (id, &d) in indeg.iter().enumerate() {
        if d == 0 {
            ready.insert(step_sort_key(&nodes[id]));
        }
    }

    let mut order = Vec::with_capacity(n);
    while let Some(key) = ready.pop_first() {
        let u = key.3;
        order.push(u);
        for &v in &adj[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                ready.insert(step_sort_key(&nodes[v]));
            }
        }
    }

    if order.len() != n {
        let cyclic: Vec<String> = nodes
            .iter()
            .filter(|nd| indeg[nd.id] > 0)
            .map(|nd| format!("{}@{}", nd.pkg_name, nd.to_version))
            .collect();
        return Err(DistroError::DependencyError(format!(
            "circular dependency detected among: {}",
            cyclic.join(", ")
        )));
    }
    Ok(order)
}

fn check_breaks_conflicts(
    nodes: &[StepNode],
    pkg_step_ids: &BTreeMap<String, Vec<usize>>,
    state: &ClusterPackageState,
) -> Result<(), DistroError> {
    let mut final_versions: BTreeMap<&str, &str> = state
        .installed
        .iter()
        .map(|(k, v)| (k.as_str(), v.version.as_str()))
        .collect();
    for (pkg, ids) in pkg_step_ids {
        if let Some(&last_id) = ids.last() {
            final_versions
                .insert(pkg.as_str(), nodes[last_id].to_version.as_str());
        }
    }
    for node in nodes {
        for brk in &node.spec.breaks {
            if let Some(&other_v) = final_versions.get(brk.package.as_str()) {
                if satisfies_constraint(other_v, brk) {
                    return Err(DistroError::DependencyError(format!(
                        "package '{}@{}' breaks '{}@{}'",
                        node.pkg_name, node.to_version, brk.package, other_v
                    )));
                }
            }
        }
    }
    Ok(())
}

fn step_sort_key(node: &StepNode) -> (u8, u8, String, usize) {
    let driver_rank = match node.spec.driver {
        PackageDriver::OsApt => 0,
        PackageDriver::HostDeb => 1,
        PackageDriver::HostBinary => 2,
        PackageDriver::K8sManifest => 3,
        PackageDriver::HelmChart => 4,
        PackageDriver::CliDeb => 5,
        PackageDriver::NodeReboot => 6,
    };
    let scope_rank = match node.spec.target_scope {
        TargetScope::AllNodes => 0,
        TargetScope::ControllersOnly => 1,
        TargetScope::ControllersFirstThenWorkers => 2,
        TargetScope::ClusterSingleton => 3,
        TargetScope::Workstation => 4,
    };
    (driver_rank, scope_rank, node.pkg_name.clone(), node.id)
}

fn is_yanked(release: &DistroRelease, pkg: &str, version: &str) -> bool {
    release
        .yanked
        .iter()
        .any(|y| y.package == pkg && y.version == version)
}

fn validate_catalog_invariants(
    merged: &BTreeMap<String, MergedPackageEntry>,
) -> Result<(), DistroError> {
    for (name, entry) in merged {
        let spec = &entry.spec;
        if spec.name != *name {
            return Err(DistroError::InvalidMetadata(format!(
                "package key '{name}' != spec.name '{}'",
                spec.name
            )));
        }
        if spec.phased_percent.is_some_and(|p| p > 100) {
            return Err(DistroError::InvalidMetadata(format!(
                "package '{name}' has invalid phased_percent"
            )));
        }
        if !matches!(
            spec.driver,
            PackageDriver::OsApt | PackageDriver::NodeReboot
        ) && spec.target_release().is_none()
        {
            return Err(DistroError::InvalidMetadata(format!(
                "package '{name}' target version '{}' missing from catalog",
                spec.version
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{
        ArtifactFormat, Channel, YankedVersion, SCHEMA_VERSION,
    };
    use chrono::{Duration, Utc};

    fn dummy_art(name: &str) -> BTreeMap<String, ArtifactRef> {
        let mut m = BTreeMap::new();
        m.insert(
            "amd64".into(),
            ArtifactRef {
                urls: vec![format!("https://example.invalid/{name}")],
                sha256: "a".repeat(64),
                size: Some(1234),
                format: ArtifactFormat::Binary,
            },
        );
        m
    }

    fn sample_release(min_ucloud: &str, phased: u8) -> DistroRelease {
        DistroRelease {
            schema_version: SCHEMA_VERSION,
            repo: "jgarzik/dist-ucloud".into(),
            channel: Channel::Stable,
            release_id: "2026.12.31-1".into(),
            serial: 1,
            published_at: Utc::now(),
            valid_until: Utc::now() + Duration::days(21),
            min_ucloud_version: min_ucloud.into(),
            phased_percent: phased,
            packages_index_path: "packages.json".into(),
            packages_index_sha256: "b".repeat(64),
            packages_index_size: 100,
            yanked: Vec::new(),
            advisories: Vec::new(),
        }
    }

    fn make_pkg(
        name: &str,
        version: &str,
        priority: PackagePriority,
        driver: PackageDriver,
        target_scope: TargetScope,
    ) -> PackageSpec {
        PackageSpec {
            name: name.into(),
            version: version.into(),
            summary: String::new(),
            priority,
            driver,
            target_scope,
            drain_policy: DrainPolicy::Never,
            quorum_gate: false,
            triggers_reboot: false,
            pre_depends: Vec::new(),
            depends: Vec::new(),
            breaks: Vec::new(),
            step_policy: StepPolicy::Direct,
            phased_percent: None,
            catalog: Vec::new(),
            os_spec: None,
            chart_name: None,
            k8s_namespace: None,
        }
    }

    fn min_dep(pkg: &str, min_v: &str) -> VersionConstraint {
        VersionConstraint {
            package: pkg.into(),
            min_version: Some(min_v.into()),
            max_version: None,
            exact_version: None,
        }
    }

    fn host_stack_packages() -> Vec<PackageSpec> {
        let mut os_pkg = make_pkg(
            "os-ubuntu-24.04",
            "24.04.2",
            PackagePriority::Essential,
            PackageDriver::OsApt,
            TargetScope::AllNodes,
        );
        os_pkg.triggers_reboot = true;
        os_pkg.os_spec = Some(OsPackageSpec {
            distro_id: "ubuntu".into(),
            codenames: vec!["noble".into()],
            required_apt_packages: vec![
                "open-iscsi".into(),
                "nfs-common".into(),
            ],
            kernel_modules: vec!["iscsi_tcp".into()],
            min_kernel: None,
        });

        let mut node_pkg = make_pkg(
            "ucloud-node",
            "0.3.0",
            PackagePriority::Essential,
            PackageDriver::HostDeb,
            TargetScope::ControllersFirstThenWorkers,
        );
        node_pkg.quorum_gate = true;
        node_pkg.pre_depends = vec![min_dep("os-ubuntu-24.04", "24.04")];
        node_pkg.catalog = vec![PackageReleaseEntry {
            version: "0.3.0".into(),
            pre_depends: Vec::new(),
            depends: Vec::new(),
            artifacts: dummy_art("ucloud-node"),
        }];

        let mut etcd_pkg = make_pkg(
            "ucloud-etcd",
            "v3.5.37",
            PackagePriority::Essential,
            PackageDriver::HostBinary,
            TargetScope::ControllersOnly,
        );
        etcd_pkg.quorum_gate = true;
        etcd_pkg.pre_depends = vec![min_dep("ucloud-node", "0.3.0")];
        etcd_pkg.catalog = vec![PackageReleaseEntry {
            version: "v3.5.37".into(),
            pre_depends: Vec::new(),
            depends: Vec::new(),
            artifacts: dummy_art("etcd"),
        }];

        let mut k3s_pkg = make_pkg(
            "k3s",
            "v1.35.12+k3s1",
            PackagePriority::Essential,
            PackageDriver::HostBinary,
            TargetScope::ControllersFirstThenWorkers,
        );
        k3s_pkg.drain_policy = DrainPolicy::Always;
        k3s_pkg.quorum_gate = true;
        k3s_pkg.step_policy = StepPolicy::MinorByMinor;
        k3s_pkg.pre_depends = vec![min_dep("ucloud-etcd", "v3.5.37")];
        k3s_pkg.catalog = ["v1.33.13+k3s2", "v1.34.13+k3s1", "v1.35.12+k3s1"]
            .into_iter()
            .map(|v| PackageReleaseEntry {
                version: v.into(),
                pre_depends: Vec::new(),
                depends: Vec::new(),
                artifacts: dummy_art(v),
            })
            .collect();

        vec![os_pkg, node_pkg, etcd_pkg, k3s_pkg]
    }

    fn full_stack_catalog() -> BTreeMap<String, MergedPackageEntry> {
        let mut cm_pkg = make_pkg(
            "cert-manager",
            "v1.22.0",
            PackagePriority::Essential,
            PackageDriver::K8sManifest,
            TargetScope::ClusterSingleton,
        );
        cm_pkg.k8s_namespace = Some("cert-manager".into());
        cm_pkg.catalog = vec![PackageReleaseEntry {
            version: "v1.22.0".into(),
            pre_depends: vec![min_dep("k3s", "1.34.0")],
            depends: Vec::new(),
            artifacts: dummy_art("cert-manager"),
        }];

        let mut lh_pkg = make_pkg(
            "longhorn",
            "1.13.1",
            PackagePriority::Standard,
            PackageDriver::HelmChart,
            TargetScope::ClusterSingleton,
        );
        lh_pkg.chart_name = Some("longhorn".into());
        lh_pkg.k8s_namespace = Some("longhorn-system".into());
        lh_pkg.step_policy = StepPolicy::MinorByMinor;
        lh_pkg.pre_depends = vec![min_dep("os-ubuntu-24.04", "24.04")];
        lh_pkg.catalog = vec![
            PackageReleaseEntry {
                version: "1.12.2".into(),
                pre_depends: Vec::new(),
                depends: Vec::new(),
                artifacts: dummy_art("longhorn-1.12"),
            },
            PackageReleaseEntry {
                version: "1.13.1".into(),
                pre_depends: vec![min_dep("k3s", "1.34.0")],
                depends: Vec::new(),
                artifacts: dummy_art("longhorn-1.13"),
            },
        ];

        host_stack_packages()
            .into_iter()
            .chain([cm_pkg, lh_pkg])
            .map(|spec| {
                (
                    spec.name.clone(),
                    MergedPackageEntry {
                        source_name: "official".into(),
                        source_priority: 500,
                        spec,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn solves_interleaved_multi_hop_upgrade_with_os_and_addon_gates() {
        let catalog = full_stack_catalog();
        let release = sample_release("0.3.0", 100);
        let mut state = ClusterPackageState {
            org_id: "org-1".into(),
            ..Default::default()
        };
        state.installed.insert(
            "os-ubuntu-24.04".into(),
            InstalledPackageInfo {
                version: "24.04.1".into(),
                ..Default::default()
            },
        );
        state.installed.insert(
            "ucloud-node".into(),
            InstalledPackageInfo {
                version: "0.3.0".into(),
                ..Default::default()
            },
        );
        state.installed.insert(
            "ucloud-etcd".into(),
            InstalledPackageInfo {
                version: "v3.5.17".into(),
                ..Default::default()
            },
        );
        state.installed.insert(
            "k3s".into(),
            InstalledPackageInfo {
                version: "v1.32.13+k3s1".into(),
                ..Default::default()
            },
        );
        state.installed.insert(
            "cert-manager".into(),
            InstalledPackageInfo {
                version: "v1.17.0".into(),
                ..Default::default()
            },
        );
        state.installed.insert(
            "longhorn".into(),
            InstalledPackageInfo {
                version: "1.11.3".into(),
                ..Default::default()
            },
        );

        let plan = solve_plan(
            &release,
            &catalog,
            &state,
            &SolveMode::UpgradeAll,
            PhasedPolicy::Enforce,
        )
        .expect("plan solves cleanly");

        let seq: Vec<String> = plan
            .phases
            .iter()
            .map(|p| {
                format!(
                    "{}@{}",
                    p.package,
                    p.to_version.as_deref().unwrap_or("-")
                )
            })
            .collect();

        let pos = |needle: &str| {
            seq.iter()
                .position(|s| s == needle)
                .unwrap_or_else(|| panic!("missing {needle} in {seq:?}"))
        };
        assert!(pos("os-ubuntu-24.04@24.04.2") < pos("longhorn@1.12.2"));
        assert!(pos("ucloud-etcd@v3.5.37") < pos("k3s@v1.33.13+k3s2"));
        assert!(pos("k3s@v1.33.13+k3s2") < pos("k3s@v1.34.13+k3s1"));
        assert!(pos("k3s@v1.34.13+k3s1") < pos("cert-manager@v1.22.0"));
        assert!(pos("k3s@v1.34.13+k3s1") < pos("longhorn@1.13.1"));
        assert!(pos("longhorn@1.12.2") < pos("longhorn@1.13.1"));
        assert!(pos("k3s@v1.34.13+k3s1") < pos("k3s@v1.35.12+k3s1"));
    }

    #[test]
    fn splits_self_upgrade_first_when_below_min_ucloud_version() {
        let catalog = full_stack_catalog();
        let release = sample_release("0.3.0", 100);
        let mut state = ClusterPackageState {
            org_id: "org-1".into(),
            ..Default::default()
        };
        state.installed.insert(
            "ucloud-node".into(),
            InstalledPackageInfo {
                version: "0.2.2".into(),
                ..Default::default()
            },
        );

        let plan = solve_plan(
            &release,
            &catalog,
            &state,
            &SolveMode::UpgradeAll,
            PhasedPolicy::Enforce,
        )
        .unwrap();
        assert!(plan.requires_self_upgrade_first);
        assert_eq!(plan.phases.len(), 1);
        assert_eq!(plan.phases[0].package, "ucloud-node");
        assert_eq!(plan.phases[0].to_version.as_deref(), Some("0.3.0"));
    }

    #[test]
    fn enforces_phased_rollout_yanked_recall_and_essential_removal_guard() {
        let catalog = full_stack_catalog();
        let mut release = sample_release("0.3.0", 0);
        let mut state = ClusterPackageState {
            org_id: "org-1".into(),
            ..Default::default()
        };
        state.installed.insert(
            "ucloud-node".into(),
            InstalledPackageInfo {
                version: "0.3.0".into(),
                ..Default::default()
            },
        );

        // Phased 0% defers upgrade when Enforced.
        let deferred = solve_plan(
            &release,
            &catalog,
            &state,
            &SolveMode::UpgradeAll,
            PhasedPolicy::Enforce,
        )
        .unwrap();
        assert!(deferred.deferred_by_phased_rollout);
        assert_eq!(deferred.phases, Vec::new());

        // Yanked target is rejected even with ForceOptIn.
        release.phased_percent = 100;
        release.yanked.push(YankedVersion {
            package: "ucloud-etcd".into(),
            version: "v3.5.37".into(),
            reason: "CVE regression".into(),
        });
        assert!(matches!(
            solve_plan(
                &release,
                &catalog,
                &state,
                &SolveMode::UpgradeAll,
                PhasedPolicy::ForceOptIn,
            ),
            Err(DistroError::PolicyViolation(_))
        ));

        // Essential package cannot be removed.
        assert!(matches!(
            solve_plan(
                &release,
                &catalog,
                &state,
                &SolveMode::RemovePackage("k3s".into()),
                PhasedPolicy::ForceOptIn,
            ),
            Err(DistroError::PolicyViolation(_))
        ));
    }

    #[test]
    fn detects_circular_dependencies() {
        let mut catalog = BTreeMap::new();
        for (name, dep) in [("pkg-a", "pkg-b"), ("pkg-b", "pkg-a")] {
            catalog.insert(
                name.into(),
                MergedPackageEntry {
                    source_name: "official".into(),
                    source_priority: 500,
                    spec: PackageSpec {
                        name: name.into(),
                        version: "2.0.0".into(),
                        summary: String::new(),
                        priority: PackagePriority::Essential,
                        driver: PackageDriver::K8sManifest,
                        target_scope: TargetScope::ClusterSingleton,
                        drain_policy: DrainPolicy::Never,
                        quorum_gate: false,
                        triggers_reboot: false,
                        pre_depends: vec![VersionConstraint {
                            package: dep.into(),
                            min_version: Some("2.0.0".into()),
                            max_version: None,
                            exact_version: None,
                        }],
                        depends: Vec::new(),
                        breaks: Vec::new(),
                        step_policy: StepPolicy::Direct,
                        phased_percent: None,
                        catalog: vec![PackageReleaseEntry {
                            version: "2.0.0".into(),
                            pre_depends: Vec::new(),
                            depends: Vec::new(),
                            artifacts: dummy_art(name),
                        }],
                        os_spec: None,
                        chart_name: None,
                        k8s_namespace: None,
                    },
                },
            );
        }

        let release = sample_release("0.1.0", 100);
        let state = ClusterPackageState::default();
        assert!(matches!(
            solve_plan(
                &release,
                &catalog,
                &state,
                &SolveMode::UpgradeAll,
                PhasedPolicy::ForceOptIn,
            ),
            Err(DistroError::DependencyError(msg)) if msg.contains("circular")
        ));
    }

    #[test]
    fn include_os_plans_apt_reconcile_on_newer_ubuntu_point_release() {
        let catalog = full_stack_catalog();
        let release = sample_release("0.3.0", 100);
        let mut state = ClusterPackageState {
            org_id: "org-1".into(),
            ..Default::default()
        };
        for (pkg, ver) in [
            ("os-ubuntu-24.04", "24.04.3"),
            ("ucloud-node", "0.3.0"),
            ("ucloud-etcd", "v3.5.37"),
            ("k3s", "v1.35.12+k3s1"),
            ("cert-manager", "v1.22.0"),
            ("longhorn", "1.13.1"),
        ] {
            state.installed.insert(
                pkg.into(),
                InstalledPackageInfo {
                    version: ver.into(),
                    ..Default::default()
                },
            );
        }

        let plan = solve_plan(
            &release,
            &catalog,
            &state,
            &SolveMode::UpgradeIncludeOs,
            PhasedPolicy::ForceOptIn,
        )
        .expect("include-os should reconcile newer Ubuntu point releases");
        assert!(
            plan.phases.iter().any(|p| p.package == "os-ubuntu-24.04"),
            "expected OsApt phase even when host 24.04.3 > catalog 24.04.2: \
             {:?}",
            plan.phases
        );
        assert!(
            plan.phases.iter().any(|p| p.package == "node-reboot"),
            "expected coordinated node-reboot phase after OsApt"
        );
    }

    #[test]
    fn combine_source_releases_preserves_official_yanks_under_higher_overlay()
    {
        let overlay_src = DistroSource {
            name: "overlay".into(),
            base_url: "https://overlay.example.invalid".into(),
            channel: Channel::Stable,
            priority: 700,
            enabled: true,
            trust: crate::TrustPolicy::InsecureLocalTest {
                repo: "overlay/dist".into(),
            },
        };
        let official_src = crate::default_official_source(Channel::Stable);

        let overlay_rel = sample_release("0.2.2", 100);
        let mut official_rel = sample_release("0.3.0", 50);
        official_rel.yanked.push(YankedVersion {
            package: "k3s".into(),
            version: "v1.35.12+k3s1".into(),
            reason: "CVE regression".into(),
        });

        let combined = combine_source_releases(&[
            (&overlay_src, &overlay_rel),
            (&official_src, &official_rel),
        ])
        .expect("combined release");
        assert_eq!(combined.min_ucloud_version, "0.3.0");
        assert_eq!(combined.phased_percent, 50);
        assert!(
            combined
                .yanked
                .iter()
                .any(|y| y.package == "k3s" && y.version == "v1.35.12+k3s1"),
            "higher-priority overlay must not erase official yanks"
        );
    }

    #[test]
    fn refuses_planning_host_package_when_live_version_is_unknown() {
        let catalog = full_stack_catalog();
        let release = sample_release("0.3.0", 100);
        let mut state = ClusterPackageState {
            org_id: "org-1".into(),
            ..Default::default()
        };
        state.installed.insert(
            "ucloud-node".into(),
            InstalledPackageInfo {
                version: "0.3.0".into(),
                ..Default::default()
            },
        );
        state.unknown_host_packages.insert("k3s".into());

        let res = solve_plan(
            &release,
            &catalog,
            &state,
            &SolveMode::UpgradeAll,
            PhasedPolicy::ForceOptIn,
        );
        assert!(
            matches!(res, Err(DistroError::PolicyViolation(ref m)) if m.contains("k3s")),
            "expected PolicyViolation refusing unknown k3s version, got {res:?}"
        );
    }
}
