//! Apt-style Cluster Distribution CLI (`clu pkg ...`, `clu update`,
//! `clu upgrade`, `clu pkg self-update`, and `clu pkg archive`).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use sha2::{Digest, Sha256};
use ucloud_api::{
    build_public_https_client, AddDistroSourceRequest,
    DistroPackageDetailResponse, DistroPackagesResponse, DistroPlanResponse,
    DistroSourcesResponse, DistroTransaction, DistroTransactionState,
    DistroTransactionStatusResponse, DistroUpdateRequest,
    DistroUpdateResponse, DistroUpgradeRequest, OfflineArchiveBundle,
    SetDistroChannelRequest, SetPackageConfigRequest,
};
use ucloud_distro::{
    compare_versions, default_official_source, merge_sources,
    sign_release_dual_key, solve_plan, validate_safe_relative_filename,
    verify_release_and_index, verify_release_only, Channel,
    ClusterPackageState, DistroRelease, DistroSource, InstalledPackageInfo,
    PackageIndex, PhasedPolicy, ReleaseSignature, SigstoreBundle, SolveMode,
    TrustPolicy, VerifyOptions,
};
use ucloud_pki::DualCmsSignature;

use crate::client::CluClient;
use crate::context::load_active_context;

/// Refreshes the cluster's verified distribution index (`clu update` /
/// `clu pkg update`).
pub async fn cmd_pkg_update(
    org: Option<&str>,
    endpoint: Option<String>,
    source: Option<String>,
    from_dir: Option<&Path>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;

    let offline_bundle = if let Some(dir) = from_dir {
        Some(read_offline_bundle(
            dir,
            source.as_deref().unwrap_or("official"),
        )?)
    } else {
        None
    };

    let req = DistroUpdateRequest {
        source_name: source,
        offline_bundle: offline_bundle.clone(),
    };
    let resp: DistroUpdateResponse =
        match client.post_json("/v1/distro/update", &req).await {
            Ok(r) => r,
            Err(err) if is_not_found_err(&err) => {
                bail!(
                    "controller does not yet support Cluster Distribution \
                     (/v1/distro/update); run `clu sudo clu upgrade` first \
                     to upgrade the cluster to v0.3.0+"
                );
            }
            Err(err) => return Err(err),
        };

    if let (Some(dir), Some(bundle)) = (from_dir, &offline_bundle) {
        let uploaded = upload_offline_artifacts(
            &client,
            dir,
            &bundle.packages_index_json,
        )
        .await?;
        if uploaded > 0 {
            println!(
                "Uploaded {uploaded} offline artifact(s) to Cluster 0 cache."
            );
        }
    }

    for src in &resp.updated_sources {
        println!("Hit/Updated source: {src}");
    }
    if let Some(rel) = &resp.active_release {
        println!(
            "Active release: {} (channel={}, serial={}, valid_until={})",
            rel.release_id,
            rel.channel,
            rel.serial,
            rel.valid_until.format("%Y-%m-%d %H:%MZ")
        );
        for adv in &rel.advisories {
            println!(
                "  Advisory [{}] {:?}: {} ({})",
                adv.id,
                adv.severity,
                adv.summary,
                adv.packages.join(", ")
            );
        }
    }
    for warn in &resp.warnings {
        eprintln!("Warning: {warn}");
    }
    if resp.upgradable_count == 0 {
        println!("All cluster packages are up to date.");
    } else {
        println!(
            "{} package(s) can be upgraded. Run `clu upgrade --check` to preview.",
            resp.upgradable_count
        );
    }
    Ok(())
}

/// Lists packages in the active Cluster Distribution (`clu pkg list`).
pub async fn cmd_pkg_list(
    org: Option<&str>,
    endpoint: Option<String>,
    upgradable_only: bool,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect_standing(ctx, endpoint).await?;
    let resp: DistroPackagesResponse =
        client.get_json_standing("/v1/distro/packages").await?;

    if let Some(rel) = &resp.release {
        println!(
            "Distribution: {} ({}, serial {})\n",
            rel.release_id, rel.channel, rel.serial
        );
    }
    let mut rows = Vec::new();
    for pkg in &resp.packages {
        if upgradable_only && !pkg.upgradable {
            continue;
        }
        let state = if pkg.held {
            "held"
        } else if pkg.upgradable {
            "upgradable"
        } else if pkg.installed_version.is_some() {
            "installed"
        } else {
            "available"
        };
        let installed = pkg
            .installed_version
            .as_deref()
            .map_or("-", format_installed_version);
        rows.push(vec![
            pkg.name.clone(),
            installed.to_string(),
            pkg.candidate_version.as_deref().unwrap_or("-").to_string(),
            format!("{:?}", pkg.priority).to_ascii_lowercase(),
            state.to_string(),
        ]);
    }
    crate::format::print_table(
        &["PACKAGE", "INSTALLED", "CANDIDATE", "PRIORITY", "STATE"],
        &rows,
    );
    Ok(())
}

/// Prints detailed package metadata, dependencies, and config (`clu pkg info`).
pub async fn cmd_pkg_info(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
) -> Result<()> {
    validate_cli_pkg_name(name)?;
    let ctx = load_active_context(org)?;
    let client = CluClient::connect_standing(ctx, endpoint).await?;
    let path = format!("/v1/distro/packages/{name}");
    let detail: DistroPackageDetailResponse =
        client.get_json_standing(&path).await?;

    println!("Package:     {name}");
    if let Some(src) = &detail.source_name {
        println!("Source:      {src}");
    }
    if let Some(inst) = &detail.installed {
        println!(
            "Installed:   {}{}",
            format_installed_version(&inst.version),
            if inst.held { " [HELD]" } else { "" }
        );
    } else {
        println!("Installed:   (not installed)");
    }
    if let Some(spec) = &detail.spec {
        println!("Candidate:   {}", spec.version);
        println!("Priority:    {:?}", spec.priority);
        println!("Driver:      {:?}", spec.driver);
        println!("Scope:       {:?}", spec.target_scope);
        println!("Summary:     {}", spec.summary);
        if !spec.pre_depends.is_empty() {
            let deps: Vec<String> =
                spec.pre_depends.iter().map(format_constraint).collect();
            println!("Pre-Depends: {}", deps.join(", "));
        }
        if !spec.depends.is_empty() {
            let deps: Vec<String> =
                spec.depends.iter().map(format_constraint).collect();
            println!("Depends:     {}", deps.join(", "));
        }
    }
    if !detail.config.is_empty() {
        println!(
            "Config:      {}",
            serde_json::to_string_pretty(&detail.config)?
        );
    }
    Ok(())
}

/// Installs an optional/standard cluster package (`clu pkg install`).
pub async fn cmd_pkg_install(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
    no_wait: bool,
) -> Result<()> {
    validate_cli_pkg_name(name)?;
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let path = format!("/v1/distro/packages/{name}/install");
    let tx: DistroTransaction = client.post_empty(&path).await?;
    println!("Started install transaction {} for `{name}`", tx.tx_id);
    if !no_wait {
        watch_distro_transaction(&client).await?;
    }
    Ok(())
}

/// Removes a non-essential cluster package (`clu pkg remove`).
pub async fn cmd_pkg_remove(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
    no_wait: bool,
) -> Result<()> {
    validate_cli_pkg_name(name)?;
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let path = format!("/v1/distro/packages/{name}/remove");
    let tx: DistroTransaction = client.post_empty(&path).await?;
    println!("Started removal transaction {} for `{name}`", tx.tx_id);
    if !no_wait {
        watch_distro_transaction(&client).await?;
    }
    Ok(())
}

/// Holds or unholds a package (`clu pkg hold` / `clu pkg unhold`).
pub async fn cmd_pkg_hold(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
    hold: bool,
) -> Result<()> {
    validate_cli_pkg_name(name)?;
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let action = if hold { "hold" } else { "unhold" };
    let path = format!("/v1/distro/packages/{name}/{action}");
    let _detail: DistroPackageDetailResponse =
        client.post_empty(&path).await?;
    println!(
        "Package `{name}` {}",
        if hold { "held." } else { "unheld." }
    );
    Ok(())
}

/// Updates per-package configuration overrides (`clu pkg config`).
pub async fn cmd_pkg_config(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
    pairs: &[String],
    unset: &[String],
) -> Result<()> {
    validate_cli_pkg_name(name)?;
    if pairs.is_empty() && unset.is_empty() {
        bail!("specify at least one --set key=value or --unset key");
    }
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let mut values = BTreeMap::new();
    for pair in pairs {
        let Some((k, v)) = pair.split_once('=') else {
            bail!("invalid --set '{pair}' (expected key=value)");
        };
        let parsed = serde_json::from_str::<serde_json::Value>(v)
            .unwrap_or_else(|_| serde_json::Value::String(v.to_string()));
        values.insert(k.to_string(), parsed);
    }
    let path = format!("/v1/distro/packages/{name}/config");
    let detail: DistroPackageDetailResponse = client
        .post_json(
            &path,
            &SetPackageConfigRequest {
                values,
                unset: unset.to_vec(),
            },
        )
        .await?;
    println!("Updated config overrides for `{name}`.");
    if !detail.config.is_empty() {
        println!("{}", serde_json::to_string_pretty(&detail.config)?);
    }
    Ok(())
}

/// Lists configured distribution sources (`clu pkg repo list`).
pub async fn cmd_repo_list(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect_standing(ctx, endpoint).await?;
    let resp: DistroSourcesResponse =
        client.get_json_standing("/v1/distro/sources").await?;

    let mut rows = Vec::new();
    for entry in &resp.sources {
        let trust = match &entry.source.trust {
            TrustPolicy::SigstoreOidc { repo, .. } => {
                format!("sigstore:{repo}")
            }
            TrustPolicy::UcloudDualKey { repo, .. } => {
                format!("dual-key:{repo}")
            }
            TrustPolicy::InsecureLocalTest { repo } => {
                format!("local-test:{repo}")
            }
        };
        rows.push(vec![
            entry.source.name.clone(),
            entry.source.channel.as_str().to_string(),
            entry.source.priority.to_string(),
            entry.state.last_seen_serial.to_string(),
            entry.source.base_url.clone(),
            trust,
        ]);
    }
    crate::format::print_table(
        &["NAME", "CHANNEL", "PRIO", "SERIAL", "URL", "TRUST"],
        &rows,
    );
    if let Some(warn) = &resp.health_warning {
        eprintln!("\nHealth warning: {warn}");
    }
    Ok(())
}

/// Switches a source's channel (`clu pkg repo set-channel`).
pub async fn cmd_repo_set_channel(
    org: Option<&str>,
    endpoint: Option<String>,
    source_name: Option<String>,
    channel: Channel,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let req = SetDistroChannelRequest {
        source_name,
        channel,
    };
    let _resp: DistroSourcesResponse =
        client.post_json("/v1/distro/channel", &req).await?;
    println!(
        "Switched channel to `{channel}`. Run `clu sudo clu update` to refresh."
    );
    Ok(())
}

/// Adds or replaces a custom distribution source (`clu pkg repo add`).
#[allow(clippy::too_many_arguments)]
pub async fn cmd_repo_add(
    org: Option<&str>,
    endpoint: Option<String>,
    name: String,
    base_url: String,
    channel: Channel,
    priority: i32,
    sigstore_repo: Option<String>,
    sigstore_workflow: String,
    sigstore_ref: String,
    dual_key_file: Option<&Path>,
) -> Result<()> {
    let trust = if let Some(path) = dual_key_file {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let pk: ucloud_pki::DualRootPublicKey =
            serde_json::from_str(&raw).context("parsing DualRootPublicKey")?;
        TrustPolicy::UcloudDualKey {
            repo: sigstore_repo.unwrap_or_else(|| name.clone()),
            public_keys: vec![pk],
        }
    } else if let Some(repo) = sigstore_repo {
        TrustPolicy::SigstoreOidc {
            repo,
            workflow: sigstore_workflow,
            git_ref: sigstore_ref,
        }
    } else {
        bail!("specify either --sigstore-repo or --dual-key-file");
    };

    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let req = AddDistroSourceRequest {
        source: DistroSource {
            name: name.clone(),
            base_url,
            channel,
            priority,
            enabled: true,
            trust,
        },
    };
    let _resp: DistroSourcesResponse =
        client.post_json("/v1/distro/sources", &req).await?;
    println!("Added distro source `{name}`.");
    Ok(())
}

/// Removes a custom distribution source (`clu pkg repo remove`).
pub async fn cmd_repo_remove(
    org: Option<&str>,
    endpoint: Option<String>,
    name: &str,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let path = format!("/v1/distro/sources/{name}");
    let _resp: DistroSourcesResponse = client.delete_json(&path).await?;
    println!("Removed distro source `{name}`.");
    Ok(())
}

/// Options controlling a solver-driven Cluster Distribution upgrade.
pub struct DistroUpgradeOpts<'a> {
    pub org: Option<&'a str>,
    pub endpoint: Option<String>,
    pub check_only: bool,
    pub include_os: bool,
    pub force_phased: bool,
    pub drain: Option<bool>,
    pub no_wait: bool,
}

/// Previews or executes a solver-driven Cluster Distribution upgrade.
/// Returns `Ok(false)` when talking to a pre-0.3.0 controller lacking
/// `/v1/distro/*` so the caller can fall back seamlessly to the v0.2.2 bridge.
pub async fn try_distro_upgrade(opts: DistroUpgradeOpts<'_>) -> Result<bool> {
    let ctx = load_active_context(opts.org)?;
    if opts.check_only {
        let client = CluClient::connect_standing(ctx, opts.endpoint).await?;
        let path = format!(
            "/v1/distro/plan?include_os={}&force_phased={}",
            opts.include_os, opts.force_phased
        );
        let resp: DistroPlanResponse =
            match client.get_json_standing(&path).await {
                Ok(r) => r,
                Err(err) if is_not_found_err(&err) => return Ok(false),
                Err(err) => return Err(err),
            };
        print_distro_plan(&resp);
        return Ok(true);
    }

    let client = CluClient::connect(ctx, opts.endpoint).await?;
    let req = DistroUpgradeRequest {
        include_os: opts.include_os,
        force_phased: opts.force_phased,
        drain_nodes: opts.drain,
    };
    let tx: DistroTransaction =
        match client.post_json("/v1/distro/upgrade", &req).await {
            Ok(t) => t,
            Err(err) if is_not_found_err(&err) => return Ok(false),
            Err(err) => return Err(err),
        };

    if tx.state == DistroTransactionState::Completed && tx.phases.is_empty() {
        println!(
            "Cluster is already converged with release {}.",
            tx.release_id
        );
        return Ok(true);
    }
    println!(
        "Started Cluster Distribution transaction {} ({} phase(s), release {})",
        tx.tx_id,
        tx.phases.len(),
        tx.release_id
    );
    if !opts.no_wait {
        watch_distro_transaction(&client).await?;
    }
    Ok(true)
}

/// Prints active/last Cluster Distribution transaction status (`clu upgrade status`).
pub async fn try_distro_tx_status(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<bool> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect_standing(ctx, endpoint).await?;
    let resp: DistroTransactionStatusResponse = match client
        .get_json_standing("/v1/distro/transactions/status")
        .await
    {
        Ok(r) => r,
        Err(err) if is_not_found_err(&err) => return Ok(false),
        Err(err) => return Err(err),
    };
    for node in &resp.awaiting_catch_up {
        match &node.blocked {
            None => println!("{} upgrades when it reconnects.", node.hostname),
            Some(why) => println!(
                "{} missed an upgrade and is held back: {why}.",
                node.hostname
            ),
        }
    }
    if let Some(tx) = &resp.active {
        print_transaction(tx, "Active");
        print_waiting_for(&resp);
        return Ok(true);
    }
    // If a legacy upgrade plan is currently active, let the legacy status
    // handler display it rather than hiding it behind a finished distro tx.
    if let Ok(Some(legacy)) = client
        .try_get_json_standing::<ucloud_api::UpgradeStatusResponse>(
            "/v1/upgrades/status",
        )
        .await
    {
        if legacy.active_plan.is_some() {
            return Ok(false);
        }
    }
    if let Some(tx) = &resp.last {
        print_transaction(tx, "Last");
        return Ok(true);
    }
    Ok(false)
}

/// Retries a paused Cluster Distribution transaction (`clu upgrade retry`).
pub async fn try_distro_tx_retry(
    org: Option<&str>,
    endpoint: Option<String>,
    no_wait: bool,
) -> Result<bool> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let tx: DistroTransaction =
        match client.post_empty("/v1/distro/transactions/retry").await {
            Ok(t) => t,
            Err(err) if is_no_active_distro_tx_err(&err) => return Ok(false),
            Err(err) => return Err(err),
        };
    println!("Resumed transaction {}.", tx.tx_id);
    if !no_wait {
        watch_distro_transaction(&client).await?;
    }
    Ok(true)
}

/// Aborts an active/paused Cluster Distribution transaction (`clu upgrade abort`).
pub async fn try_distro_tx_abort(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<bool> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let tx: DistroTransaction =
        match client.post_empty("/v1/distro/transactions/abort").await {
            Ok(t) => t,
            Err(err) if is_no_active_distro_tx_err(&err) => return Ok(false),
            Err(err) => return Err(err),
        };
    println!("Aborted transaction {}.", tx.tx_id);
    Ok(true)
}

/// Seeds the Cluster Distribution index right after `clu bootstrap`.
pub async fn seed_bootstrap_distro(
    client: &CluClient,
    channel: Option<Channel>,
    distro_dir: Option<&Path>,
) -> Result<()> {
    if let Some(ch) = channel {
        let _: DistroSourcesResponse = client
            .post_json(
                "/v1/distro/channel",
                &SetDistroChannelRequest {
                    source_name: Some("official".into()),
                    channel: ch,
                },
            )
            .await?;
    }
    let offline_bundle = if let Some(dir) = distro_dir {
        Some(read_offline_bundle(dir, "official")?)
    } else {
        None
    };
    let _: DistroUpdateResponse = client
        .post_json(
            "/v1/distro/update",
            &DistroUpdateRequest {
                source_name: Some("official".into()),
                offline_bundle: offline_bundle.clone(),
            },
        )
        .await?;
    if let (Some(dir), Some(bundle)) = (distro_dir, &offline_bundle) {
        let _ =
            upload_offline_artifacts(client, dir, &bundle.packages_index_json)
                .await?;
    }
    Ok(())
}

const MAX_SELF_UPDATE_META_BYTES: usize = 4 * 1024 * 1024;
const MAX_SELF_UPDATE_DEB_BYTES: usize = 128 * 1024 * 1024;

/// Checks or downloads a Sigstore-verified `ucloud-cli` update
/// (`clu pkg self-update`).
pub async fn cmd_pkg_self_update(
    channel: Channel,
    base_url: Option<String>,
    check_only: bool,
) -> Result<()> {
    let mut source = default_official_source(channel);
    if let Some(url) = base_url {
        source.base_url = url;
    }
    let client = build_public_https_client(true, Duration::from_secs(30))
        .context("building HTTPS client")?;
    let verified = fetch_verified_official_archive(&client, &source).await?;
    let cli_pkg = verified
        .index
        .find("ucloud-cli")
        .context("ucloud-cli package missing from distribution index")?;

    let current = env!("CARGO_PKG_VERSION");
    println!(
        "Current clu: {current} | Candidate ({channel}): {}",
        cli_pkg.version
    );
    if compare_versions(current, &cli_pkg.version) != std::cmp::Ordering::Less
    {
        println!("clu is already up to date.");
        return Ok(());
    }
    if check_only {
        println!("Run `clu pkg self-update --channel {channel}` to download.");
        return Ok(());
    }

    validate_cli_version_token(&cli_pkg.version)?;
    let arch = local_deb_arch();
    let art = cli_pkg
        .target_release()
        .and_then(|e| e.artifacts.get(arch))
        .with_context(|| format!("ucloud-cli has no artifact for {arch}"))?;
    let url = art.urls.first().context("artifact has no download URL")?;
    let deb_resp = client.get(url).send().await?.error_for_status()?;
    let cap = usize::try_from(
        art.size
            .unwrap_or(
                u64::try_from(MAX_SELF_UPDATE_DEB_BYTES).unwrap_or(u64::MAX),
            )
            .min(u64::try_from(MAX_SELF_UPDATE_DEB_BYTES).unwrap_or(u64::MAX)),
    )
    .unwrap_or(MAX_SELF_UPDATE_DEB_BYTES);
    let deb_bytes = read_bounded_cli_bytes(deb_resp, cap).await?;
    if let Some(expected_size) = art.size {
        if u64::try_from(deb_bytes.len()).unwrap_or(u64::MAX) != expected_size
        {
            bail!(
                "ucloud-cli size mismatch: expected {expected_size}, got {}",
                deb_bytes.len()
            );
        }
    }
    let actual_sha = hex::encode(Sha256::digest(&deb_bytes));
    if actual_sha != art.sha256 {
        bail!(
            "ucloud-cli SHA-256 mismatch: expected {}, got {actual_sha}",
            art.sha256
        );
    }
    let out_path = write_private_download(
        &format!("ucloud-cli_{}_{arch}.deb", cli_pkg.version),
        &deb_bytes,
    )?;
    println!(
        "Verified ucloud-cli {} (Sigstore OIDC + SHA-256) saved to:\n  {}\n\
         Install with: sudo dpkg -i {}",
        cli_pkg.version,
        out_path.display(),
        out_path.display()
    );
    Ok(())
}

async fn fetch_verified_official_archive(
    client: &reqwest::Client,
    source: &DistroSource,
) -> Result<ucloud_distro::VerifiedArchive> {
    let rel_resp = client
        .get(source.release_url())
        .send()
        .await?
        .error_for_status()?;
    let rel_bytes =
        read_bounded_cli_bytes(rel_resp, MAX_SELF_UPDATE_META_BYTES).await?;
    let sig_url = source
        .signature_url()
        .context("official source missing signature URL")?;
    let sig_resp = client.get(&sig_url).send().await?.error_for_status()?;
    let sig_bytes =
        read_bounded_cli_bytes(sig_resp, MAX_SELF_UPDATE_META_BYTES).await?;
    let sig_bundle: SigstoreBundle = serde_json::from_slice(&sig_bytes)
        .context("parsing Release.json.sigstore.json")?;

    let opts = VerifyOptions::strict(Utc::now(), 0);
    let (verified_rel, _) = verify_release_only(
        source,
        &rel_bytes,
        ReleaseSignature::Sigstore(&sig_bundle),
        &opts,
    )?;
    let idx_resp = client
        .get(source.packages_index_url(&verified_rel))
        .send()
        .await?
        .error_for_status()?;
    let idx_bytes =
        read_bounded_cli_bytes(idx_resp, MAX_SELF_UPDATE_META_BYTES).await?;

    Ok(verify_release_and_index(
        source,
        &rel_bytes,
        ReleaseSignature::Sigstore(&sig_bundle),
        &idx_bytes,
        &opts,
    )?)
}

async fn read_bounded_cli_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
            bail!("response size {len} exceeds limit {max_bytes}");
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("streamed response exceeds limit {max_bytes}");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn write_private_download(
    filename: &str,
    bytes: &[u8],
) -> Result<std::path::PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|h| std::path::PathBuf::from(h).join(".cache"))
        })
        .context("cannot determine private download cache directory")?;
    let dir = base.join("ucloud").join("downloads");
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let out = dir.join(filename);
    let _ = std::fs::remove_file(&out);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&out)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(out)
}

/// Validates a local `dist-ucloud` archive directory against the real Rust
/// solver across a matrix of baseline cluster states (`clu pkg archive check`).
pub fn cmd_archive_check(dir: &Path, channel: Channel) -> Result<()> {
    let ch_dir = resolve_channel_dir(dir, channel);
    let rel_bytes =
        std::fs::read(ch_dir.join("Release.json")).with_context(|| {
            format!("reading {}/Release.json", ch_dir.display())
        })?;
    let rel: DistroRelease = serde_json::from_slice(&rel_bytes)?;
    validate_safe_relative_filename(&rel.packages_index_path)?;
    let idx_bytes = std::fs::read(ch_dir.join(&rel.packages_index_path))
        .with_context(|| {
            format!("reading {}/{}", ch_dir.display(), rel.packages_index_path)
        })?;
    let actual_sha = hex::encode(Sha256::digest(&idx_bytes));
    if actual_sha != rel.packages_index_sha256
        || u64::try_from(idx_bytes.len()).unwrap_or(0)
            != rel.packages_index_size
    {
        bail!("packages.json size/SHA-256 mismatch against Release.json");
    }
    let index: PackageIndex = serde_json::from_slice(&idx_bytes)?;
    let src = default_official_source(channel);
    let merged = merge_sources(&[(&src, &index)]);

    let scenarios = [
        (
            "fresh-v0.2.2-k3s-1.31",
            "0.2.2",
            "v3.5.17",
            "v1.31.6+k3s1",
            "1.11.3",
        ),
        (
            "mid-k3s-1.33",
            "0.2.2",
            "v3.5.37",
            "v1.33.13+k3s2",
            "1.12.2",
        ),
        (
            "current-k3s-1.37",
            "0.2.2",
            "v3.5.37",
            "v1.37.4+k3s1",
            "1.13.1",
        ),
    ];
    for (label, node_v, etcd_v, k3s_v, lh_v) in scenarios {
        let st = build_scenario_state(label, node_v, etcd_v, k3s_v, lh_v);
        let plan = solve_plan(
            &rel,
            &merged,
            &st,
            &SolveMode::UpgradeAll,
            PhasedPolicy::ForceOptIn,
        )?;
        println!(
            "OK scenario {label}: {} phase(s) solved cleanly",
            plan.phases.len()
        );
    }
    Ok(())
}

fn build_scenario_state(
    label: &str,
    node_v: &str,
    etcd_v: &str,
    k3s_v: &str,
    lh_v: &str,
) -> ClusterPackageState {
    let mut installed = BTreeMap::new();
    for (pkg, ver) in [
        ("os-ubuntu-24.04", "24.04.1"),
        ("ucloud-node", node_v),
        ("ucloud-etcd", etcd_v),
        ("k3s", k3s_v),
        ("cert-manager", "v1.17.0"),
        ("longhorn", lh_v),
    ] {
        installed.insert(
            pkg.into(),
            InstalledPackageInfo {
                version: ver.into(),
                ..Default::default()
            },
        );
    }
    ClusterPackageState {
        org_id: format!("ci-{label}"),
        installed,
        held_packages: std::collections::BTreeSet::new(),
        unknown_host_packages: std::collections::BTreeSet::new(),
        reboot_required_nodes: Vec::new(),
    }
}

/// Cryptographically verifies a local archive directory using Sigstore OIDC or
/// native P-384 + ML-DSA-87 dual signatures (`clu pkg archive verify`).
pub fn cmd_archive_verify(
    dir: &Path,
    channel: Channel,
    repo: String,
    workflow: String,
    git_ref: String,
    dual_key_file: Option<&Path>,
) -> Result<()> {
    let ch_dir = resolve_channel_dir(dir, channel);
    let rel_bytes = std::fs::read(ch_dir.join("Release.json"))?;
    let preview: DistroRelease = serde_json::from_slice(&rel_bytes)?;
    validate_safe_relative_filename(&preview.packages_index_path)?;
    let idx_bytes = std::fs::read(ch_dir.join(&preview.packages_index_path))?;

    let (source, sigstore_b, dual_s): (
        DistroSource,
        Option<SigstoreBundle>,
        Option<DualCmsSignature>,
    ) = if let Some(pk_path) = dual_key_file {
        let pk: ucloud_pki::DualRootPublicKey =
            serde_json::from_str(&std::fs::read_to_string(pk_path)?)?;
        let sig: DualCmsSignature = serde_json::from_slice(&std::fs::read(
            ch_dir.join("Release.json.ucloud-sig.json"),
        )?)?;
        let src = DistroSource {
            name: "verify".into(),
            base_url: "https://example.invalid".into(),
            channel,
            priority: 500,
            enabled: true,
            trust: TrustPolicy::UcloudDualKey {
                repo,
                public_keys: vec![pk],
            },
        };
        (src, None, Some(sig))
    } else {
        let bundle: SigstoreBundle = serde_json::from_slice(&std::fs::read(
            ch_dir.join("Release.json.sigstore.json"),
        )?)?;
        let src = DistroSource {
            name: "verify".into(),
            base_url: "https://example.invalid".into(),
            channel,
            priority: 500,
            enabled: true,
            trust: TrustPolicy::SigstoreOidc {
                repo,
                workflow,
                git_ref,
            },
        };
        (src, Some(bundle), None)
    };

    let sig_ref = match (&sigstore_b, &dual_s) {
        (Some(b), _) => ReleaseSignature::Sigstore(b),
        (_, Some(d)) => ReleaseSignature::UcloudDual(d),
        _ => ReleaseSignature::None,
    };

    let verified = verify_release_and_index(
        &source,
        &rel_bytes,
        sig_ref,
        &idx_bytes,
        &VerifyOptions::strict(Utc::now(), 0),
    )?;
    println!(
        "VERIFIED {} ({}, serial {}, {} packages)",
        verified.release.release_id,
        verified.release.channel,
        verified.release.serial,
        verified.index.packages.len()
    );
    if let Some(id) = verified.sigstore_identity {
        println!(
            "  Sigstore OIDC: {} (log index {}, integrated {})",
            id.workflow_uri, id.log_index, id.integrated_time
        );
    }
    Ok(())
}

/// Dual-signs a private/air-gapped mirror's `Release.json` using an Org Root's
/// P-384 + ML-DSA-87 keypair (`clu pkg archive sign`).
pub fn cmd_archive_sign(
    release_path: &Path,
    out_path: &Path,
    org: Option<&str>,
    kit: Option<&Path>,
    passphrase: Option<String>,
    shares: &[String],
) -> Result<()> {
    let (org_root, _) = crate::vault::load_org_root_or_kit(kit, org)?;
    let root_kp = crate::vault::unlock_org_root(
        &org_root.recovery_kit,
        passphrase,
        shares,
    )?;
    let cert_pem = ucloud_pki::generate_self_signed_root_ca(
        &root_kp,
        &org_root.org_id,
        &format!("ucloud-distro-{}", org_root.config.org_name),
        3650,
    )?;
    let release_bytes = std::fs::read(release_path)?;
    let sig = sign_release_dual_key(&release_bytes, &root_kp, &cert_pem)?;
    std::fs::write(out_path, serde_json::to_string_pretty(&sig)?)?;
    println!(
        "Signed {} -> {}",
        release_path.display(),
        out_path.display()
    );
    Ok(())
}

async fn watch_distro_transaction(client: &CluClient) -> Result<()> {
    let mut transient_failures = 0u32;
    loop {
        let st: DistroTransactionStatusResponse = match client
            .get_json_standing("/v1/distro/transactions/status")
            .await
        {
            Ok(s) => {
                transient_failures = 0;
                s
            }
            Err(err) if transient_failures < 15 => {
                transient_failures += 1;
                eprintln!(
                    "Controller reconnecting during rollout ({transient_failures}/15): {err}"
                );
                tokio::time::sleep(Duration::from_secs(4)).await;
                continue;
            }
            Err(err) => return Err(err),
        };
        if let Some(tx) = &st.active {
            print_transaction(tx, "Active");
            print_waiting_for(&st);
            if tx.state == DistroTransactionState::Paused {
                bail!(
                    "transaction {} paused: {}",
                    tx.tx_id,
                    tx.pause_reason.as_deref().unwrap_or("unknown reason")
                );
            }
            tokio::time::sleep(Duration::from_secs(4)).await;
        } else if let Some(tx) = st.last {
            print_transaction(&tx, "Finished");
            if tx.state == DistroTransactionState::Aborted {
                bail!("transaction {} was aborted", tx.tx_id);
            }
            return Ok(());
        } else {
            return Ok(());
        }
    }
}

fn print_distro_plan(resp: &DistroPlanResponse) {
    if let Some(rel) = &resp.release {
        println!(
            "Target Release: {} (channel={}, serial={}, phased={}%)",
            rel.release_id, rel.channel, rel.serial, rel.phased_percent
        );
    }
    for warn in &resp.warnings {
        eprintln!("Warning: {warn}");
    }
    if resp.plan.deferred_by_phased_rollout {
        println!(
            "Deferred by phased rollout ({}% active; cluster bucket {}). \
             Pass --force-phased to opt in immediately.",
            resp.plan.phased_percent, resp.plan.phased_bucket
        );
        return;
    }
    if resp.plan.phases.is_empty() {
        println!("Cluster is fully converged — 0 upgrade phases needed.");
        return;
    }
    if resp.plan.requires_self_upgrade_first {
        println!(
            "Note: ucloud-node will self-upgrade first; the restarted \
             controller will automatically re-solve remaining phases."
        );
    }
    println!("\nPlanned phases:");
    for p in &resp.plan.phases {
        let transition = if p.is_removal {
            format!("{} -> (remove)", p.from_version.as_deref().unwrap_or("-"))
        } else if p.driver == ucloud_distro::PackageDriver::NodeReboot {
            "(reboot if needed)".to_string()
        } else {
            format!(
                "{} -> {}",
                p.from_version
                    .as_deref()
                    .map_or("(new)", format_installed_version),
                p.to_version.as_deref().unwrap_or("-")
            )
        };
        println!(
            "  {}. {:<16} {} ({:?}, {:?}) — {}",
            p.phase_index + 1,
            p.package,
            transition,
            p.driver,
            p.target_scope,
            p.reason
        );
    }
    if !resp.plan.skipped_held.is_empty() {
        println!("\nSkipped held: {}", resp.plan.skipped_held.join(", "));
    }
}

fn print_waiting_for(resp: &DistroTransactionStatusResponse) {
    if let Some(reason) = &resp.waiting_for {
        println!("  Waiting: {reason}.");
    }
}

fn print_transaction(tx: &DistroTransaction, heading: &str) {
    println!(
        "{heading} transaction {} [{}] (release {}, phase {}/{})",
        tx.tx_id,
        tx.state,
        tx.release_id,
        (tx.current_phase_index + 1).min(tx.phases.len().max(1)),
        tx.phases.len()
    );
    if let Some(phase) = tx.phases.get(tx.current_phase_index) {
        println!(
            "  Current phase: {} -> {} ({:?})",
            phase.package,
            phase.to_version.as_deref().unwrap_or("-"),
            phase.driver
        );
    }
    for n in &tx.current_nodes {
        println!(
            "    - {:<18} ({:<10}) {}",
            n.hostname,
            format!("{:?}", n.role).to_ascii_lowercase(),
            n.phase
        );
    }
    let skipped_note = if tx.state == DistroTransactionState::Aborted {
        "skipped: offline"
    } else {
        "skipped: offline; upgrades when it reconnects"
    };
    for n in &tx.skipped_nodes {
        println!("    - {:<18} (worker    ) {skipped_note}", n.hostname);
    }
    if let Some(reason) = &tx.pause_reason {
        println!("  Pause reason: {reason}");
    }
}

fn read_offline_bundle(
    dir: &Path,
    source_name: &str,
) -> Result<OfflineArchiveBundle> {
    let release_json = std::fs::read_to_string(dir.join("Release.json"))
        .with_context(|| format!("reading {}/Release.json", dir.display()))?;
    let preview: DistroRelease = serde_json::from_str(&release_json)?;
    validate_safe_relative_filename(&preview.packages_index_path)?;
    let packages_index_json =
        std::fs::read_to_string(dir.join(&preview.packages_index_path))
            .with_context(|| {
                format!(
                    "reading {}/{}",
                    dir.display(),
                    preview.packages_index_path
                )
            })?;
    let sig_sigstore = dir.join("Release.json.sigstore.json");
    let sig_dual = dir.join("Release.json.ucloud-sig.json");
    let dual_signature_json = if sig_dual.is_file() {
        Some(std::fs::read_to_string(sig_dual)?)
    } else {
        None
    };
    let signature_json = if sig_sigstore.is_file() {
        Some(std::fs::read_to_string(sig_sigstore)?)
    } else {
        dual_signature_json.clone()
    };
    Ok(OfflineArchiveBundle {
        source_name: source_name.to_string(),
        release_json,
        signature_json,
        dual_signature_json,
        packages_index_json,
    })
}

async fn upload_offline_artifacts(
    client: &CluClient,
    dir: &Path,
    packages_index_json: &str,
) -> Result<usize> {
    let index: PackageIndex = serde_json::from_str(packages_index_json)
        .context("parsing offline packages.json")?;
    let mut seen = std::collections::BTreeSet::new();
    let mut uploaded = 0usize;
    for pkg in &index.packages {
        for entry in &pkg.catalog {
            for art in entry.artifacts.values() {
                if !seen.insert(art.sha256.clone()) {
                    continue;
                }
                let candidates = [
                    dir.join("artifacts").join(format!("{}.bin", art.sha256)),
                    dir.join("artifacts").join(&art.sha256),
                    dir.join(format!("{}.bin", art.sha256)),
                ];
                let Some(path) = candidates.into_iter().find(|p| p.is_file())
                else {
                    continue;
                };
                let bytes = std::fs::read(&path).with_context(|| {
                    format!("reading offline artifact {}", path.display())
                })?;
                let actual_sha = hex::encode(Sha256::digest(&bytes));
                if actual_sha != art.sha256 {
                    bail!(
                        "offline artifact {} SHA-256 mismatch: expected {}, \
                         got {actual_sha}",
                        path.display(),
                        art.sha256
                    );
                }
                if let Some(expected_size) = art.size {
                    if u64::try_from(bytes.len()).unwrap_or(u64::MAX)
                        != expected_size
                    {
                        bail!(
                            "offline artifact {} size mismatch: expected \
                             {expected_size}, got {}",
                            path.display(),
                            bytes.len()
                        );
                    }
                }
                let api_path = format!("/v1/distro/artifacts/{}", art.sha256);
                let _: ucloud_api::DistroArtifactUploadResponse = client
                    .post_bytes_all_controllers(&api_path, &bytes)
                    .await
                    .with_context(|| {
                        format!(
                            "uploading offline artifact {} to Cluster 0",
                            art.sha256
                        )
                    })?;
                uploaded += 1;
            }
        }
    }
    Ok(uploaded)
}

fn resolve_channel_dir(dir: &Path, channel: Channel) -> std::path::PathBuf {
    let nested = dir.join("dists").join(channel.as_str());
    if nested.join("Release.json").is_file() {
        nested
    } else {
        dir.to_path_buf()
    }
}

fn format_constraint(c: &ucloud_distro::VersionConstraint) -> String {
    if let Some(eq) = &c.exact_version {
        format!("{} (== {eq})", c.package)
    } else if let Some(min) = &c.min_version {
        format!("{} (>= {min})", c.package)
    } else if let Some(max) = &c.max_version {
        format!("{} (<= {max})", c.package)
    } else {
        c.package.clone()
    }
}

fn format_installed_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("k3s version ") {
        rest.split_whitespace().next().unwrap_or(trimmed)
    } else {
        trimmed
    }
}

fn local_deb_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "amd64",
    }
}

fn is_not_found_err(err: &anyhow::Error) -> bool {
    let s = err.to_string();
    // Distinguish route-missing on pre-0.3.0 controllers from a 0.3.0
    // domain 404 (such as missing distro source or missing transaction).
    (s.contains("404") || s.contains("Not Found"))
        && !s.contains("Cluster Distribution transaction")
        && !s.contains("distro source")
}

fn is_no_active_distro_tx_err(err: &anyhow::Error) -> bool {
    let s = err.to_string();
    // Both pre-0.3.0 route 404 and 0.3.0 "no active Cluster Distribution
    // transaction" 404 should fall through to legacy upgrade retry/abort.
    (s.contains("404") || s.contains("Not Found"))
        && !s.contains("distro source")
}

fn validate_cli_pkg_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || name.contains("..")
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
        })
    {
        bail!("invalid package name '{name}'");
    }
    Ok(())
}

fn validate_cli_version_token(ver: &str) -> Result<()> {
    if ver.is_empty()
        || ver.len() > 64
        || ver.contains("..")
        || !ver.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_')
        })
    {
        bail!("unsafe version string '{ver}'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_no_active_distro_tx_404_for_legacy_fallback() {
        let no_tx = anyhow::anyhow!(
            "https://10.90.0.1:8443/v1/distro/transactions/retry returned \
             404 Not Found: active Cluster Distribution transaction not found"
        );
        assert!(
            is_no_active_distro_tx_err(&no_tx),
            "retry/abort must fall back to legacy plan on missing distro tx"
        );
        assert!(
            !is_not_found_err(&no_tx),
            "domain 404 remains distinct from pre-0.3.0 missing route"
        );

        let missing_src = anyhow::anyhow!(
            "https://10.90.0.1:8443/v1/distro/update returned 404 Not Found: \
             distro source 'corp' not found"
        );
        assert!(!is_no_active_distro_tx_err(&missing_src));
    }

    #[test]
    fn read_offline_bundle_preserves_both_sigstore_and_dual_signatures() {
        let dir = std::env::temp_dir()
            .join(format!("ucloud-cli-offline-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rel = DistroRelease {
            schema_version: ucloud_distro::SCHEMA_VERSION,
            repo: "corp/dist-ucloud".into(),
            channel: Channel::Stable,
            release_id: "2026.12.31-1".into(),
            serial: 1,
            published_at: Utc::now(),
            valid_until: Utc::now() + chrono::Duration::days(7),
            min_ucloud_version: "0.2.2".into(),
            phased_percent: 100,
            packages_index_path: "packages.json".into(),
            packages_index_sha256: "0".repeat(64),
            packages_index_size: 2,
            yanked: Vec::new(),
            advisories: Vec::new(),
        };
        std::fs::write(
            dir.join("Release.json"),
            serde_json::to_string(&rel).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("packages.json"), "{}").unwrap();
        std::fs::write(
            dir.join("Release.json.sigstore.json"),
            "{\"sigstore\":true}",
        )
        .unwrap();
        std::fs::write(
            dir.join("Release.json.ucloud-sig.json"),
            "{\"dual\":true}",
        )
        .unwrap();

        let bundle = read_offline_bundle(&dir, "corp").unwrap();
        assert_eq!(
            bundle.signature_json.as_deref(),
            Some("{\"sigstore\":true}")
        );
        assert_eq!(
            bundle.dual_signature_json.as_deref(),
            Some("{\"dual\":true}")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
