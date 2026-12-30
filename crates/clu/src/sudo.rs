//! `clu sudo` — Just-In-Time privilege elevation with `tmpfs` credential
//! isolation, signal-safe cleanup, and instant server-side revocation.

use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use dialoguer::{Input, Password, Select};
use rand::RngExt;
use tokio::process::Command as TokioCommand;
use tokio::signal::unix::{signal, SignalKind};
use ucloud_api::{
    BeginTotpEnrollResponse, CreateElevationLeaseRequest,
    CreateElevationLeaseResponse, ElevationAuthStatusResponse,
    EnrollElevationFactorRequest, ListElevationLeasesResponse, RevokeResponse,
    DEFAULT_ELEVATION_CMD_TTL_SECS, DEFAULT_ELEVATION_SHELL_TTL_SECS,
};
use ucloud_core::{
    parse_duration_secs, ClusterStatus, ElevationFactorKind, Role,
};
use ucloud_pki::generate_p384_csr;
use zeroize::Zeroizing;

use crate::client::CluClient;
use crate::context::{load_active_context, write_mode};
use crate::sudo_cache::{
    current_euid, load_matching_slot, sweep_stale_slots,
    verified_tmpfs_cache_root, wipe_cache_slot_dir, wipe_org_cache_slots,
    write_cache_slot, CachedLeaseMeta, CachedLeaseSlot, SessionBinding,
};
use crate::vault::secure_delete_file;

pub const ENV_ELEVATION_CERT: &str = "UCLOUD_ELEVATION_CERT";
pub const ENV_ELEVATION_KEY: &str = "UCLOUD_ELEVATION_KEY";
pub const ENV_ELEVATION_LEASE: &str = "UCLOUD_ELEVATION_LEASE";
pub const ENV_ELEVATION_ORG: &str = "UCLOUD_ELEVATION_ORG";
pub const ENV_ELEVATION_ROLE: &str = "UCLOUD_ELEVATION_ROLE";
pub const ENV_ELEVATION_EXPIRES: &str = "UCLOUD_ELEVATION_EXPIRES";
pub const ENV_ELEVATION_DIR: &str = "UCLOUD_ELEVATION_DIR";
pub const ENV_ELEVATION_PASSPHRASE: &str = "UCLOUD_ELEVATION_PASSPHRASE";

/// Outcome of a fresh step-up factor enrollment (used by `clu bootstrap` to
/// avoid double prompts or same-window TOTP replay collisions).
pub enum EnrolledFactorInfo {
    Passphrase(Zeroizing<String>),
    Totp { enrolled_unix_secs: i64 },
}

/// Active workstation elevation context detected from environment variables.
#[derive(Debug, Clone)]
pub struct ActiveElevationEnv {
    pub lease_id: String,
    pub role: String,
    pub expires: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub dir: Option<PathBuf>,
}

/// Returns active `clu sudo` environment metadata if present for `org_name`.
pub fn active_elevation_for_org(org_name: &str) -> Option<ActiveElevationEnv> {
    let org = std::env::var(ENV_ELEVATION_ORG).ok()?;
    if org != org_name {
        return None;
    }
    let cert_path = PathBuf::from(std::env::var(ENV_ELEVATION_CERT).ok()?);
    let key_path = PathBuf::from(std::env::var(ENV_ELEVATION_KEY).ok()?);
    if !cert_path.exists() || !key_path.exists() {
        return None;
    }
    Some(ActiveElevationEnv {
        lease_id: std::env::var(ENV_ELEVATION_LEASE).unwrap_or_default(),
        role: std::env::var(ENV_ELEVATION_ROLE).unwrap_or_default(),
        expires: std::env::var(ENV_ELEVATION_EXPIRES).unwrap_or_default(),
        cert_path,
        key_path,
        dir: std::env::var(ENV_ELEVATION_DIR).ok().map(PathBuf::from),
    })
}

/// Parameters controlling a `clu sudo` elevation request.
#[derive(Debug, Clone)]
pub struct SudoOpts {
    pub org: Option<String>,
    pub endpoint: Option<String>,
    pub role: Option<Role>,
    pub ttl: Option<String>,
    pub reason: Option<String>,
    pub factor: Option<ElevationFactorKind>,
    pub passphrase_fd: Option<u32>,
    pub no_cache: bool,
}

/// Enrolls a step-up elevation factor (`passphrase` or `totp`) for the active
/// human admin principal.
pub async fn cmd_sudo_enroll(
    org: Option<&str>,
    endpoint: Option<String>,
    factor: Option<ElevationFactorKind>,
    passphrase_fd: Option<u32>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let client = CluClient::connect(ctx, endpoint).await?;
    let _ =
        enroll_elevation_with_client(&client, factor, passphrase_fd).await?;
    Ok(())
}

/// Interactive or scripted elevation factor enrollment using an existing
/// authenticated `CluClient` (reused by `clu sudo enroll`, `clu bootstrap`,
/// and `clu enroll`).
pub async fn enroll_elevation_with_client(
    client: &CluClient,
    factor_opt: Option<ElevationFactorKind>,
    passphrase_fd: Option<u32>,
) -> Result<EnrolledFactorInfo> {
    let status: ElevationAuthStatusResponse =
        client.get_json("/v1/elevation/auth").await?;
    if status.eligible_roles.is_empty() {
        bail!(
            "principal `{}` is not eligible for admin elevation",
            status.username
        );
    }

    // Only consume non-interactive passphrase env/FD when the caller did NOT
    // explicitly request `--factor totp`.
    if factor_opt != Some(ElevationFactorKind::Totp) {
        if let Some(secret) = read_non_interactive_passphrase(passphrase_fd)? {
            let updated: ElevationAuthStatusResponse = client
                .post_json(
                    "/v1/elevation/auth/enroll",
                    &EnrollElevationFactorRequest {
                        factor: ElevationFactorKind::Passphrase,
                        passphrase: Some(secret.to_string()),
                        totp_code: None,
                    },
                )
                .await?;
            println!(
                "Enrolled elevation passphrase for `{}` (eligible roles: {}).",
                updated.username,
                format_roles(&updated.eligible_roles)
            );
            return Ok(EnrolledFactorInfo::Passphrase(secret));
        }
    }

    let chosen = choose_elevation_factor(factor_opt)?;

    match chosen {
        ElevationFactorKind::Passphrase => {
            let pass = prompt_new_passphrase()?;
            let updated: ElevationAuthStatusResponse = client
                .post_json(
                    "/v1/elevation/auth/enroll",
                    &EnrollElevationFactorRequest {
                        factor: ElevationFactorKind::Passphrase,
                        passphrase: Some(pass.to_string()),
                        totp_code: None,
                    },
                )
                .await?;
            println!(
                "Enrolled Argon2id elevation passphrase for `{}` (eligible \
                 roles: {}).",
                updated.username,
                format_roles(&updated.eligible_roles)
            );
            Ok(EnrolledFactorInfo::Passphrase(pass))
        }
        ElevationFactorKind::Totp => {
            let begin: BeginTotpEnrollResponse =
                client.post_empty("/v1/elevation/auth/totp/begin").await?;
            println!("\nAdd this TOTP account to your authenticator app:");
            println!("  Secret (Base32): {}", begin.secret_b32);
            println!("  otpauth URI:     {}", begin.otpauth_uri);
            let code: String = Input::new()
                .with_prompt("Enter the 6-digit code from your authenticator")
                .interact_text()?;
            let updated: ElevationAuthStatusResponse = client
                .post_json(
                    "/v1/elevation/auth/enroll",
                    &EnrollElevationFactorRequest {
                        factor: ElevationFactorKind::Totp,
                        passphrase: None,
                        totp_code: Some(code.trim().to_string()),
                    },
                )
                .await?;
            println!(
                "Enrolled RFC 6238 TOTP for `{}` (eligible roles: {}).",
                updated.username,
                format_roles(&updated.eligible_roles)
            );
            Ok(EnrolledFactorInfo::Totp {
                enrolled_unix_secs: chrono::Utc::now().timestamp(),
            })
        }
    }
}

fn choose_elevation_factor(
    factor_opt: Option<ElevationFactorKind>,
) -> Result<ElevationFactorKind> {
    if let Some(f) = factor_opt {
        return Ok(f);
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "non-interactive enrollment requires \
             `--elevation-passphrase-fd <fd>` or `{ENV_ELEVATION_PASSPHRASE}`"
        );
    }
    let items = [
        "Passphrase (Argon2id — familiar sudo-style prompt)",
        "TOTP authenticator app (RFC 6238 6-digit code — 1Password, \
         Bitwarden, Aegis, Yubico)",
    ];
    let idx = Select::new()
        .with_prompt("Choose step-up authentication factor for `clu sudo`")
        .items(items)
        .default(0)
        .interact()?;
    Ok(if idx == 0 {
        ElevationFactorKind::Passphrase
    } else {
        ElevationFactorKind::Totp
    })
}

/// Displays elevation enrollment status, lockout info, and active leases.
/// Falls back cleanly to standing credentials if an ambient elevated shell
/// lease has already expired or been revoked.
pub async fn cmd_sudo_status(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let org_name = ctx.meta.org_name.clone();
    let username = ctx.meta.username.clone();
    let effective_ep = endpoint
        .clone()
        .or_else(|| ctx.meta.endpoint_override.clone());
    let active_env = active_elevation_for_org(&org_name);
    let client = CluClient::connect(ctx, endpoint.clone()).await?;
    sweep_and_revoke_dead_sessions(&client, &org_name).await;
    let cached_slot = current_euid()
        .and_then(verified_tmpfs_cache_root)
        .zip(SessionBinding::capture_current())
        .and_then(|(root, binding)| {
            load_matching_slot(
                &root,
                &binding,
                &org_name,
                &username,
                effective_ep.as_deref(),
            )
        });
    let (auth, leases, env_expired) = match (
        client
            .get_json::<ElevationAuthStatusResponse>("/v1/elevation/auth")
            .await,
        client
            .get_json::<ListElevationLeasesResponse>("/v1/elevation/leases")
            .await,
    ) {
        (Ok(a), Ok(l)) => (a, l, false),
        _ if client.is_elevated() => {
            let standing_ctx = load_active_context(Some(&org_name))?;
            let standing =
                CluClient::connect_standing(standing_ctx, endpoint).await?;
            let a = standing.get_json("/v1/elevation/auth").await?;
            let l = standing.get_json("/v1/elevation/leases").await?;
            (a, l, true)
        }
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };

    println!("Principal:      {}", auth.username);
    println!("Eligible roles: {}", format_roles(&auth.eligible_roles));
    if auth.enrolled {
        let f: Vec<String> =
            auth.factors.iter().map(ToString::to_string).collect();
        println!("Step-up auth:   enrolled ({})", f.join(", "));
    } else {
        println!(
            "Step-up auth:   NOT enrolled (run `clu sudo enroll` to set up)"
        );
    }
    if let Some(until) = auth.locked_until {
        println!(
            "Lockout:        LOCKED until {} (use `clu recovery admin-cert \
             --reset-elevation` for offline recovery)",
            until.to_rfc3339()
        );
    }
    if let Some(env) = active_env {
        let suffix = if env_expired {
            " [EXPIRED/REVOKED — run `clu sudo -k` to wipe tmpfs]"
        } else {
            ""
        };
        println!(
            "Current shell:  ELEVATED (lease `{}`, role `{}`, expires {}){suffix}",
            env.lease_id, env.role, env.expires
        );
    } else {
        println!("Current shell:  standing (non-admin)");
    }
    print_terminal_cache_status(cached_slot, &leases);
    if leases.leases.is_empty() {
        println!("Active leases:  none");
    } else {
        println!("Active leases:");
        for l in leases.leases {
            let reason = l.reason.as_deref().unwrap_or("-");
            println!(
                "  {}  user={}  role={}  expires={}  reason={reason}",
                l.lease_id,
                l.username,
                l.elevated_role,
                l.expires_at.to_rfc3339()
            );
        }
    }
    Ok(())
}

fn print_terminal_cache_status(
    cached_slot: Option<CachedLeaseSlot>,
    leases: &ListElevationLeasesResponse,
) {
    let Some(slot) = cached_slot else {
        println!("Terminal cache: none");
        return;
    };
    let server_active = leases
        .leases
        .iter()
        .any(|l| l.lease_id == slot.meta.lease_id);
    if server_active {
        let rem = (slot.meta.expires_at - chrono::Utc::now())
            .num_seconds()
            .max(0);
        println!(
            "Terminal cache: ACTIVE (lease `{}`, role `{}`, {}m {:02}s \
             remaining — run `clu sudo -k` to drop)",
            slot.meta.lease_id,
            slot.meta.role,
            rem / 60,
            rem % 60
        );
    } else {
        wipe_cache_slot_dir(&slot.dir);
        println!("Terminal cache: none");
    }
}

/// Immediately revokes an active elevation lease (or all leases owned by this
/// user) and wipes local `tmpfs` credentials ONLY when dropping the current
/// shell's lease.
pub async fn cmd_sudo_drop(
    org: Option<&str>,
    endpoint: Option<String>,
    lease_id: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let org_name = ctx.meta.org_name.clone();
    let active_env = active_elevation_for_org(&org_name);
    // Use standing credentials for own-lease drops so an already-expired
    // elevated shell cert never blocks `clu sudo -k` cleanup; allow ambient
    // elevated credentials when an org-admin specifies another lease ID.
    let client = if lease_id.is_some() {
        CluClient::connect(ctx, endpoint.clone()).await?
    } else {
        CluClient::connect_standing(ctx, endpoint.clone()).await?
    };

    // Always wipe local tmpfs credentials (both ambient shell and per-terminal
    // cache slots) FIRST so an offline controller or network error can never
    // leave elevated credentials sitting in tmpfs.
    let wiped_cached_leases = current_euid()
        .and_then(verified_tmpfs_cache_root)
        .map(|root| {
            wipe_org_cache_slots(&root, &org_name, lease_id.as_deref())
        })
        .unwrap_or_default();

    let dropping_current = active_env.as_ref().is_some_and(|env| {
        lease_id.as_deref().is_none_or(|id| id == env.lease_id)
    });
    if dropping_current {
        if let Some(env) = &active_env {
            if let Some(dir) = &env.dir {
                wipe_ephemeral_dir(dir);
            }
        }
    }

    let mut targets = BTreeSet::new();
    if let Some(id) = lease_id {
        targets.insert(id);
    } else {
        if let Some(env) = &active_env {
            if !env.lease_id.is_empty() {
                targets.insert(env.lease_id.clone());
            }
        }
        for id in wiped_cached_leases {
            targets.insert(id);
        }
        if let Ok(list) = client
            .get_json::<ListElevationLeasesResponse>("/v1/elevation/leases")
            .await
        {
            for l in list.leases {
                if l.username == client.ctx.meta.username {
                    targets.insert(l.lease_id);
                }
            }
        }
    }

    if targets.is_empty() {
        println!("No active elevation leases to drop.");
        return Ok(());
    }
    let mut errors: Vec<String> = Vec::new();
    for id in &targets {
        match revoke_lease_with_fallback(
            &client,
            &org_name,
            endpoint.clone(),
            id,
        )
        .await
        {
            Ok(target) => println!("Dropped elevation lease `{target}`."),
            Err(err) => errors.push(format!("{id}: {err}")),
        }
    }
    if !errors.is_empty() {
        bail!(
            "failed revoking one or more elevation leases on controller: {}",
            errors.join("; ")
        );
    }
    Ok(())
}

async fn revoke_lease_with_fallback(
    client: &CluClient,
    org_name: &str,
    endpoint: Option<String>,
    id: &str,
) -> Result<String> {
    let path = format!("/v1/elevation/leases/{id}/revoke");
    match client.post_empty::<RevokeResponse>(&path).await {
        Ok(resp) => Ok(resp.target),
        Err(err) if client.is_elevated() => {
            let standing_ctx = load_active_context(Some(org_name))
                .with_context(|| format!("after {err}"))?;
            let standing = CluClient::connect_standing(standing_ctx, endpoint)
                .await
                .with_context(|| format!("after {err}"))?;
            let resp = standing
                .post_empty::<RevokeResponse>(&path)
                .await
                .with_context(|| format!("after {err}"))?;
            Ok(resp.target)
        }
        Err(err) => Err(err),
    }
}

/// Elevates privileges for the current terminal session (no extra subshell),
/// caching the short-lived lease (`5m` default) in verified `tmpfs` bound to
/// this TTY and session leader so subsequent `clu` and `clu sudo <cmd>`
/// invocations run elevated without re-prompting until expiry or `clu sudo -k`.
pub async fn cmd_sudo_elevate(opts: SudoOpts) -> Result<()> {
    let requested_ttl = match &opts.ttl {
        Some(raw) => Some(parse_duration_secs(raw)?),
        None => None,
    };
    let ttl_secs = requested_ttl.unwrap_or(DEFAULT_ELEVATION_CMD_TTL_SECS);
    let ctx = load_active_context(opts.org.as_deref())?;
    let org_name = ctx.meta.org_name.clone();
    let username = ctx.meta.username.clone();
    let effective_ep = opts
        .endpoint
        .clone()
        .or_else(|| ctx.meta.endpoint_override.clone());

    let binding = SessionBinding::capture_current().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot cache elevation lease without an interactive terminal; \
             pass a command directly (e.g. `clu sudo -- <cmd>`)"
        )
    })?;
    let cache_root =
        verified_tmpfs_cache_root(binding.uid).ok_or_else(|| {
            anyhow::anyhow!(
                "cannot cache elevation lease without a verified tmpfs mount \
                 (`$XDG_RUNTIME_DIR` or `/dev/shm`); pass a command directly \
                 (e.g. `clu sudo -- <cmd>`)"
            )
        })?;

    let standing_client =
        CluClient::connect_standing(ctx, opts.endpoint.clone()).await?;
    sweep_and_revoke_dead_sessions(&standing_client, &org_name).await;

    let (slot, reused) = ensure_cached_session_slot(
        &standing_client,
        &opts,
        &cache_root,
        &binding,
        &org_name,
        &username,
        effective_ep,
        requested_ttl,
        ttl_secs,
    )
    .await?;

    let exp_hhmmss = slot.meta.expires_at.format("%H:%M:%S UTC");
    if reused {
        let rem = (slot.meta.expires_at - chrono::Utc::now())
            .num_seconds()
            .max(0);
        println!(
            "[clu sudo] Already elevated as `{}` until {exp_hhmmss} \
             ({}m {:02}s remaining; run `clu sudo -k` to drop early).",
            slot.meta.role,
            rem / 60,
            rem % 60
        );
    }
    Ok(())
}

/// Runs a command under a short-lived elevated lease (`5m` default).
///
/// For interactive terminal sessions with a verified `tmpfs` mount, caches the
/// lease strictly per `(org, uid, boot_id, tty_nr, sid, sid_starttime, ssh)`
/// for its non-sliding TTL so consecutive `clu sudo -- <cmd>` commands within
/// the window do not re-prompt. Automatically drops on TTL expiry, `clu sudo -k`,
/// `SIGHUP` (terminal disconnect), session leader exit, or server-side
/// revocation. Non-interactive / headless / `--no-cache` invocations always
/// revoke immediately on exit.
pub async fn cmd_sudo_exec(opts: SudoOpts, command: &[String]) -> Result<i32> {
    if command.is_empty() {
        bail!("provide a command after `--` (e.g. `clu sudo -- kubectl ...`)");
    }
    let requested_ttl = match &opts.ttl {
        Some(raw) => Some(parse_duration_secs(raw)?),
        None => None,
    };
    let ttl_secs = requested_ttl.unwrap_or(DEFAULT_ELEVATION_CMD_TTL_SECS);

    let ctx = load_active_context(opts.org.as_deref())?;
    let org_name = ctx.meta.org_name.clone();
    let username = ctx.meta.username.clone();
    let effective_ep = opts
        .endpoint
        .clone()
        .or_else(|| ctx.meta.endpoint_override.clone());

    // Inside an active `clu sudo shell`, reuse the ambient elevated session
    // directly when it covers the requested role and no fresh auth is asked.
    if let Some(code) = try_exec_with_ambient_shell(
        &opts,
        &org_name,
        command,
        requested_ttl.is_some(),
    )
    .await?
    {
        return Ok(code);
    }

    let standing_client =
        CluClient::connect_standing(ctx, opts.endpoint.clone()).await?;
    sweep_and_revoke_dead_sessions(&standing_client, &org_name).await;

    let non_interactive =
        read_non_interactive_passphrase(opts.passphrase_fd)?.is_some();
    let cache_target = if !opts.no_cache && !non_interactive {
        SessionBinding::capture_current().and_then(|binding| {
            verified_tmpfs_cache_root(binding.uid).map(|root| (root, binding))
        })
    } else {
        None
    };

    if let Some((cache_root, binding)) = cache_target {
        return exec_with_session_cache(
            &standing_client,
            &opts,
            &cache_root,
            &binding,
            &org_name,
            &username,
            effective_ep,
            requested_ttl,
            ttl_secs,
            command,
        )
        .await;
    }

    // Strict one-shot fallback (non-interactive automation, headless/no-TTY,
    // `--no-cache`, or no verified tmpfs mount): always revoke on exit.
    let session = acquire_elevation_session(&opts, ttl_secs).await?;
    let lease_id = session.lease.lease_id.clone();
    let exp_hhmmss = session.lease.expires_at.format("%H:%M:%S UTC");
    let mut cmd = TokioCommand::new(&command[0]);
    cmd.args(&command[1..]);
    apply_elevation_env(&mut cmd, &session, opts.endpoint.as_deref());

    let (exit_code, _) =
        run_child_with_signal_cleanup(cmd, &command[0]).await?;
    if let Err(err) = session.revoke_and_cleanup().await {
        eprintln!(
            "Warning: wiped local tmpfs credentials, but failed to revoke \
             elevation lease `{lease_id}` on controller ({err}); the lease \
             remains active until {exp_hhmmss} unless dropped via `clu sudo -k`."
        );
    }
    Ok(exit_code)
}

async fn try_exec_with_ambient_shell(
    opts: &SudoOpts,
    org_name: &str,
    command: &[String],
    explicit_ttl: bool,
) -> Result<Option<i32>> {
    if opts.no_cache || explicit_ttl || opts.factor.is_some() {
        return Ok(None);
    }
    let Some(ambient) = active_elevation_for_org(org_name) else {
        return Ok(None);
    };
    let role_ok = opts.role.is_none_or(|req| {
        ambient.role.parse::<Role>().is_ok_and(|cur| cur >= req)
    });
    if !role_ok {
        return Ok(None);
    }
    let ctx = load_active_context(Some(org_name))?;
    let client = CluClient::connect(ctx, opts.endpoint.clone()).await?;
    if !client.is_elevated()
        || client
            .get_json::<ClusterStatus>("/v1/status")
            .await
            .is_err()
    {
        return Ok(None);
    }
    let mut cmd = TokioCommand::new(&command[0]);
    cmd.args(&command[1..]);
    let (code, _) = run_child_with_signal_cleanup(cmd, &command[0]).await?;
    Ok(Some(code))
}

#[allow(clippy::too_many_arguments)]
async fn exec_with_session_cache(
    standing_client: &CluClient,
    opts: &SudoOpts,
    cache_root: &Path,
    binding: &SessionBinding,
    org_name: &str,
    username: &str,
    effective_ep: Option<String>,
    requested_ttl: Option<u64>,
    ttl_secs: u64,
    command: &[String],
) -> Result<i32> {
    let (slot, _) = ensure_cached_session_slot(
        standing_client,
        opts,
        cache_root,
        binding,
        org_name,
        username,
        effective_ep,
        requested_ttl,
        ttl_secs,
    )
    .await?;
    run_cmd_with_cached_slot(
        standing_client,
        &slot,
        opts.endpoint.as_deref(),
        command,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn ensure_cached_session_slot(
    standing_client: &CluClient,
    opts: &SudoOpts,
    cache_root: &Path,
    binding: &SessionBinding,
    org_name: &str,
    username: &str,
    effective_ep: Option<String>,
    requested_ttl: Option<u64>,
    ttl_secs: u64,
) -> Result<(CachedLeaseSlot, bool)> {
    if let Some(slot) = load_matching_slot(
        cache_root,
        binding,
        org_name,
        username,
        effective_ep.as_deref(),
    ) {
        let remaining = (slot.meta.expires_at - chrono::Utc::now())
            .num_seconds()
            .max(0);
        let ttl_ok = requested_ttl.is_none_or(|req| {
            i64::try_from(req).unwrap_or(i64::MAX) <= remaining
        });
        let role_ok = opts.role.is_none_or(|r| slot.meta.role >= r);
        let factor_ok = opts.factor.is_none();

        if ttl_ok && role_ok && factor_ok {
            if verify_cached_slot_live(standing_client, &slot).await {
                return Ok((slot, true));
            }
            wipe_cache_slot_dir(&slot.dir);
        } else {
            // Upgrading role, extending TTL, or forcing a specific factor:
            // replace the old slot cleanly so leases don't pile up.
            wipe_cache_slot_dir(&slot.dir);
            let _ = standing_client
                .post_empty::<RevokeResponse>(&format!(
                    "/v1/elevation/leases/{}/revoke",
                    slot.meta.lease_id
                ))
                .await;
        }
    }

    let (resp, elev_key) =
        mint_elevation_lease(standing_client, opts, ttl_secs).await?;
    let meta = CachedLeaseMeta {
        version: 1,
        org_name: org_name.to_string(),
        username: username.to_string(),
        lease_id: resp.lease.lease_id.clone(),
        role: resp.lease.elevated_role,
        expires_at: resp.lease.expires_at,
        has_kubeconfig: resp.kubeconfig_yaml.is_some(),
        endpoint: effective_ep,
        binding: binding.clone(),
    };
    let slot = match write_cache_slot(
        cache_root,
        &meta,
        &resp.cert.chain_pem,
        &elev_key,
        resp.kubeconfig_yaml.as_deref(),
    ) {
        Ok(s) => s,
        Err(err) => {
            let _ = standing_client
                .post_empty::<RevokeResponse>(&format!(
                    "/v1/elevation/leases/{}/revoke",
                    resp.lease.lease_id
                ))
                .await;
            return Err(err);
        }
    };

    let exp_hhmmss = slot.meta.expires_at.format("%H:%M:%S UTC");
    eprintln!(
        "[clu sudo] Elevated as `{}` until {exp_hhmmss} (cached for this \
         terminal; run `clu sudo -k` to drop early).",
        slot.meta.role
    );
    if !slot.meta.has_kubeconfig {
        eprintln!(
            "Warning: controller returned no Kubernetes kubeconfig (k3s may \
             be unavailable); `KUBECONFIG` points to an empty tmpfs file so \
             `kubectl` will not fall back to ~/.kube/config."
        );
    }

    Ok((slot, false))
}

async fn verify_cached_slot_live(
    standing_client: &CluClient,
    slot: &CachedLeaseSlot,
) -> bool {
    let Ok(cert) = std::fs::read_to_string(&slot.cert_path) else {
        return false;
    };
    let Ok(raw_key) = std::fs::read_to_string(&slot.key_path) else {
        return false;
    };
    let key = Zeroizing::new(raw_key);
    let elevated =
        standing_client.with_override_credentials(cert, key.to_string());
    elevated
        .get_json::<ClusterStatus>("/v1/status")
        .await
        .is_ok()
}

async fn run_cmd_with_cached_slot(
    standing_client: &CluClient,
    slot: &CachedLeaseSlot,
    endpoint: Option<&str>,
    command: &[String],
) -> Result<i32> {
    let mut cmd = TokioCommand::new(&command[0]);
    cmd.args(&command[1..]);
    apply_cached_slot_env(&mut cmd, slot, endpoint);
    let (exit_code, got_sighup) =
        run_child_with_signal_cleanup(cmd, &command[0]).await?;
    // Better safe than sorry: if the terminal disconnects (SIGHUP) while a
    // command is running, revoke and wipe the cached lease immediately.
    if got_sighup {
        wipe_cache_slot_dir(&slot.dir);
        let _ = standing_client
            .post_empty::<RevokeResponse>(&format!(
                "/v1/elevation/leases/{}/revoke",
                slot.meta.lease_id
            ))
            .await;
    }
    Ok(exit_code)
}

async fn sweep_and_revoke_dead_sessions(client: &CluClient, org_name: &str) {
    let Some(uid) = current_euid() else {
        return;
    };
    let Some(root) = verified_tmpfs_cache_root(uid) else {
        return;
    };
    let swept = sweep_stale_slots(&root, uid);
    for (slot_org, lease_id) in swept.dead_session_leases {
        if slot_org == org_name {
            let _ = client
                .post_empty::<RevokeResponse>(&format!(
                    "/v1/elevation/leases/{lease_id}/revoke"
                ))
                .await;
        }
    }
}

/// Spawns an interactive elevated subshell with isolated `tmpfs` credentials
/// (`KUBECONFIG` + `UCLOUD_ELEVATION_*`), revoking the lease and wiping
/// credentials immediately on exit or termination signal.
pub async fn cmd_sudo_shell(opts: SudoOpts) -> Result<i32> {
    let ttl_secs = match &opts.ttl {
        Some(raw) => parse_duration_secs(raw)?,
        None => DEFAULT_ELEVATION_SHELL_TTL_SECS,
    };
    let session = acquire_elevation_session(&opts, ttl_secs).await?;

    let shell =
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string());
    let exp_hhmmss = session.lease.expires_at.format("%H:%M:%S UTC");
    eprintln!(
        "\n[ucloud:ADMIN] Elevated shell for `{}` (role `{}`, lease `{}`)",
        session.org_name, session.lease.elevated_role, session.lease.lease_id
    );
    eprintln!(
        "[ucloud:ADMIN] Expires at {exp_hhmmss} (non-renewable). \
         Type `exit` or run `clu sudo -k` to revoke immediately."
    );
    if session.has_kubeconfig {
        eprintln!(
            "[ucloud:ADMIN] Isolated KUBECONFIG active in tmpfs \
             (~/.kube/config untouched)."
        );
    }

    let mut cmd = TokioCommand::new(&shell);
    apply_elevation_env(&mut cmd, &session, opts.endpoint.as_deref());
    let prompt_prefix =
        format!("[ucloud:ADMIN:{} until {exp_hhmmss}] ", session.org_name);
    let is_interactive_bash = std::io::stdin().is_terminal()
        && Path::new(&shell)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "bash");
    if is_interactive_bash {
        let rcfile = session.dir.join("bashrc");
        let rc_body = format!(
            "[ -f \"$HOME/.bashrc\" ] && . \"$HOME/.bashrc\"\n\
             PS1='{prompt_prefix}'\"${{PS1:-\\u@\\h:\\w\\$ }}\"\n"
        );
        if write_mode(&rcfile, &rc_body, 0o600).is_ok() {
            cmd.arg("--rcfile").arg(&rcfile);
        }
    }
    cmd.env("PS1", format!("{prompt_prefix}\\u@\\h:\\w\\$ "));

    let lease_id = session.lease.lease_id.clone();
    let exit_code = run_child_with_signal_cleanup(cmd, &shell)
        .await
        .map(|(code, _)| code);
    match session.revoke_and_cleanup().await {
        Ok(()) => {
            eprintln!(
                "[ucloud:ADMIN] Revoked elevation lease `{lease_id}` and \
                 wiped tmpfs credentials."
            );
        }
        Err(err) => {
            eprintln!(
                "[ucloud:ADMIN] WARNING: wiped local tmpfs credentials, but \
                 server-side revocation of lease `{lease_id}` failed ({err}); \
                 lease remains active until {exp_hhmmss} unless revoked via \
                 `clu sudo -k`."
            );
        }
    }
    exit_code
}

/// Spawns `cmd` and awaits its exit while handling `SIGINT`/`SIGTERM`/`SIGHUP`:
/// - `SIGINT` (Ctrl-C) is ignored in the parent `clu sudo` wrapper so the
///   foreground child handles it cleanly and exits.
/// - `SIGTERM` / `SIGHUP` terminates the child, awaits exit, and returns
///   `(exit_code, got_sighup)` so callers can revoke and wipe immediately.
async fn run_child_with_signal_cleanup(
    mut cmd: TokioCommand,
    label: &str,
) -> Result<(i32, bool)> {
    let mut sigint = signal(SignalKind::interrupt())
        .context("installing SIGINT handler")?;
    let mut sigterm = signal(SignalKind::terminate())
        .context("installing SIGTERM handler")?;
    let mut sighup =
        signal(SignalKind::hangup()).context("installing SIGHUP handler")?;

    let mut child = cmd
        .spawn()
        .with_context(|| format!("executing `{label}`"))?;

    loop {
        tokio::select! {
            res = child.wait() => {
                let status = res.with_context(|| format!("waiting for `{label}`"))?;
                return Ok((status.code().unwrap_or(1), false));
            }
            _ = sigint.recv() => {
                // Child is in the same foreground process group and receives
                // SIGINT directly; wait for it to finish cleanly.
            }
            _ = sigterm.recv() => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Ok((143, false));
            }
            _ = sighup.recv() => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Ok((129, true));
            }
        }
    }
}

/// Short-lived in-memory elevation lease (no disk or tmpfs files) used by
/// compound commands like `clu bootstrap --ha-peers --connect --seal` and
/// `clu wg up --seal`.
pub struct InMemoryElevationLease {
    standing_client: Option<CluClient>,
    pub elevated_client: CluClient,
    lease_id: Option<String>,
}

impl InMemoryElevationLease {
    /// Immediately revokes this in-memory lease if it was newly minted by
    /// `acquire_in_memory_elevation` (leaves ambient `clu sudo` leases intact).
    pub async fn revoke(self) {
        if let (Some(standing), Some(id)) =
            (&self.standing_client, &self.lease_id)
        {
            let _ = standing
                .post_empty::<RevokeResponse>(&format!(
                    "/v1/elevation/leases/{id}/revoke"
                ))
                .await;
        }
    }
}

/// Acquires an in-memory elevation lease for `role` (or reuses an existing
/// ambient `clu sudo` session if `client.is_elevated()` already meets `role`).
pub async fn acquire_in_memory_elevation(
    client: CluClient,
    role: Role,
    ttl_secs: u64,
    reason: &str,
    enrolled: Option<&EnrolledFactorInfo>,
) -> Result<InMemoryElevationLease> {
    if client.is_elevated() {
        let ambient_ok = active_elevation_for_org(&client.ctx.meta.org_name)
            .and_then(|e| e.role.parse::<Role>().ok())
            .is_some_and(|r| r >= role);
        if ambient_ok {
            return Ok(InMemoryElevationLease {
                standing_client: None,
                elevated_client: client,
                lease_id: None,
            });
        }
    }

    let endpoint = client.endpoint_override().map(str::to_string);
    let standing = if client.is_elevated() {
        let standing_ctx =
            load_active_context(Some(&client.ctx.meta.org_name))?;
        CluClient::connect_standing(standing_ctx, endpoint).await?
    } else {
        client
    };

    let status: ElevationAuthStatusResponse =
        standing.get_json("/v1/elevation/auth").await?;
    if !status.enrolled {
        bail!(
            "step-up elevation auth is not enrolled for `{}`; run \
             `clu sudo enroll` first",
            status.username
        );
    }
    if !status.eligible_roles.contains(&role) {
        bail!(
            "principal `{}` is not eligible to elevate to `{role}`",
            status.username
        );
    }

    // If TOTP was just enrolled in this exact 30-second window, wait cleanly
    // for the next 30-second TOTP step so single-use replay protection never
    // rejects the newly enrolled user's first follow-up elevation.
    if let Some(EnrolledFactorInfo::Totp { enrolled_unix_secs }) = enrolled {
        let enrolled_step = enrolled_unix_secs.div_euclid(30);
        let now = chrono::Utc::now().timestamp();
        if now.div_euclid(30) == enrolled_step {
            let next_boundary = (enrolled_step + 1) * 30;
            let wait_secs =
                u64::try_from((next_boundary - now).max(1)).unwrap_or(1);
            println!(
                "Waiting {wait_secs}s for the next 30-second TOTP code \
                 before elevating..."
            );
            tokio::time::sleep(std::time::Duration::from_secs(wait_secs))
                .await;
        }
    }

    let (factor, credential) = match enrolled {
        Some(EnrolledFactorInfo::Passphrase(pass))
            if status.factors.contains(&ElevationFactorKind::Passphrase) =>
        {
            (
                ElevationFactorKind::Passphrase,
                Zeroizing::new(pass.to_string()),
            )
        }
        _ => resolve_step_up_credential(&status, None, None)?,
    };

    let (csr_pem, raw_key) =
        generate_p384_csr(&standing.ctx.meta.username, &[], &[])?;
    let elev_key = Zeroizing::new(raw_key);
    let resp: CreateElevationLeaseResponse = standing
        .post_json_non_idempotent(
            "/v1/elevation/leases",
            &CreateElevationLeaseRequest {
                role,
                ttl_secs: Some(ttl_secs),
                reason: Some(reason.to_string()),
                factor,
                credential: credential.to_string(),
                csr_pem,
                include_kubeconfig: false,
            },
        )
        .await?;
    let elevated_client = standing.with_override_credentials(
        resp.cert.chain_pem.clone(),
        elev_key.to_string(),
    );
    Ok(InMemoryElevationLease {
        standing_client: Some(standing),
        elevated_client,
        lease_id: Some(resp.lease.lease_id.clone()),
    })
}

struct EphemeralElevationSession {
    standing_client: CluClient,
    org_name: String,
    lease: ucloud_core::ElevationLeaseRecord,
    dir: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    kubeconfig_path: PathBuf,
    has_kubeconfig: bool,
}

impl Drop for EphemeralElevationSession {
    fn drop(&mut self) {
        wipe_ephemeral_dir(&self.dir);
    }
}

impl EphemeralElevationSession {
    async fn revoke_and_cleanup(self) -> Result<()> {
        let res = self
            .standing_client
            .post_empty::<RevokeResponse>(&format!(
                "/v1/elevation/leases/{}/revoke",
                self.lease.lease_id
            ))
            .await;
        wipe_ephemeral_dir(&self.dir);
        res.map(|_| ())
    }
}

async fn mint_elevation_lease(
    standing_client: &CluClient,
    opts: &SudoOpts,
    ttl_secs: u64,
) -> Result<(CreateElevationLeaseResponse, Zeroizing<String>)> {
    let username = standing_client.ctx.meta.username.clone();
    let status: ElevationAuthStatusResponse =
        standing_client.get_json("/v1/elevation/auth").await?;
    if status.eligible_roles.is_empty() {
        bail!("principal `{username}` is not eligible for admin elevation");
    }
    if !status.enrolled {
        bail!(
            "step-up elevation auth is not enrolled for `{username}`; run \
             `clu sudo enroll` first"
        );
    }
    if let Some(until) = status.locked_until {
        bail!(
            "elevation is locked until {} after failed attempts (use \
             `clu recovery admin-cert --reset-elevation` for offline recovery)",
            until.to_rfc3339()
        );
    }

    let role = opts.role.unwrap_or_else(|| {
        if status.eligible_roles.contains(&Role::OrgAdmin) {
            Role::OrgAdmin
        } else {
            Role::ClusterAdmin
        }
    });
    if !status.eligible_roles.contains(&role) {
        bail!(
            "principal `{username}` cannot elevate to `{role}` (eligible: {})",
            format_roles(&status.eligible_roles)
        );
    }

    let (factor, credential) =
        resolve_step_up_credential(&status, opts.factor, opts.passphrase_fd)?;
    let (csr_pem, raw_key) = generate_p384_csr(&username, &[], &[])?;
    let elev_key = Zeroizing::new(raw_key);

    let resp: CreateElevationLeaseResponse = standing_client
        .post_json_non_idempotent(
            "/v1/elevation/leases",
            &CreateElevationLeaseRequest {
                role,
                ttl_secs: Some(ttl_secs),
                reason: opts.reason.clone(),
                factor,
                credential: credential.to_string(),
                csr_pem,
                include_kubeconfig: true,
            },
        )
        .await?;
    Ok((resp, elev_key))
}

async fn acquire_elevation_session(
    opts: &SudoOpts,
    ttl_secs: u64,
) -> Result<EphemeralElevationSession> {
    let ctx = load_active_context(opts.org.as_deref())?;
    let org_name = ctx.meta.org_name.clone();
    let standing_client =
        CluClient::connect_standing(ctx, opts.endpoint.clone()).await?;
    let (resp, elev_key) =
        mint_elevation_lease(&standing_client, opts, ttl_secs).await?;

    match write_ephemeral_session_files(&resp, &elev_key) {
        Ok((dir, cert_path, key_path, kubeconfig_path, has_kubeconfig)) => {
            if !has_kubeconfig {
                eprintln!(
                    "Warning: controller returned no Kubernetes kubeconfig \
                     (k3s may be unavailable); `KUBECONFIG` points to an \
                     empty tmpfs file so `kubectl` will not fall back to \
                     ~/.kube/config."
                );
            }
            Ok(EphemeralElevationSession {
                standing_client,
                org_name,
                lease: resp.lease.clone(),
                dir,
                cert_path,
                key_path,
                kubeconfig_path,
                has_kubeconfig,
            })
        }
        Err(err) => {
            // Roll back the server lease immediately if local tmpfs setup fails.
            let _ = standing_client
                .post_empty::<RevokeResponse>(&format!(
                    "/v1/elevation/leases/{}/revoke",
                    resp.lease.lease_id
                ))
                .await;
            Err(err)
        }
    }
}

fn write_ephemeral_session_files(
    resp: &CreateElevationLeaseResponse,
    elev_key: &str,
) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf, bool)> {
    let dir = create_ephemeral_tmpfs_dir()?;
    let result = (|| -> Result<(PathBuf, PathBuf, PathBuf, bool)> {
        let cert_path = dir.join("elevated.crt");
        let key_path = dir.join("elevated.key");
        let kubeconfig_path = dir.join("kubeconfig");
        write_mode(&cert_path, &resp.cert.chain_pem, 0o600)?;
        write_mode(&key_path, elev_key, 0o600)?;
        // Always write a tmpfs kubeconfig (empty when k3s is unavailable) so
        // `KUBECONFIG` never silently falls back to ~/.kube/config.
        let (kc_content, has_kubeconfig) = match &resp.kubeconfig_yaml {
            Some(kc) => (kc.as_str(), true),
            None => ("", false),
        };
        write_mode(&kubeconfig_path, kc_content, 0o600)?;
        Ok((cert_path, key_path, kubeconfig_path, has_kubeconfig))
    })();
    match result {
        Ok((cert_path, key_path, kubeconfig_path, has_kubeconfig)) => {
            Ok((dir, cert_path, key_path, kubeconfig_path, has_kubeconfig))
        }
        Err(err) => {
            wipe_ephemeral_dir(&dir);
            Err(err)
        }
    }
}

fn apply_elevation_env(
    cmd: &mut TokioCommand,
    s: &EphemeralElevationSession,
    endpoint: Option<&str>,
) {
    cmd.env_remove(ENV_ELEVATION_PASSPHRASE)
        .env(ENV_ELEVATION_CERT, &s.cert_path)
        .env(ENV_ELEVATION_KEY, &s.key_path)
        .env(ENV_ELEVATION_LEASE, &s.lease.lease_id)
        .env(ENV_ELEVATION_ORG, &s.org_name)
        .env(ENV_ELEVATION_ROLE, s.lease.elevated_role.to_string())
        .env(ENV_ELEVATION_EXPIRES, s.lease.expires_at.to_rfc3339())
        .env(ENV_ELEVATION_DIR, &s.dir)
        .env("KUBECONFIG", &s.kubeconfig_path);
    if let Some(ep) = endpoint {
        cmd.env("UCLOUD_ENDPOINT", ep);
    }
}

fn apply_cached_slot_env(
    cmd: &mut TokioCommand,
    slot: &CachedLeaseSlot,
    endpoint: Option<&str>,
) {
    cmd.env_remove(ENV_ELEVATION_PASSPHRASE)
        .env(ENV_ELEVATION_CERT, &slot.cert_path)
        .env(ENV_ELEVATION_KEY, &slot.key_path)
        .env(ENV_ELEVATION_LEASE, &slot.meta.lease_id)
        .env(ENV_ELEVATION_ORG, &slot.meta.org_name)
        .env(ENV_ELEVATION_ROLE, slot.meta.role.to_string())
        .env(ENV_ELEVATION_EXPIRES, slot.meta.expires_at.to_rfc3339())
        .env(ENV_ELEVATION_DIR, &slot.dir)
        .env("KUBECONFIG", &slot.kubeconfig_path);
    if let Some(ep) = endpoint {
        cmd.env("UCLOUD_ENDPOINT", ep);
    }
}

fn resolve_step_up_credential(
    status: &ElevationAuthStatusResponse,
    preferred: Option<ElevationFactorKind>,
    passphrase_fd: Option<u32>,
) -> Result<(ElevationFactorKind, Zeroizing<String>)> {
    if preferred != Some(ElevationFactorKind::Totp) {
        if let Some(secret) = read_non_interactive_passphrase(passphrase_fd)? {
            if !status.factors.contains(&ElevationFactorKind::Passphrase) {
                bail!(
                    "passphrase factor is not enrolled for `{}`; enroll it or \
                     authenticate interactively with TOTP",
                    status.username
                );
            }
            return Ok((ElevationFactorKind::Passphrase, secret));
        }
    }

    let factor = match preferred {
        Some(f) => {
            if !status.factors.contains(&f) {
                bail!(
                    "elevation factor `{f}` is not enrolled for `{}` \
                     (enrolled: {})",
                    status.username,
                    status
                        .factors
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            f
        }
        None => {
            if status.factors.len() == 1 {
                status.factors[0]
            } else if status.factors.contains(&ElevationFactorKind::Totp) {
                ElevationFactorKind::Totp
            } else {
                ElevationFactorKind::Passphrase
            }
        }
    };

    if !std::io::stdin().is_terminal() {
        bail!(
            "interactive TTY required for `clu sudo` (or pass \
             `--elevation-passphrase-fd <fd>` / `{ENV_ELEVATION_PASSPHRASE}` \
             for non-interactive automation)"
        );
    }

    let prompt = match factor {
        ElevationFactorKind::Passphrase => {
            let p = Password::new()
                .with_prompt(format!(
                    "[clu sudo] Elevation passphrase for `{}`",
                    status.username
                ))
                .interact()?;
            Zeroizing::new(p)
        }
        ElevationFactorKind::Totp => {
            let code: String = Input::new()
                .with_prompt(format!(
                    "[clu sudo] 6-digit TOTP code for `{}`",
                    status.username
                ))
                .interact_text()?;
            Zeroizing::new(code.trim().to_string())
        }
    };
    Ok((factor, prompt))
}

pub fn read_non_interactive_passphrase(
    passphrase_fd: Option<u32>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(fd) = passphrase_fd {
        let raw = std::fs::read_to_string(format!("/proc/self/fd/{fd}"))
            .with_context(|| {
                format!("reading elevation passphrase from fd {fd}")
            })?;
        let trimmed = raw.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.is_empty() {
            bail!("elevation passphrase read from fd {fd} was empty");
        }
        return Ok(Some(Zeroizing::new(trimmed)));
    }
    if let Ok(val) = std::env::var(ENV_ELEVATION_PASSPHRASE) {
        if !val.is_empty() {
            return Ok(Some(Zeroizing::new(val)));
        }
    }
    Ok(None)
}

fn prompt_new_passphrase() -> Result<Zeroizing<String>> {
    let p = Password::new()
        .with_prompt("New elevation passphrase (min 12 chars)")
        .with_confirmation(
            "Confirm elevation passphrase",
            "passphrases did not match",
        )
        .interact()?;
    if p.len() < 12 {
        bail!("elevation passphrase must be at least 12 characters");
    }
    Ok(Zeroizing::new(p))
}

fn create_ephemeral_tmpfs_dir() -> Result<PathBuf> {
    let (base, is_tmpfs) = choose_ephemeral_base_dir();
    if !is_tmpfs {
        eprintln!(
            "Warning: no private tmpfs (`$XDG_RUNTIME_DIR` or `/dev/shm`) \
             available; writing ephemeral `clu sudo` credentials under {}",
            base.display()
        );
    }
    let suffix: [u8; 8] = rand::rng().random();
    let dir = base.join(format!("ucloud-sudo-{}", hex::encode(suffix)));
    std::fs::DirBuilder::new()
        .recursive(false)
        .mode(0o700)
        .create(&dir)
        .with_context(|| {
            format!("creating ephemeral tmpfs dir {}", dir.display())
        })?;
    Ok(dir)
}

fn choose_ephemeral_base_dir() -> (PathBuf, bool) {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(xdg.trim());
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if meta.is_dir() && meta.permissions().mode().trailing_zeros() >= 6
            {
                return (p, true);
            }
        }
    }
    let shm = PathBuf::from("/dev/shm");
    if shm.is_dir() && !shm.is_symlink() {
        return (shm, true);
    }
    (std::env::temp_dir(), false)
}

fn wipe_ephemeral_dir(dir: &Path) {
    if dir.is_symlink() {
        return;
    }
    let valid_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("ucloud-sudo-"));
    if !valid_name {
        return;
    }
    for name in ["elevated.key", "kubeconfig", "elevated.crt", "bashrc"] {
        let p = dir.join(name);
        if p.exists() && !p.is_symlink() {
            let _ = secure_delete_file(&p);
        }
    }
    let _ = std::fs::remove_dir(dir);
}

fn format_roles(roles: &[Role]) -> String {
    if roles.is_empty() {
        "none".to_string()
    } else {
        roles
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_tmpfs_dir_has_0700_perms_and_wipes_cleanly() {
        let dir = create_ephemeral_tmpfs_dir().unwrap();
        let mode =
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        write_mode(&dir.join("elevated.key"), "secret-key", 0o600).unwrap();
        write_mode(&dir.join("kubeconfig"), "secret-token", 0o600).unwrap();
        wipe_ephemeral_dir(&dir);
        assert!(!dir.exists());
    }

    #[test]
    fn wipe_ephemeral_dir_refuses_non_ucloud_sudo_paths() {
        let tmp = tempfile::TempDir::new().unwrap();
        let decoy = tmp.path().join("important-dir");
        std::fs::create_dir(&decoy).unwrap();
        std::fs::write(decoy.join("elevated.key"), "keep").unwrap();
        wipe_ephemeral_dir(&decoy);
        assert!(decoy.join("elevated.key").exists());
    }

    #[test]
    fn ephemeral_session_writes_empty_kubeconfig_when_server_returns_none() {
        let now = chrono::Utc::now();
        let resp = CreateElevationLeaseResponse {
            lease: ucloud_core::ElevationLeaseRecord {
                lease_id: "el_test".into(),
                principal_id: ucloud_core::PrincipalId::new(),
                username: "alice".into(),
                elevated_role: Role::OrgAdmin,
                cert_serial_hex: "01:02".into(),
                k8s_service_account: None,
                k8s_namespace: None,
                reason: None,
                factor: ElevationFactorKind::Passphrase,
                issued_at: now,
                expires_at: now + chrono::Duration::minutes(5),
                revoked_at: None,
            },
            cert: ucloud_pki::IssuedCertBundle {
                cert_pem: "CERT".into(),
                chain_pem: "CHAIN".into(),
                key_pem: None,
                serial_hex: "01:02".into(),
                expires_at: now + chrono::Duration::minutes(5),
            },
            kubeconfig_yaml: None,
        };
        let (dir, _cert, _key, kc_path, has_kc) =
            write_ephemeral_session_files(&resp, "KEY").unwrap();
        assert!(!has_kc);
        assert!(kc_path.exists());
        assert_eq!(std::fs::read_to_string(&kc_path).unwrap(), "");
        let mode =
            std::fs::metadata(&kc_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        wipe_ephemeral_dir(&dir);
    }
}
