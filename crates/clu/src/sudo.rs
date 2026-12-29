//! `clu sudo` — Just-In-Time privilege elevation with `tmpfs` credential
//! isolation and instant server-side revocation.

use std::io::IsTerminal;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use dialoguer::{Input, Password, Select};
use rand::RngExt;
use ucloud_api::{
    BeginTotpEnrollResponse, CreateElevationLeaseRequest,
    CreateElevationLeaseResponse, ElevationAuthStatusResponse,
    EnrollElevationFactorRequest, ListElevationLeasesResponse, RevokeResponse,
    DEFAULT_ELEVATION_CMD_TTL_SECS, DEFAULT_ELEVATION_SHELL_TTL_SECS,
};
use ucloud_core::{parse_duration_secs, ElevationFactorKind, Role};
use ucloud_pki::generate_p384_csr;
use zeroize::Zeroizing;

use crate::client::CluClient;
use crate::context::{load_active_context, write_mode};
use crate::vault::secure_delete_file;

pub const ENV_ELEVATION_CERT: &str = "UCLOUD_ELEVATION_CERT";
pub const ENV_ELEVATION_KEY: &str = "UCLOUD_ELEVATION_KEY";
pub const ENV_ELEVATION_LEASE: &str = "UCLOUD_ELEVATION_LEASE";
pub const ENV_ELEVATION_ORG: &str = "UCLOUD_ELEVATION_ORG";
pub const ENV_ELEVATION_ROLE: &str = "UCLOUD_ELEVATION_ROLE";
pub const ENV_ELEVATION_EXPIRES: &str = "UCLOUD_ELEVATION_EXPIRES";
pub const ENV_ELEVATION_DIR: &str = "UCLOUD_ELEVATION_DIR";
pub const ENV_ELEVATION_PASSPHRASE: &str = "UCLOUD_ELEVATION_PASSPHRASE";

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
///
/// Returns `Some(passphrase)` in a `Zeroizing` buffer when a passphrase was
/// enrolled so callers like `clu bootstrap --ha-peers --connect --seal` can
/// mint a short-lived in-memory lease without re-prompting.
pub async fn enroll_elevation_with_client(
    client: &CluClient,
    factor_opt: Option<ElevationFactorKind>,
    passphrase_fd: Option<u32>,
) -> Result<Option<Zeroizing<String>>> {
    let status: ElevationAuthStatusResponse =
        client.get_json("/v1/elevation/auth").await?;
    if status.eligible_roles.is_empty() {
        bail!(
            "principal `{}` is not eligible for admin elevation",
            status.username
        );
    }

    // If non-interactive passphrase is supplied via FD or env, enroll directly.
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
        return Ok(Some(secret));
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
            Ok(Some(pass))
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
            Ok(None)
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
pub async fn cmd_sudo_status(
    org: Option<&str>,
    endpoint: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let org_name = ctx.meta.org_name.clone();
    let client = CluClient::connect(ctx, endpoint).await?;
    let auth: ElevationAuthStatusResponse =
        client.get_json("/v1/elevation/auth").await?;
    let leases: ListElevationLeasesResponse =
        client.get_json("/v1/elevation/leases").await?;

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
    if let Some(env) = active_elevation_for_org(&org_name) {
        println!(
            "Current shell:  ELEVATED (lease `{}`, role `{}`, expires {})",
            env.lease_id, env.role, env.expires
        );
    } else {
        println!("Current shell:  standing (non-admin)");
    }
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

/// Immediately revokes an active elevation lease (or all leases owned by this
/// user) and wipes any local `tmpfs` elevation directory.
pub async fn cmd_sudo_drop(
    org: Option<&str>,
    endpoint: Option<String>,
    lease_id: Option<String>,
) -> Result<()> {
    let ctx = load_active_context(org)?;
    let org_name = ctx.meta.org_name.clone();
    let active_env = active_elevation_for_org(&org_name);
    let client = CluClient::connect(ctx, endpoint).await?;

    let targets: Vec<String> = if let Some(id) = lease_id {
        vec![id]
    } else if let Some(env) = &active_env {
        vec![env.lease_id.clone()]
    } else {
        let list: ListElevationLeasesResponse =
            client.get_json("/v1/elevation/leases").await?;
        list.leases
            .into_iter()
            .filter(|l| l.username == client.ctx.meta.username)
            .map(|l| l.lease_id)
            .collect()
    };

    if targets.is_empty() {
        println!("No active elevation leases to drop.");
        return Ok(());
    }
    for id in targets {
        let resp: RevokeResponse = client
            .post_empty(&format!("/v1/elevation/leases/{id}/revoke"))
            .await?;
        println!("Dropped elevation lease `{}`.", resp.target);
    }
    if let Some(env) = active_env {
        if let Some(dir) = env.dir {
            wipe_ephemeral_dir(&dir);
        }
    }
    Ok(())
}

/// Runs a single command with an isolated ephemeral elevation lease (`5m`
/// default ceiling) and immediately revokes + wipes credentials when the
/// command exits.
pub async fn cmd_sudo_exec(opts: SudoOpts, command: &[String]) -> Result<i32> {
    if command.is_empty() {
        bail!("provide a command after `--` (e.g. `clu sudo -- kubectl ...`)");
    }
    let ttl_secs = match &opts.ttl {
        Some(raw) => parse_duration_secs(raw)?,
        None => DEFAULT_ELEVATION_CMD_TTL_SECS,
    };
    let session = acquire_elevation_session(&opts, ttl_secs).await?;

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    apply_elevation_env(&mut cmd, &session);

    let status = cmd
        .status()
        .with_context(|| format!("executing `{}`", command[0]));
    let exit_code = match status {
        Ok(st) => st.code().unwrap_or(1),
        Err(err) => {
            session.revoke_and_cleanup().await;
            return Err(err);
        }
    };
    session.revoke_and_cleanup().await;
    Ok(exit_code)
}

/// Spawns an interactive elevated subshell with isolated `tmpfs` credentials
/// (`KUBECONFIG` + `UCLOUD_ELEVATION_*`), revoking the lease and wiping
/// credentials immediately on exit.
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
         Type `exit` or run `clu sudo drop` to revoke immediately."
    );
    if session.kubeconfig_path.is_some() {
        eprintln!(
            "[ucloud:ADMIN] Isolated KUBECONFIG active in tmpfs \
             (~/.kube/config untouched)."
        );
    }

    let mut cmd = Command::new(&shell);
    apply_elevation_env(&mut cmd, &session);
    // Provide a clear visual indicator for bash/sh shells without breaking
    // non-interactive invocations.
    let prompt = format!(
        "[ucloud:ADMIN:{} until {exp_hhmmss}] \\u@\\h:\\w\\$ ",
        session.org_name
    );
    cmd.env("PS1", prompt);

    let status = cmd.status().with_context(|| format!("spawning `{shell}`"));
    let exit_code = match status {
        Ok(st) => st.code().unwrap_or(0),
        Err(err) => {
            session.revoke_and_cleanup().await;
            return Err(err);
        }
    };
    let lease_id = session.lease.lease_id.clone();
    session.revoke_and_cleanup().await;
    eprintln!(
        "[ucloud:ADMIN] Revoked elevation lease `{lease_id}` and wiped tmpfs \
         credentials."
    );
    Ok(exit_code)
}

/// Short-lived in-memory elevation lease (no disk or tmpfs files) used by
/// compound commands like `clu bootstrap --ha-peers --connect --seal` and
/// `clu wg up --seal`.
pub struct InMemoryElevationLease {
    standing_client: CluClient,
    pub elevated_client: CluClient,
    lease_id: Option<String>,
}

impl InMemoryElevationLease {
    /// Immediately revokes this in-memory lease if it was newly minted by
    /// `acquire_in_memory_elevation` (leaves ambient `clu sudo` leases intact).
    pub async fn revoke(self) {
        if let Some(id) = self.lease_id {
            let _ = self
                .standing_client
                .post_empty::<RevokeResponse>(&format!(
                    "/v1/elevation/leases/{id}/revoke"
                ))
                .await;
        }
    }
}

/// Acquires an in-memory elevation lease for `role` (or reuses an existing
/// ambient `clu sudo` session if `client.is_elevated()` is already true).
pub async fn acquire_in_memory_elevation(
    client: CluClient,
    role: Role,
    ttl_secs: u64,
    reason: &str,
    cached_passphrase: Option<&str>,
) -> Result<InMemoryElevationLease> {
    if client.is_elevated() {
        // Preserve ambient elevated session verbatim without minting or
        // revoking a nested lease.
        return Ok(InMemoryElevationLease {
            standing_client: CluClient::connect_standing(
                load_active_context(Some(&client.ctx.meta.org_name))?,
                None,
            )
            .await?,
            elevated_client: client,
            lease_id: None,
        });
    }

    let status: ElevationAuthStatusResponse =
        client.get_json("/v1/elevation/auth").await?;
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
    let (factor, credential) = if let Some(pass) = cached_passphrase {
        if status.factors.contains(&ElevationFactorKind::Passphrase) {
            (
                ElevationFactorKind::Passphrase,
                Zeroizing::new(pass.to_string()),
            )
        } else {
            resolve_step_up_credential(&status, None, None)?
        }
    } else {
        resolve_step_up_credential(&status, None, None)?
    };

    let (csr_pem, elev_key) =
        generate_p384_csr(&client.ctx.meta.username, &[], &[])?;
    let resp: CreateElevationLeaseResponse = client
        .post_json(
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
    let elevated_client = client
        .with_override_credentials(resp.cert.chain_pem.clone(), elev_key);
    Ok(InMemoryElevationLease {
        standing_client: client,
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
    kubeconfig_path: Option<PathBuf>,
}

impl EphemeralElevationSession {
    async fn revoke_and_cleanup(self) {
        let _ = self
            .standing_client
            .post_empty::<RevokeResponse>(&format!(
                "/v1/elevation/leases/{}/revoke",
                self.lease.lease_id
            ))
            .await;
        wipe_ephemeral_dir(&self.dir);
    }
}

async fn acquire_elevation_session(
    opts: &SudoOpts,
    ttl_secs: u64,
) -> Result<EphemeralElevationSession> {
    let ctx = load_active_context(opts.org.as_deref())?;
    let org_name = ctx.meta.org_name.clone();
    let username = ctx.meta.username.clone();
    let standing_client =
        CluClient::connect_standing(ctx, opts.endpoint.clone()).await?;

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
    let (csr_pem, elev_key) = generate_p384_csr(&username, &[], &[])?;

    let resp: CreateElevationLeaseResponse = standing_client
        .post_json(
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

    let dir = create_ephemeral_tmpfs_dir()?;
    let cert_path = dir.join("elevated.crt");
    let key_path = dir.join("elevated.key");
    write_mode(&cert_path, &resp.cert.chain_pem, 0o600)?;
    write_mode(&key_path, &elev_key, 0o600)?;
    let kubeconfig_path = if let Some(kc) = &resp.kubeconfig_yaml {
        let path = dir.join("kubeconfig");
        write_mode(&path, kc, 0o600)?;
        Some(path)
    } else {
        None
    };

    Ok(EphemeralElevationSession {
        standing_client,
        org_name,
        lease: resp.lease.clone(),
        dir,
        cert_path,
        key_path,
        kubeconfig_path,
    })
}

fn apply_elevation_env(cmd: &mut Command, s: &EphemeralElevationSession) {
    cmd.env(ENV_ELEVATION_CERT, &s.cert_path)
        .env(ENV_ELEVATION_KEY, &s.key_path)
        .env(ENV_ELEVATION_LEASE, &s.lease.lease_id)
        .env(ENV_ELEVATION_ORG, &s.org_name)
        .env(ENV_ELEVATION_ROLE, s.lease.elevated_role.to_string())
        .env(ENV_ELEVATION_EXPIRES, s.lease.expires_at.to_rfc3339())
        .env(ENV_ELEVATION_DIR, &s.dir);
    if let Some(kc) = &s.kubeconfig_path {
        cmd.env("KUBECONFIG", kc);
    }
}

fn resolve_step_up_credential(
    status: &ElevationAuthStatusResponse,
    preferred: Option<ElevationFactorKind>,
    passphrase_fd: Option<u32>,
) -> Result<(ElevationFactorKind, Zeroizing<String>)> {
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
    let base = choose_ephemeral_base_dir();
    let suffix: [u8; 8] = rand::rng().random();
    let dir = base.join(format!("ucloud-sudo-{}", hex::encode(suffix)));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .with_context(|| {
            format!("creating ephemeral tmpfs dir {}", dir.display())
        })?;
    Ok(dir)
}

fn choose_ephemeral_base_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(xdg.trim());
        if p.is_dir() {
            return p;
        }
    }
    let shm = PathBuf::from("/dev/shm");
    if shm.is_dir() {
        return shm;
    }
    std::env::temp_dir()
}

fn wipe_ephemeral_dir(dir: &Path) {
    for name in ["elevated.key", "kubeconfig", "elevated.crt"] {
        let p = dir.join(name);
        if p.exists() {
            let _ = secure_delete_file(&p);
        }
    }
    let _ = std::fs::remove_dir_all(dir);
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        write_mode(&dir.join("elevated.key"), "secret-key", 0o600).unwrap();
        write_mode(&dir.join("kubeconfig"), "secret-token", 0o600).unwrap();
        wipe_ephemeral_dir(&dir);
        assert!(!dir.exists());
    }
}
