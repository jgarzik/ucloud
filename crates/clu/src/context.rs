use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ucloud_core::{validate_dns_label, Role};
use ucloud_manifest::GlobalManifest;
use ucloud_pki::IssuedCertBundle;

/// Persisted metadata for an enrolled organization context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextMeta {
    pub org_name: String,
    pub username: String,
    pub role: Role,
    pub k8s_namespace: String,
    pub cert_issued_at: DateTime<Utc>,
    pub cert_expires_at: DateTime<Utc>,
    pub endpoint_override: Option<String>,
}

/// Loaded local CLI context (Global Manifest + client mTLS identity).
pub struct LoadedContext {
    pub dir: PathBuf,
    pub meta: ContextMeta,
    pub manifest: GlobalManifest,
    pub cert_chain_pem: String,
    pub key_pem: String,
}

/// Returns the root `clu` configuration directory (`UCLOUD_CONFIG_DIR` or
/// `~/.config/ucloud`).
pub fn config_root() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("UCLOUD_CONFIG_DIR") {
        if !custom.trim().is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    let home =
        std::env::var("HOME").context("HOME environment variable unset")?;
    Ok(PathBuf::from(home).join(".config").join("ucloud"))
}

#[allow(clippy::too_many_arguments)]
pub fn save_context(
    manifest: &GlobalManifest,
    cert: &IssuedCertBundle,
    key_pem: &str,
    username: &str,
    role: Role,
    k8s_namespace: &str,
    endpoint_override: Option<String>,
    allow_overwrite: bool,
) -> Result<PathBuf> {
    manifest.verify()?;
    let root = config_root()?;
    let org_name = &manifest.authoritative.org_name;
    validate_dns_label(org_name, "org_name")?;
    let ctx_dir = root.join("contexts").join(org_name);
    if !allow_overwrite && ctx_dir.join("context.json").exists() {
        bail!(
            "context `{org_name}` already exists at {}; pass `--force` to \
             overwrite existing credentials",
            ctx_dir.display()
        );
    }
    std::fs::create_dir_all(&ctx_dir)?;

    write_mode(
        &ctx_dir.join("manifest.json"),
        &manifest.to_pretty_json()?,
        0o644,
    )?;
    write_mode(&ctx_dir.join("client.crt"), &cert.chain_pem, 0o644)?;
    write_mode(&ctx_dir.join("client.key"), key_pem, 0o600)?;

    let meta = ContextMeta {
        org_name: org_name.clone(),
        username: username.to_string(),
        role,
        k8s_namespace: k8s_namespace.to_string(),
        cert_issued_at: Utc::now(),
        cert_expires_at: cert.expires_at,
        endpoint_override,
    };
    write_mode(
        &ctx_dir.join("context.json"),
        &serde_json::to_string_pretty(&meta)?,
        0o600,
    )?;
    write_mode(&root.join("active-context"), org_name, 0o644)?;
    Ok(ctx_dir)
}

pub fn load_active_context(
    org_override: Option<&str>,
) -> Result<LoadedContext> {
    let root = config_root()?;
    let org_name = if let Some(name) = org_override {
        validate_dns_label(name, "org_name")?;
        name.to_string()
    } else {
        resolve_default_org_name(&root)?
    };
    let dir = root.join("contexts").join(&org_name);
    if !dir.exists() {
        let root_record =
            root.join("roots").join(format!("{org_name}.root.json"));
        if root_record.exists() {
            bail!(
                "organization `{org_name}` is initialized locally (init-only) \
                 but not yet bootstrapped; run `clu bootstrap --org {org_name} \
                 --ssh ubuntu@<server-ip>` first"
            );
        }
        bail!("context `{org_name}` not found in {}", dir.display());
    }
    let meta: ContextMeta = serde_json::from_str(&std::fs::read_to_string(
        dir.join("context.json"),
    )?)?;
    let manifest = GlobalManifest::from_json(&std::fs::read_to_string(
        dir.join("manifest.json"),
    )?)?;
    let cert_chain_pem = std::fs::read_to_string(dir.join("client.crt"))?;
    let key_pem = std::fs::read_to_string(dir.join("client.key"))?;
    Ok(LoadedContext {
        dir,
        meta,
        manifest,
        cert_chain_pem,
        key_pem,
    })
}

/// Resolves the target organization when `--org` is omitted:
/// 1. Active `UCLOUD_ELEVATION_ORG` session (so `clu --org foo sudo -- clu ...`
///    targets `foo` inside child commands regardless of `active-context`)
/// 2. `active-context` file if present and non-empty
/// 3. The sole enrolled context in `contexts/` (when only 1 exists)
/// 4. The sole `init-only` root in `roots/` (so callers get a clear
///    "not yet bootstrapped" message instead of "no active context")
fn resolve_default_org_name(root: &Path) -> Result<String> {
    if let Ok(elev_org) = std::env::var(crate::sudo::ENV_ELEVATION_ORG) {
        let trimmed = elev_org.trim();
        if !trimmed.is_empty()
            && validate_dns_label(trimmed, "org_name").is_ok()
            && crate::sudo::active_elevation_for_org(trimmed).is_some()
        {
            return Ok(trimmed.to_string());
        }
    }

    if let Ok(raw) = std::fs::read_to_string(root.join("active-context")) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            validate_dns_label(trimmed, "org_name")?;
            return Ok(trimmed.to_string());
        }
    }

    let (_, enrolled) = list_contexts()?;
    if enrolled.len() == 1 {
        return Ok(enrolled[0].clone());
    }
    if enrolled.len() > 1 {
        bail!(
            "no active context selected (found: {}); run `clu context use \
             <org>` or pass `--org <org>`",
            enrolled.join(", ")
        );
    }

    // No enrolled contexts exist; check if a single init-only root exists.
    let roots_dir = root.join("roots");
    let mut init_orgs = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&roots_dir) {
        for entry in entries.flatten() {
            if let Some(stem) = entry
                .path()
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".root.json"))
            {
                if validate_dns_label(stem, "org_name").is_ok() {
                    init_orgs.push(stem.to_string());
                }
            }
        }
    }
    init_orgs.sort();
    match init_orgs.len() {
        1 => Ok(init_orgs.remove(0)),
        0 => bail!("no active context; run `clu init` or `clu enroll` first"),
        _ => bail!(
            "multiple organizations initialized ({}); run `clu context use \
             <org>` or pass `--org <org>`",
            init_orgs.join(", ")
        ),
    }
}

pub fn list_contexts() -> Result<(Option<String>, Vec<String>)> {
    let root = config_root()?;
    let active = std::fs::read_to_string(root.join("active-context"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ctx_root = root.join("contexts");
    let mut names = Vec::new();
    if ctx_root.exists() {
        for entry in std::fs::read_dir(ctx_root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    names.push(name.to_string());
                }
            }
        }
    }
    names.sort();
    Ok((active, names))
}

/// Sets the active organization context. Accepts both enrolled contexts
/// (`contexts/<org>`) and initialized-only organizations
/// (`roots/<org>.root.json`). Returns `Ok(true)` if enrolled, `Ok(false)` if
/// `init-only`.
pub fn set_active_context(org_name: &str) -> Result<bool> {
    validate_dns_label(org_name, "org_name")?;
    let root = config_root()?;
    let ctx_dir = root.join("contexts").join(org_name);
    let root_file = root.join("roots").join(format!("{org_name}.root.json"));
    let is_enrolled = ctx_dir.exists();
    if !is_enrolled && !root_file.exists() {
        bail!(
            "organization `{org_name}` does not exist locally; run `clu context list`"
        );
    }
    write_mode(&root.join("active-context"), org_name, 0o644)?;
    Ok(is_enrolled)
}

impl LoadedContext {
    /// Returns true once the local X.509 certificate has passed 50% of its TTL.
    pub fn needs_auto_renewal(&self) -> bool {
        let total = (self.meta.cert_expires_at - self.meta.cert_issued_at)
            .num_seconds()
            .max(1);
        let remaining = (self.meta.cert_expires_at - Utc::now()).num_seconds();
        remaining <= total / 2
    }

    pub fn update_manifest(&mut self, next: GlobalManifest) -> Result<()> {
        self.manifest.verify_update(&next)?;
        write_mode(
            &self.dir.join("manifest.json"),
            &next.to_pretty_json()?,
            0o644,
        )?;
        self.manifest = next;
        Ok(())
    }

    pub fn update_credentials(
        &mut self,
        cert: &IssuedCertBundle,
        new_key_pem: &str,
    ) -> Result<()> {
        write_mode(&self.dir.join("client.crt"), &cert.chain_pem, 0o644)?;
        write_mode(&self.dir.join("client.key"), new_key_pem, 0o600)?;
        self.meta.cert_issued_at = Utc::now();
        self.meta.cert_expires_at = cert.expires_at;
        write_mode(
            &self.dir.join("context.json"),
            &serde_json::to_string_pretty(&self.meta)?,
            0o600,
        )?;
        self.cert_chain_pem.clone_from(&cert.chain_pem);
        self.key_pem = new_key_pem.to_string();
        Ok(())
    }
}

/// Atomically writes `content` to `path` with exact Unix `mode` from creation
/// (no world-readable window, crash-safe via fsync + rename).
pub fn write_mode(path: &Path, content: &str, mode: u32) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("clu");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path =
        parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .with_context(|| {
            format!("creating temp file {}", tmp_path.display())
        })?;
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("writing {}", path.display()));
    }
    drop(file);
    std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {:o} {}", mode, tmp_path.display()))?;
    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming into {}", path.display()))?;
    Ok(())
}
