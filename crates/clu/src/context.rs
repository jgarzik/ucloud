use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ucloud_core::Role;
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

pub fn save_context(
    manifest: &GlobalManifest,
    cert: &IssuedCertBundle,
    key_pem: &str,
    username: &str,
    role: Role,
    k8s_namespace: &str,
    endpoint_override: Option<String>,
) -> Result<PathBuf> {
    manifest.verify()?;
    let root = config_root()?;
    let org_name = &manifest.authoritative.org_name;
    let ctx_dir = root.join("contexts").join(org_name);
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
    let org_name = match org_override {
        Some(name) => name.to_string(),
        None => std::fs::read_to_string(root.join("active-context"))
            .context(
                "no active context; run `clu init` or `clu enroll` first",
            )?
            .trim()
            .to_string(),
    };
    let dir = root.join("contexts").join(&org_name);
    if !dir.exists() {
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

pub fn list_contexts() -> Result<(Option<String>, Vec<String>)> {
    let root = config_root()?;
    let active = std::fs::read_to_string(root.join("active-context"))
        .ok()
        .map(|s| s.trim().to_string());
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

pub fn set_active_context(org_name: &str) -> Result<()> {
    let root = config_root()?;
    let dir = root.join("contexts").join(org_name);
    if !dir.exists() {
        bail!("context `{org_name}` does not exist");
    }
    write_mode(&root.join("active-context"), org_name, 0o644)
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

pub fn write_mode(path: &Path, content: &str, mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content)
        .with_context(|| format!("writing {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {:o} {}", mode, path.display()))?;
    Ok(())
}
