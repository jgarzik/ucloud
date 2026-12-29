use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use dialoguer::{Input, Password};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use ucloud_core::{
    validate_dns_label, ClusterConfig, ClusterId, NetworkId, OrgId,
};
use ucloud_pki::{DualRootKeypair, RecoveryKit};

use crate::context::{config_root, write_mode};

/// Local encrypted Org Root record stored under `<config_root>/roots/`.
///
/// The Org Root private key material is NEVER stored in plaintext — it is
/// sealed inside `recovery_kit` (Argon2id + ChaCha20Poly1305 or Shamir).
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalOrgRoot {
    pub version: u32,
    pub org_id: OrgId,
    pub network_id: NetworkId,
    pub cluster0_id: ClusterId,
    pub config: ClusterConfig,
    pub root_ca_cert_pem: String,
    pub recovery_kit: RecoveryKit,
    /// Directory where `clu init` wrote recovery artifacts (`--output-dir` or
    /// default `<config_root>/init/<org>`), tracked so `clu recovery cleanup`
    /// and plaintext backup warnings never miss custom output directories.
    #[serde(default)]
    pub init_output_dir: Option<PathBuf>,
}

pub fn org_root_path(org_name: &str) -> Result<PathBuf> {
    validate_dns_label(org_name, "org_name")?;
    Ok(config_root()?
        .join("roots")
        .join(format!("{org_name}.root.json")))
}

pub fn save_local_org_root(
    root: &LocalOrgRoot,
    force: bool,
) -> Result<PathBuf> {
    let path = org_root_path(&root.config.org_name)?;
    if !force && path.exists() {
        bail!(
            "local Org Root record for `{}` already exists at {}; pass \
             `--force` to overwrite",
            root.config.org_name,
            path.display()
        );
    }
    write_mode(&path, &serde_json::to_string_pretty(root)?, 0o600)?;
    Ok(path)
}

pub fn load_local_org_root(
    org_override: Option<&str>,
) -> Result<LocalOrgRoot> {
    let path = match org_override {
        Some(name) => org_root_path(name)?,
        None => resolve_active_or_single_org_root()?,
    };
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "missing local Org Root record at {}; run `clu init`, \
             `clu recovery restore`, or pass `--kit <recovery-kit.json>`",
            path.display()
        )
    })?;
    serde_json::from_str(&raw).context("parsing local Org Root record")
}

fn resolve_active_or_single_org_root() -> Result<PathBuf> {
    if let Ok(root) = config_root() {
        if let Ok(active) =
            std::fs::read_to_string(root.join("active-context"))
        {
            let name = active.trim();
            if validate_dns_label(name, "org_name").is_ok() {
                let candidate = org_root_path(name)?;
                if candidate.exists() {
                    return Ok(candidate);
                }
            }
        }
    }
    resolve_single_org_root()
}

/// Lists all locally stored encrypted Org Root records sorted by `org_name`.
pub fn list_local_org_roots() -> Result<Vec<LocalOrgRoot>> {
    let dir = config_root()?.join("roots");
    let mut roots = Vec::new();
    if !dir.exists() {
        return Ok(roots);
    }
    for entry in std::fs::read_dir(&dir)? {
        let p = entry?.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(rec) = serde_json::from_str::<LocalOrgRoot>(&raw) {
                roots.push(rec);
            }
        }
    }
    roots.sort_by(|a, b| a.config.org_name.cmp(&b.config.org_name));
    Ok(roots)
}

/// Loads a sealed `RecoveryKit` either from an explicit `--kit <path>` file
/// (accepting both `recovery-kit.ucloud-recovery.json` and `<org>.root.json`)
/// or from the local Org Root store (`~/.config/ucloud/roots/`).
pub fn load_recovery_kit(
    kit_path: Option<&Path>,
    org_override: Option<&str>,
) -> Result<RecoveryKit> {
    if let Some(path) = kit_path {
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!("reading recovery kit {}", path.display())
        })?;
        let kit = if let Ok(k) = serde_json::from_str::<RecoveryKit>(&raw) {
            k
        } else if let Ok(root) = serde_json::from_str::<LocalOrgRoot>(&raw) {
            root.recovery_kit
        } else {
            bail!(
                "{} is neither a RecoveryKit nor a LocalOrgRoot JSON file",
                path.display()
            );
        };
        if let Some(expected_org) = org_override {
            if kit.org_name != expected_org {
                bail!(
                    "recovery kit {} is for org `{}`, not `{expected_org}`",
                    path.display(),
                    kit.org_name
                );
            }
        }
        return Ok(kit);
    }
    Ok(load_local_org_root(org_override)?.recovery_kit)
}

/// Loads a `LocalOrgRoot` from `--kit <path>` (if provided) or the local store.
/// Returns `(org_root, from_local_store)` so callers know whether to persist
/// updated metadata back to `~/.config/ucloud/roots/<org>.root.json`.
pub fn load_org_root_or_kit(
    kit_path: Option<&Path>,
    org_override: Option<&str>,
) -> Result<(LocalOrgRoot, bool)> {
    let Some(path) = kit_path else {
        return Ok((load_local_org_root(org_override)?, true));
    };
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    if let Ok(root) = serde_json::from_str::<LocalOrgRoot>(&raw) {
        if let Some(expected) = org_override {
            if root.config.org_name != expected {
                bail!(
                    "root file {} is for org `{}`, not `{expected}`",
                    path.display(),
                    root.config.org_name
                );
            }
        }
        return Ok((root, false));
    }
    let kit: RecoveryKit = serde_json::from_str(&raw).with_context(|| {
        format!(
            "{} is neither a RecoveryKit nor a LocalOrgRoot JSON file",
            path.display()
        )
    })?;
    if let Some(expected) = org_override {
        if kit.org_name != expected {
            bail!(
                "recovery kit {} is for org `{}`, not `{expected}`",
                path.display(),
                kit.org_name
            );
        }
    }
    let cfg = load_companion_config(path, &kit.org_name)?;
    let root = LocalOrgRoot {
        version: 1,
        org_id: kit.org_id.clone(),
        network_id: NetworkId::new(),
        cluster0_id: ClusterId::new(),
        config: cfg,
        root_ca_cert_pem: kit.root_ca_cert_pem.clone(),
        recovery_kit: kit,
        init_output_dir: path.parent().map(Path::to_path_buf),
    };
    Ok((root, false))
}

fn load_companion_config(
    kit_path: &Path,
    org_name: &str,
) -> Result<ClusterConfig> {
    let mut mismatch_note: Option<String> = None;

    if let Some(parent) = kit_path.parent() {
        for candidate in [
            parent.join(format!("{org_name}.toml")),
            parent.join("ucloud.toml"),
        ] {
            if !candidate.exists() {
                continue;
            }
            let raw = std::fs::read_to_string(&candidate)?;
            let cfg = ClusterConfig::from_toml(&raw)?;
            if cfg.org_name != org_name {
                mismatch_note = Some(format!(
                    "{} is for org `{}`, not `{org_name}`",
                    candidate.display(),
                    cfg.org_name
                ));
                continue;
            }
            require_explicit_cidrs_in_toml(&raw, &candidate)?;
            return Ok(cfg);
        }
    }
    if let Ok(local) = load_local_org_root(Some(org_name)) {
        if local.config.org_name == org_name {
            return Ok(local.config);
        }
    }
    if let Ok(root_dir) = config_root() {
        let init_toml =
            root_dir.join("init").join(org_name).join("ucloud.toml");
        if init_toml.exists() {
            let raw = std::fs::read_to_string(&init_toml)?;
            let cfg = ClusterConfig::from_toml(&raw)?;
            if cfg.org_name == org_name {
                require_explicit_cidrs_in_toml(&raw, &init_toml)?;
                return Ok(cfg);
            }
        }
    }
    if let Some(note) = mismatch_note {
        bail!(
            "companion config mismatch ({note}); place a matching \
             `{org_name}.toml` or `ucloud.toml` with explicit CIDRs beside {}",
            kit_path.display()
        );
    }
    bail!(
        "could not find a matching `ucloud.toml` for `{org_name}` beside {} \
         or in local init/roots; place `ucloud.toml` (with explicit CIDRs) \
         next to the recovery kit or restore the local root first",
        kit_path.display()
    )
}

fn require_explicit_cidrs_in_toml(raw: &str, path: &Path) -> Result<()> {
    let val: toml::Value = toml::from_str(raw)?;
    let net = val.get("network").and_then(toml::Value::as_table);
    let has_all = net.is_some_and(|t| {
        t.contains_key("wireguard_cidr")
            && t.contains_key("pod_cidr")
            && t.contains_key("service_cidr")
    });
    if !has_all {
        bail!(
            "companion config {} is missing explicit `wireguard_cidr`, \
             `pod_cidr`, and `service_cidr` under `[network]`",
            path.display()
        );
    }
    Ok(())
}

/// Returns all directories where init/recovery artifacts for `org_name` may
/// reside (`<config_root>/init/<org>`, recorded `init_output_dir`, and any
/// caller-supplied `--dir`).
pub fn init_search_dirs(
    org_name: &str,
    extra_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |p: PathBuf| {
        let canon = std::fs::canonicalize(&p).unwrap_or(p);
        if !dirs.contains(&canon) {
            dirs.push(canon);
        }
    };
    if let Ok(root) = config_root() {
        push_unique(root.join("init").join(org_name));
    }
    if let Ok(local) = load_local_org_root(Some(org_name)) {
        if let Some(out) = local.init_output_dir {
            push_unique(out);
        }
    }
    if let Some(extra) = extra_dir {
        push_unique(extra.to_path_buf());
    }
    dirs
}

/// Returns any lingering plaintext recovery sheets (`paper-backup.txt` or
/// `shamir-share-*.txt`) across the default init dir and any recorded
/// `--output-dir`.
pub fn lingering_plaintext_backups(org_name: &str) -> Vec<PathBuf> {
    lingering_plaintext_backups_in(org_name, None)
}

pub fn lingering_plaintext_backups_in(
    org_name: &str,
    extra_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir in init_search_dirs(org_name, extra_dir) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                let is_txt = p
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
                if (name == "paper-backup.txt"
                    || (name.starts_with("shamir-share-") && is_txt))
                    && !found.contains(&p)
                {
                    found.push(p);
                }
            }
        }
    }
    found.sort();
    found
}

/// Returns any local sealed `recovery-kit.ucloud-recovery.json` copies found
/// across the init directories for `org_name`.
pub fn lingering_recovery_kits_in(
    org_name: &str,
    extra_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir in init_search_dirs(org_name, extra_dir) {
        let kit = dir.join("recovery-kit.ucloud-recovery.json");
        if kit.is_file() && !found.contains(&kit) {
            found.push(kit);
        }
    }
    found.sort();
    found
}

/// Overwrites `path` in-place with zero bytes, fsyncs, and removes it.
pub fn secure_delete_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let len = std::fs::metadata(path)
        .with_context(|| format!("stating {}", path.display()))?
        .len();
    if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
        let zeros = vec![0u8; usize::try_from(len.min(65536)).unwrap_or(4096)];
        let mut remaining = len;
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(zeros.len() as u64))
                .unwrap_or(zeros.len());
            let _ = file.write_all(&zeros[..chunk]);
            remaining -= chunk as u64;
        }
        let _ = file.sync_all();
    }
    std::fs::remove_file(path)
        .with_context(|| format!("removing {}", path.display()))?;
    Ok(())
}

fn resolve_single_org_root() -> Result<PathBuf> {
    let dir = config_root()?.join("roots");
    if !dir.exists() {
        bail!("no local Org Root records found; run `clu init` first");
    }
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let p = entry?.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            found.push(p);
        }
    }
    match found.len() {
        0 => bail!("no local Org Root records found; run `clu init` first"),
        1 => Ok(found.remove(0)),
        _ => bail!(
            "multiple local Org Root records exist; pass `--org <org_name>`"
        ),
    }
}

/// Unlocks a sealed `RecoveryKit` into memory using CLI passphrase, env var,
/// interactive prompt, or Shamir shares.
pub fn unlock_org_root(
    kit: &RecoveryKit,
    passphrase: Option<String>,
    shares: &[String],
) -> Result<DualRootKeypair> {
    let kp = if shares.is_empty() {
        let pass = match passphrase {
            Some(p) => p,
            None => match std::env::var("UCLOUD_RECOVERY_PASSPHRASE") {
                Ok(env_p) if !env_p.is_empty() => env_p,
                _ => Password::new()
                    .with_prompt(format!(
                        "Unlock Org Root passphrase for `{}`",
                        kit.org_name
                    ))
                    .interact()?,
            },
        };
        kit.unseal_with_passphrase(&pass)?
    } else {
        kit.unseal_with_shamir(shares)?
    };

    let pub_key = kp.public_key()?;
    if pub_key != kit.root_public_key {
        bail!("unlocked Org Root public key does not match metadata");
    }
    Ok(kp)
}

/// Interactive 2-word backup confirmation quiz for the 24-word BIP-39 recovery
/// phrase so an operator confirms they recorded it before continuing.
pub fn confirm_mnemonic_quiz(mnemonic: &str) -> Result<()> {
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    if words.len() != 24 {
        bail!("expected 24 recovery words, found {}", words.len());
    }
    let mut rng = rand::rng();
    let idx1: usize = rng.random_range(0..24);
    let mut idx2: usize = rng.random_range(0..24);
    while idx2 == idx1 {
        idx2 = rng.random_range(0..24);
    }

    println!(
        "\nConfirm you recorded the 24-word Org Root recovery phrase \
         (type two words):"
    );
    for idx in [idx1, idx2] {
        let answer: String = Input::new()
            .with_prompt(format!("  Word #{}", idx + 1))
            .interact_text()?;
        if answer.trim().to_ascii_lowercase() != words[idx] {
            bail!(
                "word #{} did not match; re-run `clu init` once ready to \
                 record the recovery phrase",
                idx + 1
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn companion_config_rejects_org_mismatch_and_missing_cidrs() {
        let dir = TempDir::new().unwrap();
        let kit_path = dir.path().join("work-kit.json");
        std::fs::write(&kit_path, "{}").unwrap();

        // Sibling ucloud.toml belongs to `home`, not `work`.
        let home_cfg =
            ClusterConfig::with_defaults("home", "alice", "203.0.113.10");
        std::fs::write(
            dir.path().join("ucloud.toml"),
            home_cfg.to_toml().unwrap(),
        )
        .unwrap();
        let err = load_companion_config(&kit_path, "work").unwrap_err();
        assert!(err.to_string().contains("mismatch"));

        // Minimal work.toml without explicit CIDRs must be rejected so we never
        // silently combine an offline kit with static 10.90/91/92 defaults.
        std::fs::write(
            dir.path().join("work.toml"),
            "org_name = \"work\"\nadmin_username = \"alice\"\n",
        )
        .unwrap();
        let missing_cidrs =
            load_companion_config(&kit_path, "work").unwrap_err();
        assert!(missing_cidrs
            .to_string()
            .contains("missing explicit `wireguard_cidr`"));

        // Matching work.toml with explicit CIDRs succeeds.
        let mut work_cfg =
            ClusterConfig::with_defaults("work", "alice", "203.0.113.20");
        work_cfg.network =
            ucloud_core::NetworkConfig::from_supernet_octet(143);
        std::fs::write(
            dir.path().join("work.toml"),
            work_cfg.to_toml().unwrap(),
        )
        .unwrap();
        let ok = load_companion_config(&kit_path, "work").unwrap();
        assert_eq!(ok.org_name, "work");
        assert_eq!(ok.network.wireguard_cidr.to_string(), "10.143.0.0/20");
    }
}
