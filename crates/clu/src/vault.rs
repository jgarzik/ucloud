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
        None => resolve_single_org_root()?,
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
    // Look for `ucloud.toml` next to the recovery kit, then in the default
    // local init dir, then in the local root record.
    let cfg = load_companion_config(path, &kit.org_name)?;
    let root = LocalOrgRoot {
        version: 1,
        org_id: kit.org_id.clone(),
        network_id: NetworkId::new(),
        cluster0_id: ClusterId::new(),
        config: cfg,
        root_ca_cert_pem: kit.root_ca_cert_pem.clone(),
        recovery_kit: kit,
    };
    Ok((root, false))
}

fn load_companion_config(
    kit_path: &Path,
    org_name: &str,
) -> Result<ClusterConfig> {
    if let Some(parent) = kit_path.parent() {
        let sibling = parent.join("ucloud.toml");
        if sibling.exists() {
            return Ok(ClusterConfig::from_toml(&std::fs::read_to_string(
                &sibling,
            )?)?);
        }
    }
    if let Ok(local) = load_local_org_root(Some(org_name)) {
        return Ok(local.config);
    }
    if let Ok(root_dir) = config_root() {
        let init_toml =
            root_dir.join("init").join(org_name).join("ucloud.toml");
        if init_toml.exists() {
            return Ok(ClusterConfig::from_toml(&std::fs::read_to_string(
                &init_toml,
            )?)?);
        }
    }
    bail!(
        "could not find `ucloud.toml` beside {} or in local init/roots for \
         `{org_name}`; place `ucloud.toml` next to the recovery kit or restore \
         the local root first",
        kit_path.display()
    )
}

/// Returns any lingering plaintext recovery sheets (`paper-backup.txt` or
/// `shamir-share-*.txt`) still present in `<config_root>/init/<org>/`.
pub fn lingering_plaintext_backups(org_name: &str) -> Vec<PathBuf> {
    let Ok(root) = config_root() else {
        return Vec::new();
    };
    let init_dir = root.join("init").join(org_name);
    let Ok(entries) = std::fs::read_dir(&init_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            let is_txt = p
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
            if name == "paper-backup.txt"
                || (name.starts_with("shamir-share-") && is_txt)
            {
                found.push(p);
            }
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
