use std::path::PathBuf;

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
            "missing local Org Root record at {}; run `clu init` or \
             `clu recovery restore` first",
            path.display()
        )
    })?;
    serde_json::from_str(&raw).context("parsing local Org Root record")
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
