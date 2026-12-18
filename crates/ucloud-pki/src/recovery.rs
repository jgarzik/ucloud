use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use ucloud_core::OrgId;
use zeroize::{Zeroize, Zeroizing};

use crate::dual::{DualRootKeypair, DualRootPublicKey};
use crate::shamir::{combine_shares, split_secret};
use crate::PkiError;

const DEFAULT_ARGON2_M_COST_KIB: u32 = 64 * 1024;
const DEFAULT_ARGON2_T_COST: u32 = 3;
const DEFAULT_ARGON2_P_COST: u32 = 1;
const LEGACY_ARGON2_M_COST_KIB: u32 = 19 * 1024;
const LEGACY_ARGON2_T_COST: u32 = 2;

fn legacy_m_cost() -> u32 {
    LEGACY_ARGON2_M_COST_KIB
}

fn legacy_t_cost() -> u32 {
    LEGACY_ARGON2_T_COST
}

fn default_p_cost() -> u32 {
    DEFAULT_ARGON2_P_COST
}

/// Encrypted local Org Root record / offline recovery container.
///
/// Seals the 32-byte deterministic master seed (which recovers BOTH ECDSA
/// P-384 and FIPS 204 ML-DSA-87 Org Root keys) alongside the public Root CA
/// certificate so `clu` can unlock it in RAM during controller ceremonies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryKit {
    pub version: u32,
    pub org_id: OrgId,
    pub org_name: String,
    pub root_public_key: DualRootPublicKey,
    pub root_ca_cert_pem: String,
    pub kdf: String,
    #[serde(default = "legacy_m_cost")]
    pub kdf_m_cost_kib: u32,
    #[serde(default = "legacy_t_cost")]
    pub kdf_t_cost: u32,
    #[serde(default = "default_p_cost")]
    pub kdf_p_cost: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub shamir_threshold: Option<u8>,
    pub shamir_shares: Option<u8>,
}

#[derive(Serialize, Deserialize, Zeroize)]
struct PlaintextRootSeed {
    master_seed_b64: String,
}

impl RecoveryKit {
    /// Seals `root` into an Argon2id + ChaCha20Poly1305 recovery kit.
    pub fn seal_with_passphrase(
        org_id: &OrgId,
        org_name: &str,
        root_ca_cert_pem: &str,
        root: &DualRootKeypair,
        passphrase: &str,
    ) -> Result<Self, PkiError> {
        if passphrase.len() < 12 {
            return Err(PkiError::Recovery(
                "recovery passphrase must be at least 12 characters".into(),
            ));
        }
        let salt: [u8; 16] = rand::rng().random();
        let key = derive_key_argon2id(
            passphrase.as_bytes(),
            &salt,
            DEFAULT_ARGON2_M_COST_KIB,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        )?;
        seal_with_raw_key(
            org_id,
            org_name,
            root_ca_cert_pem,
            root,
            &key,
            salt,
            None,
            None,
        )
    }

    /// Seals `root` using a fresh 32-byte key split into Shamir M-of-N shares.
    pub fn seal_with_shamir(
        org_id: &OrgId,
        org_name: &str,
        root_ca_cert_pem: &str,
        root: &DualRootKeypair,
        threshold: u8,
        shares: u8,
    ) -> Result<(Self, Vec<String>), PkiError> {
        let master_key = Zeroizing::new(rand::rng().random::<[u8; 32]>());
        let encoded_shares =
            split_secret(master_key.as_slice(), threshold, shares)?;
        let kit = seal_with_raw_key(
            org_id,
            org_name,
            root_ca_cert_pem,
            root,
            &master_key,
            [0u8; 16],
            Some(threshold),
            Some(shares),
        )?;
        Ok((kit, encoded_shares))
    }

    pub fn unseal_with_passphrase(
        &self,
        passphrase: &str,
    ) -> Result<DualRootKeypair, PkiError> {
        let salt = B64
            .decode(&self.salt_b64)
            .map_err(|e| PkiError::Encoding(e.to_string()))?;
        let key = derive_key_argon2id(
            passphrase.as_bytes(),
            &salt,
            self.kdf_m_cost_kib,
            self.kdf_t_cost,
            self.kdf_p_cost,
        )?;
        self.unseal_with_raw_key(&key)
    }

    pub fn unseal_with_shamir(
        &self,
        shares: &[String],
    ) -> Result<DualRootKeypair, PkiError> {
        let key_vec = combine_shares(shares)?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| PkiError::Recovery("invalid recovered key".into()))?;
        self.unseal_with_raw_key(&key)
    }

    fn unseal_with_raw_key(
        &self,
        key: &[u8; 32],
    ) -> Result<DualRootKeypair, PkiError> {
        let nonce_bytes = B64
            .decode(&self.nonce_b64)
            .map_err(|e| PkiError::Encoding(e.to_string()))?;
        let ciphertext = B64
            .decode(&self.ciphertext_b64)
            .map_err(|e| PkiError::Encoding(e.to_string()))?;
        let cipher = ChaCha20Poly1305::new(key.into());
        let nonce_arr: [u8; 12] = nonce_bytes
            .as_slice()
            .try_into()
            .map_err(|_| PkiError::Recovery("invalid AEAD nonce".into()))?;
        let nonce = Nonce::from(nonce_arr);
        let plaintext = Zeroizing::new(
            cipher.decrypt(&nonce, ciphertext.as_ref()).map_err(|_| {
                PkiError::Recovery(
                    "decryption failed (wrong passphrase or shares)".into(),
                )
            })?,
        );
        let secret: PlaintextRootSeed = serde_json::from_slice(&plaintext)
            .map_err(|e| PkiError::Recovery(e.to_string()))?;
        let seed_vec = B64
            .decode(&secret.master_seed_b64)
            .map_err(|e| PkiError::Encoding(e.to_string()))?;
        let seed: [u8; 32] = seed_vec
            .as_slice()
            .try_into()
            .map_err(|_| PkiError::Recovery("invalid master seed".into()))?;
        DualRootKeypair::from_master_seed(seed)
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_with_raw_key(
    org_id: &OrgId,
    org_name: &str,
    root_ca_cert_pem: &str,
    root: &DualRootKeypair,
    key: &[u8; 32],
    salt: [u8; 16],
    shamir_threshold: Option<u8>,
    shamir_shares: Option<u8>,
) -> Result<RecoveryKit, PkiError> {
    let secret = PlaintextRootSeed {
        master_seed_b64: B64.encode(root.master_seed()),
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&secret)
            .map_err(|e| PkiError::Encoding(e.to_string()))?,
    );
    let nonce_bytes: [u8; 12] = rand::rng().random();

    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce_bytes), plaintext.as_ref())
        .map_err(|_| PkiError::Recovery("AEAD encryption failed".into()))?;

    Ok(RecoveryKit {
        version: 2,
        org_id: org_id.clone(),
        org_name: org_name.to_string(),
        root_public_key: root.public_key()?,
        root_ca_cert_pem: root_ca_cert_pem.to_string(),
        kdf: if shamir_threshold.is_some() {
            "shamir-gf256-chacha20poly1305".to_string()
        } else {
            "argon2id-chacha20poly1305".to_string()
        },
        kdf_m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
        kdf_t_cost: DEFAULT_ARGON2_T_COST,
        kdf_p_cost: DEFAULT_ARGON2_P_COST,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
        shamir_threshold,
        shamir_shares,
    })
}

fn derive_key_argon2id(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, PkiError> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| PkiError::Recovery(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|e| PkiError::Recovery(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_recovery_kit_roundtrips_and_rejects_wrong_passphrase() {
        let org_id = OrgId::new();
        let root = DualRootKeypair::generate().unwrap();
        let pub_before = root.public_key().unwrap();

        let kit = RecoveryKit::seal_with_passphrase(
            &org_id,
            "acme",
            "dummy-root-cert",
            &root,
            "correct-horse-battery",
        )
        .unwrap();
        let restored =
            kit.unseal_with_passphrase("correct-horse-battery").unwrap();
        assert_eq!(restored.public_key().unwrap(), pub_before);

        assert!(kit.unseal_with_passphrase("wrong-passphrase").is_err());
    }

    #[test]
    fn shamir_recovery_kit_roundtrips_with_quorum() {
        let org_id = OrgId::new();
        let root = DualRootKeypair::generate().unwrap();
        let pub_before = root.public_key().unwrap();

        let (kit, shares) = RecoveryKit::seal_with_shamir(
            &org_id,
            "acme",
            "dummy-root-cert",
            &root,
            2,
            3,
        )
        .unwrap();
        let restored = kit
            .unseal_with_shamir(&[shares[0].clone(), shares[2].clone()])
            .unwrap();
        assert_eq!(restored.public_key().unwrap(), pub_before);
    }
}
