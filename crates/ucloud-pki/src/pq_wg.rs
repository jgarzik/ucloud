use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Kem,
    KeyExport, MlKem1024,
};
use rand::RngExt;
use sha2::{Digest, Sha384};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::PkiError;

/// Native WireGuard Curve25519 keypair encoded in standard wg base64.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WireGuardKeypair {
    pub private_key_b64: String,
    pub public_key_b64: String,
}

impl WireGuardKeypair {
    pub fn generate() -> Self {
        let bytes = Zeroizing::new(rand::rng().random::<[u8; 32]>());
        let secret = X25519Secret::from(*bytes);
        let public = X25519Public::from(&secret);
        Self {
            private_key_b64: B64.encode(secret.to_bytes()),
            public_key_b64: B64.encode(public.to_bytes()),
        }
    }

    /// Reconstructs a `WireGuardKeypair` from an existing base64-encoded
    /// Curve25519 private key so in-place worker -> controller promotion
    /// preserves the live `wg0` tunnel keypair without disruption.
    pub fn from_private_b64(private_key_b64: &str) -> Result<Self, PkiError> {
        let raw = Zeroizing::new(
            B64.decode(private_key_b64.trim())
                .map_err(|e| PkiError::Encoding(e.to_string()))?,
        );
        let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            PkiError::Key("WireGuard private key must be 32 bytes".into())
        })?;
        let secret = X25519Secret::from(arr);
        let public = X25519Public::from(&secret);
        Ok(Self {
            private_key_b64: B64.encode(secret.to_bytes()),
            public_key_b64: B64.encode(public.to_bytes()),
        })
    }
}

/// FIPS 203 ML-KEM-1024 keypair for deriving post-quantum WireGuard PSKs.
pub struct PqPskKeypair {
    dk: DecapsulationKey<MlKem1024>,
    ek_bytes: Vec<u8>,
}

impl PqPskKeypair {
    pub fn generate() -> Self {
        let (dk, ek) = MlKem1024::generate_keypair();
        let ek_bytes = ek.to_bytes().as_slice().to_vec();
        Self { dk, ek_bytes }
    }

    pub fn encapsulation_key_b64(&self) -> String {
        B64.encode(&self.ek_bytes)
    }

    /// Decapsulates a peer ciphertext into a 32-byte WireGuard PresharedKey.
    pub fn decapsulate_wg_psk(
        &self,
        ciphertext_b64: &str,
    ) -> Result<Zeroizing<String>, PkiError> {
        let ct_vec = B64
            .decode(ciphertext_b64)
            .map_err(|e| PkiError::Encoding(e.to_string()))?;
        let ct: ml_kem::Ciphertext<MlKem1024> =
            ct_vec.as_slice().try_into().map_err(|_| {
                PkiError::Key("invalid ML-KEM-1024 ciphertext".into())
            })?;
        let shared = self.dk.decapsulate(&ct);
        Ok(derive_wg_psk(shared.as_slice()))
    }
}

/// Encapsulates a fresh ML-KEM-1024 shared secret to a peer's encapsulation
/// key, returning `(ciphertext_b64, wireguard_psk_b64)`.
pub fn encapsulate_wg_psk(
    peer_ek_b64: &str,
) -> Result<(String, Zeroizing<String>), PkiError> {
    let ek_vec = B64
        .decode(peer_ek_b64)
        .map_err(|e| PkiError::Encoding(e.to_string()))?;
    let ek_arr = ek_vec.as_slice().try_into().map_err(|_| {
        PkiError::Key("invalid ML-KEM-1024 encapsulation key".into())
    })?;
    let ek = EncapsulationKey::<MlKem1024>::new(&ek_arr)
        .map_err(|e| PkiError::Key(format!("invalid ML-KEM key: {e:?}")))?;
    let (ct, shared) = ek.encapsulate();
    let ct_b64 = B64.encode(ct.as_slice());
    Ok((ct_b64, derive_wg_psk(shared.as_slice())))
}

fn derive_wg_psk(shared_secret: &[u8]) -> Zeroizing<String> {
    let mut hasher = Sha384::new();
    hasher.update(b"ucloud-wg-psk-mlkem1024-v1:");
    hasher.update(shared_secret);
    let digest = hasher.finalize();
    Zeroizing::new(B64.encode(&digest[..32]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_1024_derives_matching_wireguard_psk() {
        let wg = WireGuardKeypair::generate();
        assert_eq!(B64.decode(&wg.public_key_b64).unwrap().len(), 32);
        let restored =
            WireGuardKeypair::from_private_b64(&wg.private_key_b64).unwrap();
        assert_eq!(restored.public_key_b64, wg.public_key_b64);
        assert!(WireGuardKeypair::from_private_b64("not-valid").is_err());

        let receiver = PqPskKeypair::generate();
        let (ct_b64, sender_psk) =
            encapsulate_wg_psk(&receiver.encapsulation_key_b64()).unwrap();
        let receiver_psk = receiver.decapsulate_wg_psk(&ct_b64).unwrap();
        assert_eq!(sender_psk.as_str(), receiver_psk.as_str());
        assert_eq!(B64.decode(sender_psk.as_str()).unwrap().len(), 32);
    }
}
