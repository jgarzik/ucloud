use std::fmt::Write as _;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bip39::{Language, Mnemonic};
use cms::cert::CertificateChoices;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo,
};
use const_oid::db::rfc5911::{ID_DATA, ID_SIGNED_DATA};
use const_oid::db::rfc5912::{ECDSA_WITH_SHA_384, ID_SHA_384};
use der::{pem::LineEnding, Decode, DecodePem, Encode, EncodePem};
use hkdf::Hkdf;
use ml_dsa::{
    KeyInit, Keypair, MlDsa87, Signature as MlDsaSig, SigningKey, B32,
};
use p384::ecdsa::{
    DerSignature, SigningKey as P384SigningKey,
    VerifyingKey as P384VerifyingKey,
};
use p384::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use signature::{Signer, Verifier};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::PkiError;

const MLDSA_CONTEXT: &[u8] = b"ucloud-cms-mldsa87-v1";
const HKDF_SALT: &[u8] = b"ucloud-org-root-hkdf-v1";

/// Dual-algorithm public key for the Org Root and governance signers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualRootPublicKey {
    pub suite: String,
    pub p384_spki_pem: String,
    pub mldsa87_vk_b64: String,
    pub fingerprint_sha384: String,
}

/// Dual-algorithm signing keypair: ECDSA P-384 + FIPS 204 ML-DSA-87.
///
/// Deterministically derived via HKDF-SHA384 from a single 32-byte master
/// seed so one 24-word BIP-39 phrase recovers both classical and post-quantum
/// Org Root keys offline.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DualRootKeypair {
    master_seed: [u8; 32],
    p384_pkcs8_pem: String,
    mldsa87_seed: [u8; 32],
}

impl DualRootKeypair {
    pub fn generate() -> Result<Self, PkiError> {
        let master_seed: [u8; 32] = rand::rng().random();
        Self::from_master_seed(master_seed)
    }

    /// Deterministically derives both P-384 and ML-DSA-87 Org Root keys from
    /// a 32-byte master seed using HKDF-SHA384.
    pub fn from_master_seed(master_seed: [u8; 32]) -> Result<Self, PkiError> {
        let hk = Hkdf::<Sha384>::new(Some(HKDF_SALT), &master_seed);

        let p384_secret = derive_p384_secret(&hk)?;
        let p384_sk = P384SigningKey::from(p384_secret);
        let p384_pkcs8_pem = p384_sk
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| PkiError::Key(e.to_string()))?
            .to_string();

        let mut mldsa87_seed = [0u8; 32];
        hk.expand(b"ml-dsa-87-seed", &mut mldsa87_seed)
            .map_err(|e| PkiError::Key(format!("HKDF ML-DSA expand: {e}")))?;

        Ok(Self {
            master_seed,
            p384_pkcs8_pem,
            mldsa87_seed,
        })
    }

    /// Recovers the exact dual Org Root keypair from a 24-word BIP-39 phrase.
    pub fn from_mnemonic(phrase: &str) -> Result<Self, PkiError> {
        let mnemonic =
            Mnemonic::parse_in_normalized(Language::English, phrase).map_err(
                |e| PkiError::Key(format!("invalid BIP-39 phrase: {e}")),
            )?;
        let entropy = Zeroizing::new(mnemonic.to_entropy());
        let seed: [u8; 32] = entropy.as_slice().try_into().map_err(|_| {
            PkiError::Key(
                "BIP-39 phrase must be 24 words (256-bit seed)".into(),
            )
        })?;
        Self::from_master_seed(seed)
    }

    /// Encodes the 32-byte master seed as a 24-word BIP-39 English phrase.
    pub fn to_mnemonic(&self) -> Result<Zeroizing<String>, PkiError> {
        let mnemonic =
            Mnemonic::from_entropy_in(Language::English, &self.master_seed)
                .map_err(|e| PkiError::Key(e.to_string()))?;
        Ok(Zeroizing::new(mnemonic.to_string()))
    }

    /// Renders an 80-column printable paper recovery sheet for offline storage.
    pub fn format_paper_backup(
        &self,
        org_name: &str,
        org_id: &str,
    ) -> Result<Zeroizing<String>, PkiError> {
        let phrase = self.to_mnemonic()?;
        let words: Vec<&str> = phrase.split_whitespace().collect();
        let pub_key = self.public_key()?;

        let mut out = String::new();
        let _ = writeln!(out, "{:=<76}", "");
        let _ = writeln!(
            out,
            "ULTI-CLOUD ORG ROOT PAPER RECOVERY SHEET (KEEP OFFLINE)"
        );
        let _ = writeln!(out, "{:=<76}", "");
        let _ = writeln!(out, "Organization:  {org_name} ({org_id})");
        let _ = writeln!(out, "Crypto Suite:  {}", pub_key.suite);
        let _ = writeln!(
            out,
            "Fingerprint:   {}",
            &pub_key.fingerprint_sha384[..32]
        );
        let _ = writeln!(out, "{:-<76}", "");
        let _ = writeln!(
            out,
            "24-Word Recovery Phrase (recovers BOTH P-384 and ML-DSA-87):"
        );
        let _ = writeln!(out);
        for row in 0..12 {
            let left = words.get(row).copied().unwrap_or("");
            let right = words.get(row + 12).copied().unwrap_or("");
            let _ = writeln!(
                out,
                "  {:>2}. {:<24}  {:>2}. {}",
                row + 1,
                left,
                row + 13,
                right
            );
        }
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Restore offline with:\n  \
             clu recovery restore --org-name {org_name} --org-id {org_id} \\\n  \
               --config ucloud.toml"
        );
        let _ = writeln!(out, "{:=<76}", "");
        Ok(Zeroizing::new(out))
    }

    pub fn master_seed(&self) -> &[u8; 32] {
        &self.master_seed
    }

    pub fn p384_private_key_pem(&self) -> &str {
        &self.p384_pkcs8_pem
    }

    pub fn mldsa87_seed(&self) -> &[u8; 32] {
        &self.mldsa87_seed
    }

    pub fn public_key(&self) -> Result<DualRootPublicKey, PkiError> {
        let signing_key = self.p384_signing_key()?;
        let verifying_key = signing_key.verifying_key();
        let p384_spki_pem = verifying_key
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| PkiError::Key(e.to_string()))?;

        let mldsa_sk = self.mldsa_signing_key();
        let vk_bytes = mldsa_sk.verifying_key().encode();
        let mldsa87_vk_b64 = B64.encode(vk_bytes.as_slice());

        let fingerprint_sha384 =
            compute_dual_fingerprint(&p384_spki_pem, vk_bytes.as_slice());

        Ok(DualRootPublicKey {
            suite: "ecdsa-p384+ml-dsa-87".to_string(),
            p384_spki_pem,
            mldsa87_vk_b64,
            fingerprint_sha384,
        })
    }

    pub fn sign_mldsa87(&self, payload: &[u8]) -> Result<String, PkiError> {
        let sk = self.mldsa_signing_key();
        let framed = frame_mldsa_payload(payload);
        let sig: MlDsaSig<MlDsa87> = sk.sign(&framed);
        Ok(B64.encode(sig.encode().as_slice()))
    }

    pub fn p384_signing_key(&self) -> Result<P384SigningKey, PkiError> {
        P384SigningKey::from_pkcs8_pem(&self.p384_pkcs8_pem)
            .map_err(|e| PkiError::Key(e.to_string()))
    }

    fn mldsa_signing_key(&self) -> SigningKey<MlDsa87> {
        let seed = B32::from(self.mldsa87_seed);
        SigningKey::<MlDsa87>::new(&seed)
    }
}

/// One post-quantum ML-DSA-87 signature entry paired with a CMS signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignatureEntry {
    pub signer_fingerprint: String,
    pub algorithm: String,
    pub signature_b64: String,
}

/// Detached dual-algorithm CMS signature envelope (supports M-of-N multisig).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualCmsSignature {
    pub cms_signed_data_pem: String,
    pub mldsa87_signatures: Vec<PqSignatureEntry>,
}

/// Detached classical ECDSA P-384 RFC 5652 CMS signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmsP384Signature {
    pub cms_signed_data_pem: String,
    pub signer_cert_pem: String,
}

/// Produces a detached dual-algorithm CMS signature (1 or more signers).
pub fn sign_dual_cms(
    payload: &[u8],
    signers: &[(&DualRootKeypair, &str)],
) -> Result<DualCmsSignature, PkiError> {
    if signers.is_empty() {
        return Err(PkiError::Cms("at least one signer required".into()));
    }

    let mut p384_pairs = Vec::with_capacity(signers.len());
    let mut pq_entries = Vec::with_capacity(signers.len());

    for (kp, cert_pem) in signers {
        p384_pairs.push((kp.p384_private_key_pem(), *cert_pem));
        let pub_key = kp.public_key()?;
        let sig_b64 = kp.sign_mldsa87(payload)?;
        pq_entries.push(PqSignatureEntry {
            signer_fingerprint: pub_key.fingerprint_sha384,
            algorithm: "ml-dsa-87".to_string(),
            signature_b64: sig_b64,
        });
    }

    let cms_signed_data_pem =
        build_p384_cms_signed_data(payload, &p384_pairs)?;
    Ok(DualCmsSignature {
        cms_signed_data_pem,
        mldsa87_signatures: pq_entries,
    })
}

/// Verifies a dual-algorithm CMS signature against trusted dual root keys.
pub fn verify_dual_cms(
    payload: &[u8],
    sig: &DualCmsSignature,
    trusted_signers: &[DualRootPublicKey],
    threshold: usize,
) -> Result<usize, PkiError> {
    if threshold == 0 {
        return Err(PkiError::Verification(
            "signature threshold must be >= 1".into(),
        ));
    }
    let signed_data = parse_cms_signed_data(&sig.cms_signed_data_pem)?;
    let p384_verified = verify_cms_p384_signers(
        payload,
        &signed_data,
        &trusted_signers
            .iter()
            .map(|k| (k.fingerprint_sha384.as_str(), k.p384_spki_pem.as_str()))
            .collect::<Vec<_>>(),
    )?;

    let mut valid_both = 0usize;
    for fp in &p384_verified {
        let Some(trusted) =
            trusted_signers.iter().find(|k| k.fingerprint_sha384 == *fp)
        else {
            continue;
        };
        let Some(pq_entry) = sig
            .mldsa87_signatures
            .iter()
            .find(|e| e.signer_fingerprint == *fp)
        else {
            continue;
        };
        if verify_mldsa87_entry(payload, trusted, pq_entry).is_ok() {
            valid_both += 1;
        }
    }

    if valid_both < threshold {
        return Err(PkiError::Verification(format!(
            "dual signature quorum not met: {valid_both}/{threshold}"
        )));
    }
    Ok(valid_both)
}

/// Signs `payload` with a single ECDSA P-384 key into an RFC 5652 CMS envelope.
pub fn sign_p384_cms(
    payload: &[u8],
    p384_key_pem: &str,
    signer_cert_pem: &str,
) -> Result<CmsP384Signature, PkiError> {
    let cms_signed_data_pem = build_p384_cms_signed_data(
        payload,
        &[(p384_key_pem, signer_cert_pem)],
    )?;
    Ok(CmsP384Signature {
        cms_signed_data_pem,
        signer_cert_pem: signer_cert_pem.to_string(),
    })
}

/// Verifies a classical ECDSA P-384 detached CMS signature.
pub fn verify_p384_cms(
    payload: &[u8],
    sig: &CmsP384Signature,
) -> Result<(), PkiError> {
    let cert = Certificate::from_pem(&sig.signer_cert_pem)
        .map_err(|e| PkiError::Certificate(e.to_string()))?;
    let spki_pem = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_pem(LineEnding::LF)
        .map_err(|e| PkiError::Key(e.to_string()))?;
    let signed_data = parse_cms_signed_data(&sig.cms_signed_data_pem)?;
    let verified = verify_cms_p384_signers(
        payload,
        &signed_data,
        &[("signer", &spki_pem)],
    )?;
    if verified.is_empty() {
        return Err(PkiError::Verification(
            "P-384 CMS signature failed verification".to_string(),
        ));
    }
    Ok(())
}

fn build_p384_cms_signed_data(
    payload: &[u8],
    signers: &[(&str, &str)],
) -> Result<String, PkiError> {
    let sha384_alg = AlgorithmIdentifierOwned {
        oid: ID_SHA_384,
        parameters: None,
    };
    let sig_alg = AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA_384,
        parameters: None,
    };

    let mut digest_algs = der::asn1::SetOfVec::new();
    digest_algs
        .insert(sha384_alg.clone())
        .map_err(|e| PkiError::Cms(e.to_string()))?;

    let mut certs = der::asn1::SetOfVec::new();
    let mut signer_infos = der::asn1::SetOfVec::new();

    for (key_pem, cert_pem) in signers {
        let sk = P384SigningKey::from_pkcs8_pem(key_pem)
            .map_err(|e| PkiError::Key(e.to_string()))?;
        let cert = Certificate::from_pem(cert_pem)
            .map_err(|e| PkiError::Certificate(e.to_string()))?;

        let sid = SignerIdentifier::IssuerAndSerialNumber(
            cms::cert::IssuerAndSerialNumber {
                issuer: cert.tbs_certificate().issuer().clone(),
                serial_number: cert.tbs_certificate().serial_number().clone(),
            },
        );
        let der_sig: DerSignature = sk.sign(payload);
        let sig_octets =
            der::asn1::OctetString::new(der_sig.as_bytes().to_vec())
                .map_err(|e| PkiError::Cms(e.to_string()))?;

        let info = SignerInfo {
            version: CmsVersion::V1,
            sid,
            digest_alg: sha384_alg.clone(),
            signed_attrs: None,
            signature_algorithm: sig_alg.clone(),
            signature: sig_octets,
            unsigned_attrs: None,
        };
        signer_infos
            .insert(info)
            .map_err(|e| PkiError::Cms(e.to_string()))?;
        certs
            .insert(CertificateChoices::Certificate(cert))
            .map_err(|e| PkiError::Cms(e.to_string()))?;
    }

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: digest_algs,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent: None,
        },
        certificates: Some(cms::signed_data::CertificateSet(certs)),
        crls: None,
        signer_infos: cms::signed_data::SignerInfos(signer_infos),
    };

    let content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: der::Any::encode_from(&signed_data)
            .map_err(|e| PkiError::Cms(e.to_string()))?,
    };
    let der_bytes = content_info
        .to_der()
        .map_err(|e| PkiError::Cms(e.to_string()))?;
    Ok(pem::encode(&pem::Pem::new("CMS", der_bytes)))
}

fn parse_cms_signed_data(pem_str: &str) -> Result<SignedData, PkiError> {
    let parsed_pem =
        pem::parse(pem_str).map_err(|e| PkiError::Cms(e.to_string()))?;
    let content_info = ContentInfo::from_der(parsed_pem.contents())
        .map_err(|e| PkiError::Cms(e.to_string()))?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(PkiError::Cms("CMS ContentInfo is not SignedData".into()));
    }
    content_info
        .content
        .decode_as::<SignedData>()
        .map_err(|e| PkiError::Cms(e.to_string()))
}

fn verify_cms_p384_signers(
    payload: &[u8],
    signed_data: &SignedData,
    trusted: &[(&str, &str)],
) -> Result<Vec<String>, PkiError> {
    let mut matched = Vec::new();
    for info in signed_data.signer_infos.0.iter() {
        let Ok(sig) = DerSignature::from_bytes(info.signature.as_bytes())
        else {
            continue;
        };
        for (id, spki_pem) in trusted {
            if matched.iter().any(|m| m == id) {
                continue;
            }
            let vk = p384::PublicKey::from_public_key_pem(spki_pem)
                .map_err(|e| PkiError::Key(e.to_string()))?;
            let ecdsa_vk = P384VerifyingKey::from(&vk);
            if ecdsa_vk.verify(payload, &sig).is_ok() {
                matched.push((*id).to_string());
                break;
            }
        }
    }
    Ok(matched)
}

fn verify_mldsa87_entry(
    payload: &[u8],
    trusted: &DualRootPublicKey,
    entry: &PqSignatureEntry,
) -> Result<(), PkiError> {
    if entry.algorithm != "ml-dsa-87" {
        return Err(PkiError::Verification(format!(
            "unsupported PQ signature algorithm `{}`",
            entry.algorithm
        )));
    }
    let vk_bytes = B64
        .decode(&trusted.mldsa87_vk_b64)
        .map_err(|e| PkiError::Encoding(e.to_string()))?;
    let vk_arr = vk_bytes.as_slice().try_into().map_err(|_| {
        PkiError::Key("invalid ML-DSA-87 verifying key length".into())
    })?;
    let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&vk_arr);

    let sig_bytes = B64
        .decode(&entry.signature_b64)
        .map_err(|e| PkiError::Encoding(e.to_string()))?;
    let sig_arr = sig_bytes.as_slice().try_into().map_err(|_| {
        PkiError::Verification("invalid ML-DSA-87 signature length".into())
    })?;
    let sig = MlDsaSig::<MlDsa87>::decode(&sig_arr).ok_or_else(|| {
        PkiError::Verification("malformed ML-DSA-87 signature".into())
    })?;

    let framed = frame_mldsa_payload(payload);
    vk.verify(&framed, &sig).map_err(|_| {
        PkiError::Verification(
            "ML-DSA-87 signature verification failed".into(),
        )
    })?;
    Ok(())
}

fn frame_mldsa_payload(payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(MLDSA_CONTEXT.len() + 1 + payload.len());
    buf.extend_from_slice(MLDSA_CONTEXT);
    buf.push(b':');
    buf.extend_from_slice(payload);
    buf
}

/// Verifies that a `DualRootPublicKey`'s SHA-384 fingerprint matches its
/// P-384 SPKI and ML-DSA-87 verifying key.
pub fn verify_dual_public_key_fingerprint(
    pk: &DualRootPublicKey,
) -> Result<(), PkiError> {
    let vk_bytes = B64
        .decode(&pk.mldsa87_vk_b64)
        .map_err(|e| PkiError::Encoding(e.to_string()))?;
    let expected = compute_dual_fingerprint(&pk.p384_spki_pem, &vk_bytes);
    if expected != pk.fingerprint_sha384 {
        return Err(PkiError::Verification(
            "dual root public key fingerprint mismatch".into(),
        ));
    }
    Ok(())
}

fn derive_p384_secret(hk: &Hkdf<Sha384>) -> Result<p384::SecretKey, PkiError> {
    let mut scalar_bytes = Zeroizing::new([0u8; 48]);
    for counter in 0u8..=255 {
        let info = [b"ecdsa-p384-scalar:".as_slice(), &[counter]].concat();
        hk.expand(&info, &mut *scalar_bytes)
            .map_err(|e| PkiError::Key(format!("HKDF P-384 expand: {e}")))?;
        if let Ok(sk) = p384::SecretKey::from_slice(&*scalar_bytes) {
            return Ok(sk);
        }
    }
    Err(PkiError::Key("failed to derive valid P-384 scalar".into()))
}

fn compute_dual_fingerprint(p384_spki_pem: &str, mldsa_vk: &[u8]) -> String {
    let mut hasher = Sha384::new();
    hasher.update(b"ucloud-dual-root-v1:");
    hasher.update(p384_spki_pem.as_bytes());
    hasher.update(b":");
    hasher.update(mldsa_vk);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    fn self_signed_cert_for(kp: &DualRootKeypair) -> String {
        let rc_kp = KeyPair::from_pem(kp.p384_private_key_pem()).unwrap();
        let params =
            CertificateParams::new(vec!["signer".to_string()]).unwrap();
        params.self_signed(&rc_kp).unwrap().pem()
    }

    #[test]
    fn dual_cms_supports_two_of_three_multisig_quorum() {
        let k1 = DualRootKeypair::generate().unwrap();
        let k2 = DualRootKeypair::generate().unwrap();
        let k3 = DualRootKeypair::generate().unwrap();
        let c1 = self_signed_cert_for(&k1);
        let c2 = self_signed_cert_for(&k2);
        let c3 = self_signed_cert_for(&k3);

        let trusted = vec![
            k1.public_key().unwrap(),
            k2.public_key().unwrap(),
            k3.public_key().unwrap(),
        ];
        let payload = b"governance-update-v2";

        // 2-of-3 quorum succeeds.
        let sig = sign_dual_cms(payload, &[(&k1, &c1), (&k3, &c3)]).unwrap();
        assert_eq!(verify_dual_cms(payload, &sig, &trusted, 2).unwrap(), 2);

        // Corrupting signer 1's PQ signature drops quorum to 1/2 -> fails.
        let mut degraded = sig.clone();
        degraded.mldsa87_signatures[0].signature_b64 = "AAAA".to_string();
        assert!(verify_dual_cms(payload, &degraded, &trusted, 2).is_err());
        // Still satisfies 1-of-3 because signer 3 has both valid P-384 + PQ.
        assert_eq!(
            verify_dual_cms(payload, &degraded, &trusted, 1).unwrap(),
            1
        );

        // 3-of-3 succeeds when all sign.
        let sig3 =
            sign_dual_cms(payload, &[(&k1, &c1), (&k2, &c2), (&k3, &c3)])
                .unwrap();
        assert_eq!(verify_dual_cms(payload, &sig3, &trusted, 3).unwrap(), 3);
    }

    #[test]
    fn bip39_mnemonic_deterministically_recovers_p384_and_mldsa87() {
        let kp = DualRootKeypair::generate().unwrap();
        let pub_orig = kp.public_key().unwrap();
        let phrase = kp.to_mnemonic().unwrap();
        assert_eq!(phrase.split_whitespace().count(), 24);

        let restored = DualRootKeypair::from_mnemonic(&phrase).unwrap();
        assert_eq!(restored.public_key().unwrap(), pub_orig);
        assert_eq!(restored.p384_private_key_pem(), kp.p384_private_key_pem());
        assert_eq!(restored.mldsa87_seed(), kp.mldsa87_seed());

        let sheet = kp.format_paper_backup("acme", "org_test").unwrap();
        assert!(sheet.contains("24-Word Recovery Phrase"));
        assert!(sheet.contains("24."));
    }
}
