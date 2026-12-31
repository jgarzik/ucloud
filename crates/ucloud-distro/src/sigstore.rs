//! Native Rust verifier for Sigstore bundles (`v0.1`–`v0.3`) produced by
//! GitHub Actions Keyless OIDC (`cosign sign-blob --bundle` / Sigstore CI).

use std::sync::OnceLock;

use aws_lc_rs::signature as aws_sig;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;

use crate::error::DistroError;

const EMBEDDED_TRUSTED_ROOT: &str =
    include_str!("../sigstore_trusted_root.json");
static DEFAULT_TRUSTED_ROOT: OnceLock<SigstoreTrustedRoot> = OnceLock::new();

const GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";

// Fulcio X.509 OID extensions (https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md).
const OID_FULCIO_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const OID_FULCIO_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";
const OID_FULCIO_BUILD_SIGNER_URI: &str = "1.3.6.1.4.1.57264.1.9";
const OID_FULCIO_SOURCE_REPO_URI: &str = "1.3.6.1.4.1.57264.1.12";
const OID_FULCIO_SOURCE_REPO_REF: &str = "1.3.6.1.4.1.57264.1.14";

// Signature and curve OIDs for X.509 verification.
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ED25519: &str = "1.3.101.112";
const OID_CURVE_P256: &str = "1.2.840.10045.3.1.7";
const OID_CURVE_P384: &str = "1.3.132.0.34";

/// Verified GitHub Actions OIDC identity extracted from a Fulcio leaf cert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSigstoreIdentity {
    /// Verified OIDC issuer URL.
    pub issuer: String,
    /// Verified workflow SAN URI (`https://github.com/<repo>/<wf>@<ref>`).
    pub workflow_uri: String,
    /// Transparency log integration timestamp that proved cert validity.
    pub integrated_time: DateTime<Utc>,
    /// Transparency log entry index.
    pub log_index: u64,
}

/// Sigstore Public Good (or test) trusted root material (`trusted_root.json`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstoreTrustedRoot {
    /// Trusted Fulcio certificate authorities.
    #[serde(default)]
    pub certificate_authorities: Vec<TrustedCa>,
    /// Trusted Rekor transparency logs.
    #[serde(default)]
    pub tlogs: Vec<TrustedTlog>,
}

/// Trusted time validity window (`validFor`) in Sigstore `trusted_root.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidForRange {
    /// Optional start of validity window (RFC 3339).
    #[serde(default)]
    pub start: Option<DateTime<Utc>>,
    /// Optional end of validity window (RFC 3339).
    #[serde(default)]
    pub end: Option<DateTime<Utc>>,
}

impl ValidForRange {
    fn contains(&self, ts: DateTime<Utc>) -> bool {
        if let Some(start) = self.start {
            if ts < start {
                return false;
            }
        }
        if let Some(end) = self.end {
            if ts > end {
                return false;
            }
        }
        true
    }
}

/// One Fulcio certificate authority entry in `trusted_root.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedCa {
    /// Authority URI (e.g. `https://fulcio.sigstore.dev`).
    #[serde(default)]
    pub uri: String,
    /// DER certificate chain (intermediate-first, root-last).
    pub cert_chain: CertChain,
    /// Optional trust validity window from `trusted_root.json`.
    #[serde(default)]
    pub valid_for: Option<ValidForRange>,
}

/// DER certificate chain container.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertChain {
    /// Ordered DER certificates.
    pub certificates: Vec<RawDerCert>,
}

/// Base64-encoded X.509 DER bytes.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawDerCert {
    /// Base64-encoded DER certificate.
    pub raw_bytes: String,
}

/// One trusted Rekor transparency log key in `trusted_root.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedTlog {
    /// Transparency log base URL.
    #[serde(default)]
    pub base_url: String,
    /// Base64-encoded 32-byte SHA-256 log key ID.
    pub log_id: LogId,
    /// SPKI public key material.
    pub public_key: TlogPublicKey,
}

/// Transparency log key identifier.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogId {
    /// Base64-encoded key ID bytes.
    pub key_id: String,
}

/// Transparency log SPKI public key.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlogPublicKey {
    /// Base64-encoded DER SubjectPublicKeyInfo.
    pub raw_bytes: String,
    /// Key algorithm descriptor (`PKIX_ECDSA_P256_SHA_256` or `PKIX_ED25519`).
    pub key_details: String,
    /// Optional trust validity window from `trusted_root.json`.
    #[serde(default)]
    pub valid_for: Option<ValidForRange>,
}

/// Parsed Sigstore bundle (`Release.json.sigstore.json`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstoreBundle {
    /// Sigstore bundle media type (`application/vnd.dev.sigstore.bundle...`).
    pub media_type: String,
    /// Certificate and transparency log verification material.
    pub verification_material: VerificationMaterial,
    /// Detached artifact signature (used by `cosign sign-blob --bundle`).
    #[serde(default)]
    pub message_signature: Option<MessageSignature>,
}

/// Verification material carried by a [`SigstoreBundle`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationMaterial {
    /// Single leaf certificate (bundle v0.3).
    #[serde(default)]
    pub certificate: Option<RawDerCert>,
    /// Certificate chain (bundle v0.1 / v0.2).
    #[serde(default)]
    pub x509_certificate_chain: Option<BundleCertChain>,
    /// Rekor transparency log entries proving inclusion and signing time.
    #[serde(default)]
    pub tlog_entries: Vec<TlogEntry>,
}

/// Bundle certificate chain wrapper (v0.1 / v0.2).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleCertChain {
    /// Leaf-first DER certificates.
    pub certificates: Vec<RawDerCert>,
}

/// Detached signature over an artifact digest.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageSignature {
    /// Hash algorithm and digest of the signed payload.
    pub message_digest: MessageDigest,
    /// Base64-encoded raw signature over the payload.
    pub signature: String,
}

/// Digest field inside [`MessageSignature`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageDigest {
    /// Hash algorithm (`"SHA2_256"`).
    pub algorithm: String,
    /// Base64-encoded digest bytes.
    pub digest: String,
}

/// Rekor transparency log entry embedded in a [`SigstoreBundle`].
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TlogEntry {
    /// Entry index in the transparency log.
    #[serde(deserialize_with = "de_u64_or_str")]
    pub log_index: u64,
    /// Transparency log key identifier.
    pub log_id: LogId,
    /// Unix timestamp (seconds) when Rekor integrated the entry.
    #[serde(default, deserialize_with = "de_opt_i64_or_str")]
    pub integrated_time: Option<i64>,
    /// Optional Signed Entry Timestamp (Rekor v1).
    #[serde(default)]
    pub inclusion_promise: Option<InclusionPromise>,
    /// Optional RFC 6962 Merkle inclusion proof + signed checkpoint.
    #[serde(default)]
    pub inclusion_proof: Option<InclusionProof>,
    /// Base64-encoded canonicalized Rekor JSON entry body.
    pub canonicalized_body: String,
}

/// Signed Entry Timestamp (SET) inclusion promise.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InclusionPromise {
    /// Base64-encoded Rekor signature over canonical entry JSON.
    pub signed_entry_timestamp: String,
}

/// RFC 6962 Merkle tree inclusion proof + signed checkpoint envelope.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InclusionProof {
    /// Leaf index within the Merkle tree.
    #[serde(deserialize_with = "de_u64_or_str")]
    pub log_index: u64,
    /// Base64-encoded 32-byte Merkle root hash.
    pub root_hash: String,
    /// Tree size when the proof was generated.
    #[serde(deserialize_with = "de_u64_or_str")]
    pub tree_size: u64,
    /// Base64-encoded 32-byte sibling hashes along the audit path.
    pub hashes: Vec<String>,
    /// Signed note checkpoint over the root hash.
    pub checkpoint: Checkpoint,
}

/// Signed note checkpoint container.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Checkpoint {
    /// Signed note text envelope.
    pub envelope: String,
}

/// Returns the compile-time embedded Sigstore Public Good trusted root.
#[must_use]
pub fn default_sigstore_trusted_root() -> &'static SigstoreTrustedRoot {
    DEFAULT_TRUSTED_ROOT.get_or_init(|| {
        serde_json::from_str(EMBEDDED_TRUSTED_ROOT)
            .expect("embedded sigstore_trusted_root.json is valid")
    })
}

/// Verifies a Sigstore bundle over `payload` against `trusted_root` and the
/// pinned GitHub Actions OIDC identity (`repo`, `workflow`, `git_ref`).
///
/// # Errors
///
/// Returns [`DistroError::SignatureVerification`] if the digest, Fulcio chain,
/// artifact signature, GitHub OIDC extensions, or Rekor inclusion proof fail.
pub fn verify_sigstore_bundle(
    payload: &[u8],
    bundle: &SigstoreBundle,
    trusted_root: &SigstoreTrustedRoot,
    expected_repo: &str,
    expected_workflow: &str,
    expected_git_ref: &str,
) -> Result<VerifiedSigstoreIdentity, DistroError> {
    let msg_sig = bundle.message_signature.as_ref().ok_or_else(|| {
        DistroError::SignatureVerification(
            "Sigstore bundle missing messageSignature".into(),
        )
    })?;
    if msg_sig.message_digest.algorithm != "SHA2_256" {
        return Err(DistroError::SignatureVerification(format!(
            "unsupported Sigstore digest algorithm '{}'",
            msg_sig.message_digest.algorithm
        )));
    }

    let actual_digest = Sha256::digest(payload);
    let claimed_digest = decode_b64(&msg_sig.message_digest.digest, "digest")?;
    if claimed_digest.as_slice() != actual_digest.as_slice() {
        return Err(DistroError::SignatureVerification(
            "Sigstore messageDigest does not match Release.json SHA-256"
                .into(),
        ));
    }

    let leaf_der = extract_leaf_cert_der(&bundle.verification_material)?;
    let (_, leaf_cert) =
        X509Certificate::from_der(&leaf_der).map_err(|e| {
            DistroError::SignatureVerification(format!(
                "failed to parse Fulcio leaf certificate: {e}"
            ))
        })?;

    let (log_index, integrated_time) = verify_tlog_entry(
        &bundle.verification_material.tlog_entries,
        trusted_root,
        &actual_digest,
        &msg_sig.signature,
        &leaf_der,
        &leaf_cert,
    )?;

    verify_leaf_cert_constraints(&leaf_cert)?;
    verify_leaf_chains_to_fulcio(&leaf_cert, trusted_root, integrated_time)?;

    let sig_bytes = decode_b64(&msg_sig.signature, "messageSignature")?;
    verify_payload_signature(&leaf_cert, payload, &sig_bytes)?;

    let (issuer, workflow_uri) = verify_github_oidc_identity(
        &leaf_cert,
        expected_repo,
        expected_workflow,
        expected_git_ref,
    )?;

    Ok(VerifiedSigstoreIdentity {
        issuer,
        workflow_uri,
        integrated_time,
        log_index,
    })
}

fn verify_leaf_cert_constraints(
    leaf: &X509Certificate<'_>,
) -> Result<(), DistroError> {
    if leaf
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|bc| bc.value.ca)
    {
        return Err(DistroError::SignatureVerification(
            "Fulcio leaf certificate must not have BasicConstraints CA=true"
                .into(),
        ));
    }
    if let Ok(Some(ku)) = leaf.key_usage() {
        if !ku.value.digital_signature() {
            return Err(DistroError::SignatureVerification(
                "Fulcio leaf certificate lacks digitalSignature KeyUsage"
                    .into(),
            ));
        }
    }
    if let Ok(Some(eku)) = leaf.extended_key_usage() {
        if !eku.value.code_signing {
            return Err(DistroError::SignatureVerification(
                "Fulcio leaf certificate lacks codeSigning ExtendedKeyUsage"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn extract_leaf_cert_der(
    vm: &VerificationMaterial,
) -> Result<Vec<u8>, DistroError> {
    if let Some(cert) = &vm.certificate {
        return decode_b64(
            &cert.raw_bytes,
            "verificationMaterial.certificate",
        );
    }
    if let Some(chain) = &vm.x509_certificate_chain {
        if let Some(first) = chain.certificates.first() {
            return decode_b64(
                &first.raw_bytes,
                "verificationMaterial.x509CertificateChain[0]",
            );
        }
    }
    Err(DistroError::SignatureVerification(
        "Sigstore bundle missing Fulcio leaf certificate".into(),
    ))
}

fn verify_leaf_chains_to_fulcio(
    leaf: &X509Certificate<'_>,
    trusted_root: &SigstoreTrustedRoot,
    signing_time: DateTime<Utc>,
) -> Result<(), DistroError> {
    let signing_secs = signing_time.timestamp();
    for ca in &trusted_root.certificate_authorities {
        if ca
            .valid_for
            .as_ref()
            .is_some_and(|vf| !vf.contains(signing_time))
        {
            continue;
        }
        let mut parsed_chain =
            Vec::with_capacity(ca.cert_chain.certificates.len());
        let mut raw_ders =
            Vec::with_capacity(ca.cert_chain.certificates.len());
        for c in &ca.cert_chain.certificates {
            raw_ders.push(decode_b64(&c.raw_bytes, "trusted CA cert")?);
        }
        for der in &raw_ders {
            let (_, cert) = X509Certificate::from_der(der).map_err(|e| {
                DistroError::SignatureVerification(format!(
                    "invalid trusted Fulcio CA cert: {e}"
                ))
            })?;
            parsed_chain.push(cert);
        }
        let Some(issuer) = parsed_chain.first() else {
            continue;
        };
        if leaf.issuer() != issuer.subject() {
            continue;
        }
        if verify_cert_issued_by(leaf, issuer).is_ok()
            && verify_ca_chain_integrity(&parsed_chain, signing_secs).is_ok()
        {
            return Ok(());
        }
    }
    Err(DistroError::SignatureVerification(
        "Fulcio leaf certificate did not chain to any valid trusted Sigstore CA"
            .into(),
    ))
}

fn verify_ca_chain_integrity(
    chain: &[X509Certificate<'_>],
    signing_secs: i64,
) -> Result<(), DistroError> {
    for (idx, cert) in chain.iter().enumerate() {
        let is_ca = cert
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|bc| bc.value.ca);
        if !is_ca {
            return Err(DistroError::SignatureVerification(
                "trusted Fulcio CA lacks BasicConstraints CA=true".into(),
            ));
        }
        if signing_secs < cert.validity().not_before.timestamp()
            || signing_secs > cert.validity().not_after.timestamp()
        {
            return Err(DistroError::SignatureVerification(
                "trusted Fulcio CA certificate was not valid at signing time"
                    .into(),
            ));
        }
        if let Some(parent) = chain.get(idx + 1) {
            if cert.issuer() != parent.subject() {
                return Err(DistroError::SignatureVerification(
                    "Fulcio CA chain issuer/subject mismatch".into(),
                ));
            }
            verify_cert_issued_by(cert, parent)?;
        }
    }
    Ok(())
}

fn verify_cert_issued_by(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<(), DistroError> {
    let sig_oid = child.signature_algorithm.algorithm.to_id_string();
    let alg = select_cert_verify_alg(issuer, &sig_oid)?;
    let pubkey_bytes = issuer.public_key().subject_public_key.as_ref();
    let tbs = child.tbs_certificate.as_ref();
    let sig = child.signature_value.as_ref();
    aws_sig::UnparsedPublicKey::new(alg, pubkey_bytes)
        .verify(tbs, sig)
        .map_err(|_| {
            DistroError::SignatureVerification(
                "X.509 certificate signature verification failed".into(),
            )
        })
}

fn verify_payload_signature(
    leaf: &X509Certificate<'_>,
    payload: &[u8],
    sig: &[u8],
) -> Result<(), DistroError> {
    let alg = select_key_verify_alg(leaf)?;
    let pubkey_bytes = leaf.public_key().subject_public_key.as_ref();
    aws_sig::UnparsedPublicKey::new(alg, pubkey_bytes)
        .verify(payload, sig)
        .map_err(|_| {
            DistroError::SignatureVerification(
                "Fulcio leaf signature over Release.json failed".into(),
            )
        })
}

fn select_cert_verify_alg(
    issuer: &X509Certificate<'_>,
    sig_oid: &str,
) -> Result<&'static dyn aws_sig::VerificationAlgorithm, DistroError> {
    if sig_oid == OID_ED25519 {
        return Ok(&aws_sig::ED25519);
    }
    let curve = extract_ec_curve_oid(issuer);
    match (curve.as_deref(), sig_oid) {
        (Some(OID_CURVE_P256), OID_ECDSA_SHA256) => {
            Ok(&aws_sig::ECDSA_P256_SHA256_ASN1)
        }
        (Some(OID_CURVE_P384), OID_ECDSA_SHA384) => {
            Ok(&aws_sig::ECDSA_P384_SHA384_ASN1)
        }
        (Some(OID_CURVE_P384), OID_ECDSA_SHA256) => {
            Ok(&aws_sig::ECDSA_P384_SHA256_ASN1)
        }
        _ => Err(DistroError::SignatureVerification(format!(
            "unsupported X.509 curve/signature algorithm ({curve:?} / {sig_oid})"
        ))),
    }
}

fn select_key_verify_alg(
    cert: &X509Certificate<'_>,
) -> Result<&'static dyn aws_sig::VerificationAlgorithm, DistroError> {
    let key_oid = cert.public_key().algorithm.algorithm.to_id_string();
    if key_oid == OID_ED25519 {
        return Ok(&aws_sig::ED25519);
    }
    match extract_ec_curve_oid(cert).as_deref() {
        Some(OID_CURVE_P256) => Ok(&aws_sig::ECDSA_P256_SHA256_ASN1),
        Some(OID_CURVE_P384) => Ok(&aws_sig::ECDSA_P384_SHA384_ASN1),
        other => Err(DistroError::SignatureVerification(format!(
            "unsupported Fulcio leaf key algorithm ({key_oid} / {other:?})"
        ))),
    }
}

fn extract_ec_curve_oid(cert: &X509Certificate<'_>) -> Option<String> {
    cert.public_key()
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|oid| oid.to_id_string())
}

fn verify_github_oidc_identity(
    leaf: &X509Certificate<'_>,
    expected_repo: &str,
    expected_workflow: &str,
    expected_git_ref: &str,
) -> Result<(String, String), DistroError> {
    let issuer = find_fulcio_ext(leaf, OID_FULCIO_ISSUER_V2)
        .or_else(|| find_fulcio_ext(leaf, OID_FULCIO_ISSUER_V1))
        .ok_or_else(|| {
            DistroError::SignatureVerification(
                "Fulcio certificate missing OIDC issuer extension".into(),
            )
        })?;
    if issuer != GITHUB_OIDC_ISSUER {
        return Err(DistroError::SignatureVerification(format!(
            "unexpected OIDC issuer '{issuer}' (expected '{GITHUB_OIDC_ISSUER}')"
        )));
    }

    let expected_uri = format!(
        "https://github.com/{expected_repo}/{expected_workflow}@{expected_git_ref}"
    );
    let san_uri = extract_san_uri(leaf)
        .or_else(|| find_fulcio_ext(leaf, OID_FULCIO_BUILD_SIGNER_URI))
        .ok_or_else(|| {
            DistroError::SignatureVerification(
                "Fulcio certificate missing SAN workflow URI".into(),
            )
        })?;
    if san_uri != expected_uri {
        return Err(DistroError::SignatureVerification(format!(
            "workflow URI mismatch: got '{san_uri}', expected '{expected_uri}'"
        )));
    }

    let expected_repo_uri = format!("https://github.com/{expected_repo}");
    if let Some(repo_uri) = find_fulcio_ext(leaf, OID_FULCIO_SOURCE_REPO_URI) {
        if repo_uri != expected_repo_uri {
            return Err(DistroError::SignatureVerification(format!(
                "source repo URI mismatch: got '{repo_uri}', expected \
                 '{expected_repo_uri}'"
            )));
        }
    }
    if let Some(repo_ref) = find_fulcio_ext(leaf, OID_FULCIO_SOURCE_REPO_REF) {
        if repo_ref != expected_git_ref {
            return Err(DistroError::SignatureVerification(format!(
                "source repo ref mismatch: got '{repo_ref}', expected \
                 '{expected_git_ref}'"
            )));
        }
    }

    Ok((issuer, san_uri))
}

fn extract_san_uri(cert: &X509Certificate<'_>) -> Option<String> {
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) =
            ext.parsed_extension()
        {
            for name in &san.general_names {
                if let GeneralName::URI(uri) = name {
                    return Some((*uri).to_string());
                }
            }
        }
    }
    None
}

fn find_fulcio_ext(cert: &X509Certificate<'_>, oid: &str) -> Option<String> {
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == oid {
            return decode_fulcio_string(ext.value);
        }
    }
    None
}

fn decode_fulcio_string(raw: &[u8]) -> Option<String> {
    // Fulcio v2 extensions wrap UTF-8 inside a DER UTF8String (tag 0x0C).
    if raw.first() == Some(&0x0C) && raw.len() >= 2 {
        let (len, hdr) = parse_der_length(&raw[1..])?;
        let start = 1 + hdr;
        let end = start.checked_add(len)?;
        if end == raw.len() {
            return std::str::from_utf8(&raw[start..end])
                .ok()
                .map(str::to_string);
        }
    }
    std::str::from_utf8(raw).ok().map(str::to_string)
}

fn parse_der_length(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first < 0x80 {
        return Some((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > 4 || input.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for &b in &input[1..=count] {
        len = (len << 8) | usize::from(b);
    }
    Some((len, 1 + count))
}

fn verify_tlog_entry(
    entries: &[TlogEntry],
    trusted_root: &SigstoreTrustedRoot,
    artifact_sha256: &[u8],
    expected_sig_b64: &str,
    leaf_der: &[u8],
    leaf_cert: &X509Certificate<'_>,
) -> Result<(u64, DateTime<Utc>), DistroError> {
    if entries.is_empty() {
        return Err(DistroError::SignatureVerification(
            "Sigstore bundle contains no Rekor transparency log entries"
                .into(),
        ));
    }

    let mut last_err = String::from("no matching trusted Rekor log");
    for entry in entries {
        let Some(tlog) = trusted_root
            .tlogs
            .iter()
            .find(|t| t.log_id.key_id == entry.log_id.key_id)
        else {
            continue;
        };

        match verify_single_tlog_entry(
            entry,
            tlog,
            artifact_sha256,
            expected_sig_b64,
            leaf_der,
            leaf_cert,
        ) {
            Ok(ts) => return Ok((entry.log_index, ts)),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(DistroError::SignatureVerification(format!(
        "Rekor verification failed: {last_err}"
    )))
}

fn verify_single_tlog_entry(
    entry: &TlogEntry,
    tlog: &TrustedTlog,
    artifact_sha256: &[u8],
    expected_sig_b64: &str,
    leaf_der: &[u8],
    leaf_cert: &X509Certificate<'_>,
) -> Result<DateTime<Utc>, DistroError> {
    let body_bytes =
        decode_b64(&entry.canonicalized_body, "canonicalizedBody")?;
    verify_rekord_body_binds_artifact(
        &body_bytes,
        artifact_sha256,
        expected_sig_b64,
        leaf_der,
    )?;

    let (tlog_alg, tlog_pubkey) = parse_tlog_spki(&tlog.public_key)?;
    let log_id_bytes = decode_b64(&entry.log_id.key_id, "tlog.logId")?;

    let mut authenticated_time: Option<i64> = None;

    if let Some(promise) = &entry.inclusion_promise {
        let integrated = entry.integrated_time.ok_or_else(|| {
            DistroError::SignatureVerification(
                "tlog entry has inclusionPromise without integratedTime"
                    .into(),
            )
        })?;
        let canonical = format!(
            "{{\"body\":\"{}\",\"integratedTime\":{},\"logID\":\"{}\",\
             \"logIndex\":{}}}",
            entry.canonicalized_body,
            integrated,
            hex::encode(&log_id_bytes),
            entry.log_index
        );
        let set_sig = decode_b64(
            &promise.signed_entry_timestamp,
            "signedEntryTimestamp",
        )?;
        aws_sig::UnparsedPublicKey::new(tlog_alg, &tlog_pubkey)
            .verify(canonical.as_bytes(), &set_sig)
            .map_err(|_| {
                DistroError::SignatureVerification(
                    "Rekor Signed Entry Timestamp (SET) verification failed"
                        .into(),
                )
            })?;
        authenticated_time = Some(integrated);
    }

    if let Some(proof) = &entry.inclusion_proof {
        verify_inclusion_proof(
            proof,
            &body_bytes,
            &log_id_bytes,
            tlog_alg,
            &tlog_pubkey,
        )?;
    }

    let integrated_secs = authenticated_time.ok_or_else(|| {
        DistroError::SignatureVerification(
            "tlog entry lacks cryptographically authenticated signing time \
             (missing Rekor Signed Entry Timestamp)"
                .into(),
        )
    })?;
    let integrated_dt = Utc
        .timestamp_opt(integrated_secs, 0)
        .single()
        .ok_or_else(|| {
            DistroError::SignatureVerification(
                "invalid Rekor integratedTime timestamp".into(),
            )
        })?;

    if tlog
        .public_key
        .valid_for
        .as_ref()
        .is_some_and(|vf| !vf.contains(integrated_dt))
    {
        return Err(DistroError::SignatureVerification(
            "Rekor transparency log key was not valid at integratedTime"
                .into(),
        ));
    }

    let not_before = leaf_cert.validity().not_before.timestamp();
    let not_after = leaf_cert.validity().not_after.timestamp();
    if integrated_secs < not_before || integrated_secs > not_after {
        return Err(DistroError::SignatureVerification(format!(
            "Rekor integratedTime ({integrated_secs}) outside Fulcio leaf \
             validity [{not_before}, {not_after}]"
        )));
    }

    Ok(integrated_dt)
}

fn verify_rekord_body_binds_artifact(
    body_bytes: &[u8],
    artifact_sha256: &[u8],
    expected_sig_b64: &str,
    leaf_der: &[u8],
) -> Result<(), DistroError> {
    let val: serde_json::Value =
        serde_json::from_slice(body_bytes).map_err(|e| {
            DistroError::SignatureVerification(format!(
                "invalid Rekor canonicalizedBody JSON: {e}"
            ))
        })?;
    let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if kind != "hashedrekord" {
        return Err(DistroError::SignatureVerification(format!(
            "unsupported Rekor entry kind '{kind}' (expected 'hashedrekord')"
        )));
    }

    let hash_alg = val
        .pointer("/spec/data/hash/algorithm")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if hash_alg != "sha256" {
        return Err(DistroError::SignatureVerification(format!(
            "unsupported Rekor entry hash algorithm '{hash_alg}' \
             (expected 'sha256')"
        )));
    }
    let expected_hex = hex::encode(artifact_sha256);
    let body_hash = val
        .pointer("/spec/data/hash/value")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if body_hash != expected_hex {
        return Err(DistroError::SignatureVerification(
            "Rekor entry hash does not match Release.json SHA-256".into(),
        ));
    }

    let body_sig = val
        .pointer("/spec/signature/content")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if body_sig != expected_sig_b64 {
        return Err(DistroError::SignatureVerification(
            "Rekor entry signature does not match bundle messageSignature"
                .into(),
        ));
    }

    let pubkey_b64 = val
        .pointer("/spec/signature/publicKey/content")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let pubkey_pem = decode_b64(pubkey_b64, "Rekor publicKey.content")?;
    let pubkey_pem_str = std::str::from_utf8(&pubkey_pem).map_err(|_| {
        DistroError::SignatureVerification(
            "Rekor publicKey.content is not valid UTF-8 PEM".into(),
        )
    })?;
    let entry_der = pem_to_der(pubkey_pem_str)?;
    if entry_der != leaf_der {
        return Err(DistroError::SignatureVerification(
            "Rekor entry certificate does not match bundle Fulcio leaf cert"
                .into(),
        ));
    }

    Ok(())
}

fn verify_inclusion_proof(
    proof: &InclusionProof,
    body_bytes: &[u8],
    log_id_bytes: &[u8],
    tlog_alg: &'static dyn aws_sig::VerificationAlgorithm,
    tlog_pubkey: &[u8],
) -> Result<(), DistroError> {
    if proof.tree_size == 0 || proof.log_index >= proof.tree_size {
        return Err(DistroError::SignatureVerification(
            "invalid Merkle inclusion proof tree_size/log_index".into(),
        ));
    }

    let expected_root =
        decode_b64(&proof.root_hash, "inclusionProof.rootHash")?;
    if expected_root.len() != 32 {
        return Err(DistroError::SignatureVerification(
            "Merkle rootHash is not 32 bytes".into(),
        ));
    }

    let mut siblings = Vec::with_capacity(proof.hashes.len());
    for h in &proof.hashes {
        let bytes = decode_b64(h, "inclusionProof.hashes[]")?;
        if bytes.len() != 32 {
            return Err(DistroError::SignatureVerification(
                "Merkle audit hash is not 32 bytes".into(),
            ));
        }
        siblings.push(bytes);
    }

    let computed_root = compute_rfc6962_root(
        proof.log_index,
        proof.tree_size,
        body_bytes,
        &siblings,
    )?;
    if computed_root.as_slice() != expected_root.as_slice() {
        return Err(DistroError::SignatureVerification(
            "Rekor Merkle inclusion proof root mismatch".into(),
        ));
    }

    verify_signed_checkpoint(
        &proof.checkpoint.envelope,
        proof.tree_size,
        &proof.root_hash,
        log_id_bytes,
        tlog_alg,
        tlog_pubkey,
    )
}

fn compute_rfc6962_root(
    index: u64,
    tree_size: u64,
    leaf_data: &[u8],
    siblings: &[Vec<u8>],
) -> Result<[u8; 32], DistroError> {
    // Exact RFC 6962 / Trillian RootFromInclusionProof decomposition:
    //   inner  = bit_length(index ^ (tree_size - 1))
    //   border = popcount(index >> inner)
    let inner_u32 = 64 - (index ^ (tree_size - 1)).leading_zeros();
    let inner = usize::try_from(inner_u32).expect("bit length <= 64");
    let border = usize::try_from(
        index.checked_shr(inner_u32).unwrap_or(0).count_ones(),
    )
    .expect("popcount <= 64");
    if siblings.len() != inner + border {
        return Err(DistroError::SignatureVerification(format!(
            "Merkle inclusion proof length {} != expected {}",
            siblings.len(),
            inner + border
        )));
    }

    let mut hash = hash_leaf(leaf_data);
    for (bit, sib) in siblings[..inner].iter().enumerate() {
        hash = if ((index >> bit) & 1) == 0 {
            hash_children(&hash, sib)
        } else {
            hash_children(sib, &hash)
        };
    }
    for sib in &siblings[inner..] {
        hash = hash_children(sib, &hash);
    }
    Ok(hash)
}

fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

fn hash_children(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn verify_signed_checkpoint(
    envelope: &str,
    expected_tree_size: u64,
    expected_root_b64: &str,
    log_id_bytes: &[u8],
    tlog_alg: &'static dyn aws_sig::VerificationAlgorithm,
    tlog_pubkey: &[u8],
) -> Result<(), DistroError> {
    let (note_body, sig_block) =
        envelope.split_once("\n\n").ok_or_else(|| {
            DistroError::SignatureVerification(
                "malformed Rekor checkpoint note envelope".into(),
            )
        })?;
    let lines: Vec<&str> = note_body.lines().collect();
    if lines.len() < 3 {
        return Err(DistroError::SignatureVerification(
            "Rekor checkpoint note has fewer than 3 lines".into(),
        ));
    }
    let note_size = lines[1].trim().parse::<u64>().map_err(|_| {
        DistroError::SignatureVerification(
            "invalid tree size in Rekor checkpoint note".into(),
        )
    })?;
    if note_size != expected_tree_size || lines[2].trim() != expected_root_b64
    {
        return Err(DistroError::SignatureVerification(
            "Rekor checkpoint note does not match inclusionProof size/root"
                .into(),
        ));
    }

    let signed_msg = format!("{note_body}\n");
    let key_hint = log_id_bytes.get(..4);

    for line in sig_block.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('\u{2014}') else {
            continue;
        };
        let Some(sig_b64) = rest.split_whitespace().last() else {
            continue;
        };
        let Ok(raw) = B64.decode(sig_b64) else {
            continue;
        };
        if raw.len() <= 4 {
            continue;
        }
        if key_hint.is_some_and(|hint| &raw[..4] != hint) {
            continue;
        }
        if aws_sig::UnparsedPublicKey::new(tlog_alg, tlog_pubkey)
            .verify(signed_msg.as_bytes(), &raw[4..])
            .is_ok()
        {
            return Ok(());
        }
    }

    Err(DistroError::SignatureVerification(
        "Rekor checkpoint signature verification failed".into(),
    ))
}

fn parse_tlog_spki(
    pk: &TlogPublicKey,
) -> Result<(&'static dyn aws_sig::VerificationAlgorithm, Vec<u8>), DistroError>
{
    let spki_der = decode_b64(&pk.raw_bytes, "tlog.publicKey.rawBytes")?;
    let (_, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(
        &spki_der,
    )
    .map_err(|e| {
        DistroError::SignatureVerification(format!(
            "invalid tlog SPKI public key: {e}"
        ))
    })?;
    let alg: &'static dyn aws_sig::VerificationAlgorithm =
        match pk.key_details.as_str() {
            "PKIX_ECDSA_P256_SHA_256" => &aws_sig::ECDSA_P256_SHA256_ASN1,
            "PKIX_ECDSA_P384_SHA_384" => &aws_sig::ECDSA_P384_SHA384_ASN1,
            "PKIX_ED25519" => &aws_sig::ED25519,
            other => {
                return Err(DistroError::SignatureVerification(format!(
                    "unsupported Rekor public key algorithm '{other}'"
                )));
            }
        };
    Ok((alg, spki.subject_public_key.as_ref().to_vec()))
}

fn pem_to_der(pem_text: &str) -> Result<Vec<u8>, DistroError> {
    let body: String = pem_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    decode_b64(&body, "PEM certificate body")
}

fn decode_b64(input: &str, label: &str) -> Result<Vec<u8>, DistroError> {
    B64.decode(input.trim()).map_err(|e| {
        DistroError::SignatureVerification(format!(
            "invalid base64 in {label}: {e}"
        ))
    })
}

fn de_u64_or_str<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Val {
        Num(u64),
        Str(String),
    }
    match Val::deserialize(deserializer)? {
        Val::Num(n) => Ok(n),
        Val::Str(s) => s.parse::<u64>().map_err(serde::de::Error::custom),
    }
}

fn de_opt_i64_or_str<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Val {
        Null,
        Num(i64),
        Str(String),
    }
    match Option::<Val>::deserialize(deserializer)? {
        None | Some(Val::Null) => Ok(None),
        Some(Val::Num(n)) => Ok(Some(n)),
        Some(Val::Str(s)) => {
            s.parse::<i64>().map(Some).map_err(serde::de::Error::custom)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
    };

    #[test]
    fn embedded_sigstore_trusted_root_parses_cleanly() {
        let root = default_sigstore_trusted_root();
        assert!(!root.certificate_authorities.is_empty());
        assert!(root.tlogs.len() >= 2);
        for tlog in &root.tlogs {
            parse_tlog_spki(&tlog.public_key).expect("tlog SPKI parses");
        }
    }

    fn make_synthetic_sigstore_fixture(
        payload: &[u8],
    ) -> (SigstoreBundle, SigstoreTrustedRoot) {
        let rng = SystemRandom::new();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca =
            rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

        let mut leaf_params =
            rcgen::CertificateParams::new(Vec::new()).unwrap();
        leaf_params.subject_alt_names = vec![rcgen::SanType::URI(
            "https://github.com/jgarzik/dist-ucloud/.github/workflows/publish.yml@refs/heads/main"
                .try_into()
                .unwrap(),
        )];
        let der_utf8 = |s: &str| {
            let mut v = vec![0x0C, u8::try_from(s.len()).unwrap()];
            v.extend_from_slice(s.as_bytes());
            v
        };
        leaf_params.custom_extensions = vec![
            rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 8],
                der_utf8(GITHUB_OIDC_ISSUER),
            ),
            rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 12],
                der_utf8("https://github.com/jgarzik/dist-ucloud"),
            ),
            rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 57264, 1, 14],
                der_utf8("refs/heads/main"),
            ),
        ];
        let leaf_rcgen_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .unwrap();
        let leaf_cert =
            leaf_params.signed_by(&leaf_rcgen_key, &ca_issuer).unwrap();

        let leaf_signer = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &leaf_rcgen_key.serialize_der(),
        )
        .unwrap();
        let payload_sha = Sha256::digest(payload);
        let sig_b64 = B64.encode(leaf_signer.sign(&rng, payload).unwrap());

        let (tlog, entry) = build_synthetic_tlog_entry(
            &rng,
            &payload_sha,
            &sig_b64,
            &leaf_cert.pem(),
        );
        let bundle = SigstoreBundle {
            media_type: "application/vnd.dev.sigstore.bundle.v0.3+json".into(),
            verification_material: VerificationMaterial {
                certificate: Some(RawDerCert {
                    raw_bytes: B64.encode(leaf_cert.der().as_ref()),
                }),
                x509_certificate_chain: None,
                tlog_entries: vec![entry],
            },
            message_signature: Some(MessageSignature {
                message_digest: MessageDigest {
                    algorithm: "SHA2_256".into(),
                    digest: B64.encode(payload_sha),
                },
                signature: sig_b64,
            }),
        };
        let trusted_root = SigstoreTrustedRoot {
            certificate_authorities: vec![TrustedCa {
                uri: "https://fulcio.test".into(),
                cert_chain: CertChain {
                    certificates: vec![RawDerCert {
                        raw_bytes: B64.encode(ca_cert.der().as_ref()),
                    }],
                },
                valid_for: None,
            }],
            tlogs: vec![tlog],
        };
        (bundle, trusted_root)
    }

    fn build_synthetic_tlog_entry(
        rng: &SystemRandom,
        payload_sha: &[u8],
        sig_b64: &str,
        leaf_pem: &str,
    ) -> (TrustedTlog, TlogEntry) {
        let tlog_pkcs8 = Ed25519KeyPair::generate_pkcs8(rng).unwrap();
        let tlog_key =
            Ed25519KeyPair::from_pkcs8(tlog_pkcs8.as_ref()).unwrap();
        let mut tlog_spki = vec![
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21,
            0x00,
        ];
        tlog_spki.extend_from_slice(tlog_key.public_key().as_ref());
        let log_id_bytes: [u8; 32] = Sha256::digest(&tlog_spki).into();
        let log_id_b64 = B64.encode(log_id_bytes);

        let body_json = serde_json::json!({
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": { "hash": {
                    "algorithm": "sha256",
                    "value": hex::encode(payload_sha)
                } },
                "signature": {
                    "content": sig_b64,
                    "publicKey": { "content": B64.encode(leaf_pem.as_bytes()) }
                }
            }
        });
        let body_bytes = serde_json::to_vec(&body_json).unwrap();
        let root_b64 = B64.encode(hash_leaf(&body_bytes));
        let note_body = format!("rekor.test - 1\n1\n{root_b64}");
        let note_sig = tlog_key.sign(format!("{note_body}\n").as_bytes());
        let mut hinted = log_id_bytes[..4].to_vec();
        hinted.extend_from_slice(note_sig.as_ref());
        let envelope = format!(
            "{note_body}\n\n\u{2014} rekor.test {}\n",
            B64.encode(hinted)
        );
        let now_secs = Utc::now().timestamp();
        let body_b64 = B64.encode(&body_bytes);
        let canonical_set = format!(
            "{{\"body\":\"{body_b64}\",\"integratedTime\":{now_secs},\
             \"logID\":\"{}\",\"logIndex\":0}}",
            hex::encode(log_id_bytes)
        );
        let set_sig = tlog_key.sign(canonical_set.as_bytes());
        let tlog = TrustedTlog {
            base_url: "https://rekor.test".into(),
            log_id: LogId {
                key_id: log_id_b64.clone(),
            },
            public_key: TlogPublicKey {
                raw_bytes: B64.encode(tlog_spki),
                key_details: "PKIX_ED25519".into(),
                valid_for: None,
            },
        };
        let entry = TlogEntry {
            log_index: 0,
            log_id: LogId { key_id: log_id_b64 },
            integrated_time: Some(now_secs),
            inclusion_promise: Some(InclusionPromise {
                signed_entry_timestamp: B64.encode(set_sig.as_ref()),
            }),
            inclusion_proof: Some(InclusionProof {
                log_index: 0,
                root_hash: root_b64,
                tree_size: 1,
                hashes: Vec::new(),
                checkpoint: Checkpoint { envelope },
            }),
            canonicalized_body: body_b64,
        };
        (tlog, entry)
    }

    #[test]
    fn verifies_synthetic_sigstore_bundle_and_rejects_wrong_repo_or_tamper() {
        let payload = br#"{"schema_version":1,"channel":"testing"}"#;
        let (bundle, trusted_root) = make_synthetic_sigstore_fixture(payload);

        let id = verify_sigstore_bundle(
            payload,
            &bundle,
            &trusted_root,
            "jgarzik/dist-ucloud",
            ".github/workflows/publish.yml",
            "refs/heads/main",
        )
        .expect("valid synthetic bundle verifies");
        assert_eq!(id.issuer, GITHUB_OIDC_ISSUER);

        // Wrong repo must fail.
        assert!(verify_sigstore_bundle(
            payload,
            &bundle,
            &trusted_root,
            "attacker/dist-ucloud",
            ".github/workflows/publish.yml",
            "refs/heads/main",
        )
        .is_err());

        // Tampered payload must fail.
        assert!(verify_sigstore_bundle(
            b"{\"tampered\":true}",
            &bundle,
            &trusted_root,
            "jgarzik/dist-ucloud",
            ".github/workflows/publish.yml",
            "refs/heads/main",
        )
        .is_err());
    }

    #[test]
    fn rfc6962_merkle_inclusion_proof_matches_five_leaf_tree() {
        let leaves: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d", b"e"];
        let h: Vec<[u8; 32]> = leaves.iter().map(|d| hash_leaf(d)).collect();
        let h01 = hash_children(&h[0], &h[1]);
        let h23 = hash_children(&h[2], &h[3]);
        let h0123 = hash_children(&h01, &h23);
        let root = hash_children(&h0123, &h[4]);

        let cases: Vec<(u64, Vec<Vec<u8>>)> = vec![
            (0, vec![h[1].to_vec(), h23.to_vec(), h[4].to_vec()]),
            (1, vec![h[0].to_vec(), h23.to_vec(), h[4].to_vec()]),
            (2, vec![h[3].to_vec(), h01.to_vec(), h[4].to_vec()]),
            (3, vec![h[2].to_vec(), h01.to_vec(), h[4].to_vec()]),
            (4, vec![h0123.to_vec()]),
        ];
        for (idx, proof) in cases {
            let computed = compute_rfc6962_root(
                idx,
                5,
                leaves[usize::try_from(idx).unwrap()],
                &proof,
            )
            .expect("valid inclusion proof");
            assert_eq!(computed, root, "leaf index {idx}");
        }
    }
}
