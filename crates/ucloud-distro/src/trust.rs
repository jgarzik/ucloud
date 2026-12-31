//! TUF-grade release & package-index verification combining Sigstore OIDC and
//! native Ulti-cloud dual signatures.

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use ucloud_pki::{
    sign_dual_cms, verify_dual_cms, DualCmsSignature, DualRootKeypair,
};

use crate::error::DistroError;
use crate::schema::{
    DistroRelease, DistroSource, PackageIndex, TrustPolicy, SCHEMA_VERSION,
};
use crate::sigstore::{
    default_sigstore_trusted_root, verify_sigstore_bundle, SigstoreBundle,
    SigstoreTrustedRoot, VerifiedSigstoreIdentity,
};

/// Detached signature envelope paired with `Release.json`.
#[derive(Debug, Clone)]
pub enum ReleaseSignature<'a> {
    /// Keyless GitHub Actions Sigstore OIDC bundle (`Release.json.sigstore.json`).
    Sigstore(&'a SigstoreBundle),
    /// Native Ulti-cloud ECDSA P-384 + ML-DSA-87 dual signature
    /// (`Release.json.ucloud-sig.json`).
    UcloudDual(&'a DualCmsSignature),
    /// No signature (accepted only when source trust is `InsecureLocalTest`
    /// AND [`VerifyOptions::allow_insecure_local_test`] is enabled).
    None,
}

/// Verification context and anti-rollback / anti-freeze parameters.
#[derive(Debug, Clone)]
pub struct VerifyOptions<'a> {
    /// Current wall-clock time for `valid_until` expiry enforcement.
    pub now: DateTime<Utc>,
    /// Highest previously accepted `Release.serial` for this source.
    pub last_seen_serial: u64,
    /// Optional custom Sigstore trusted root (defaults to embedded Sigstore
    /// Public Good TUF root).
    pub sigstore_root: Option<&'a SigstoreTrustedRoot>,
    /// Must be `true` to accept [`TrustPolicy::InsecureLocalTest`] sources.
    pub allow_insecure_local_test: bool,
}

impl VerifyOptions<'_> {
    /// Creates production verification options at `now` with `last_seen_serial`.
    #[must_use]
    pub const fn strict(now: DateTime<Utc>, last_seen_serial: u64) -> Self {
        Self {
            now,
            last_seen_serial,
            sigstore_root: None,
            allow_insecure_local_test: false,
        }
    }
}

/// Verified `DistroRelease` and `PackageIndex` ready to persist in etcd.
#[derive(Debug, Clone)]
pub struct VerifiedArchive {
    /// Authenticated release descriptor.
    pub release: DistroRelease,
    /// Integrity-verified package catalog.
    pub index: PackageIndex,
    /// Verified GitHub Actions identity when authenticated via Sigstore OIDC.
    pub sigstore_identity: Option<VerifiedSigstoreIdentity>,
}

/// Signs raw `Release.json` bytes with a native Ulti-cloud P-384 + ML-DSA-87
/// archive keypair (used by private/air-gapped mirrors via `clu distro sign`).
///
/// # Errors
///
/// Returns [`DistroError::SignatureVerification`] if CMS signing fails.
pub fn sign_release_dual_key(
    release_bytes: &[u8],
    keypair: &DualRootKeypair,
    signer_cert_pem: &str,
) -> Result<DualCmsSignature, DistroError> {
    sign_dual_cms(release_bytes, &[(keypair, signer_cert_pem)]).map_err(|e| {
        DistroError::SignatureVerification(format!(
            "failed to dual-sign Release.json: {e}"
        ))
    })
}

/// Validates that a relative filename (such as `packages_index_path`) contains
/// no path separators, drive prefixes, or `..` traversal segments.
///
/// # Errors
///
/// Returns [`DistroError::InvalidMetadata`] if the filename is unsafe.
pub fn validate_safe_relative_filename(path: &str) -> Result<(), DistroError> {
    if path.is_empty()
        || path.len() > 128
        || path.contains('/')
        || path.contains('\\')
        || path.contains("..")
        || path.contains(':')
        || path.starts_with('.')
    {
        return Err(DistroError::InvalidMetadata(format!(
            "unsafe packages_index_path '{path}'"
        )));
    }
    Ok(())
}

/// Verifies `release_bytes` signature and TUF header invariants BEFORE the
/// caller fetches `packages_index_path`.
///
/// # Errors
///
/// Returns a [`DistroError`] if signature, repo/channel, serial, expiry, or
/// filename validation fails.
pub fn verify_release_only(
    source: &DistroSource,
    release_bytes: &[u8],
    signature: ReleaseSignature<'_>,
    opts: &VerifyOptions<'_>,
) -> Result<(DistroRelease, Option<VerifiedSigstoreIdentity>), DistroError> {
    let sigstore_identity =
        verify_signature(&source.trust, release_bytes, signature, opts)?;

    let release: DistroRelease = serde_json::from_slice(release_bytes)
        .map_err(|e| {
            DistroError::InvalidMetadata(format!("invalid Release.json: {e}"))
        })?;

    validate_release_invariants(source, &release, opts)?;
    validate_safe_relative_filename(&release.packages_index_path)?;
    Ok((release, sigstore_identity))
}

/// Performs complete TUF + cryptographic verification of `release_bytes` and
/// `packages_index_bytes` against `source`.
///
/// Enforces:
/// 1. Cryptographic signature per [`DistroSource::trust`]
/// 2. Supported [`SCHEMA_VERSION`]
/// 3. Exact `repo` and `channel` match (blocks mix-and-match / cross-channel)
/// 4. Monotonic `serial >= last_seen_serial` (blocks rollback/replay)
/// 5. Bounded `now < valid_until` (blocks freeze attacks)
/// 6. Exact `packages_index_size` and `packages_index_sha256` match
///
/// # Errors
///
/// Returns a [`DistroError`] explaining the exact violated invariant.
pub fn verify_release_and_index(
    source: &DistroSource,
    release_bytes: &[u8],
    signature: ReleaseSignature<'_>,
    packages_index_bytes: &[u8],
    opts: &VerifyOptions<'_>,
) -> Result<VerifiedArchive, DistroError> {
    let (release, sigstore_identity) =
        verify_release_only(source, release_bytes, signature, opts)?;

    let actual_size =
        u64::try_from(packages_index_bytes.len()).map_err(|_| {
            DistroError::IntegrityMismatch(
                "packages.json exceeds u64 size".into(),
            )
        })?;
    if actual_size != release.packages_index_size {
        return Err(DistroError::IntegrityMismatch(format!(
            "packages.json size mismatch: expected {}, got {actual_size}",
            release.packages_index_size
        )));
    }

    let actual_sha = hex::encode(Sha256::digest(packages_index_bytes));
    if actual_sha != release.packages_index_sha256 {
        return Err(DistroError::IntegrityMismatch(format!(
            "packages.json SHA-256 mismatch: expected {}, got {actual_sha}",
            release.packages_index_sha256
        )));
    }

    let index: PackageIndex = serde_json::from_slice(packages_index_bytes)
        .map_err(|e| {
            DistroError::InvalidMetadata(format!("invalid packages.json: {e}"))
        })?;
    if index.schema_version != SCHEMA_VERSION {
        return Err(DistroError::UnsupportedSchema {
            found: index.schema_version,
            max: SCHEMA_VERSION,
        });
    }

    Ok(VerifiedArchive {
        release,
        index,
        sigstore_identity,
    })
}

fn verify_signature(
    trust: &TrustPolicy,
    release_bytes: &[u8],
    signature: ReleaseSignature<'_>,
    opts: &VerifyOptions<'_>,
) -> Result<Option<VerifiedSigstoreIdentity>, DistroError> {
    match (trust, signature) {
        (
            TrustPolicy::SigstoreOidc {
                repo,
                workflow,
                git_ref,
            },
            ReleaseSignature::Sigstore(bundle),
        ) => {
            let root: &SigstoreTrustedRoot = opts
                .sigstore_root
                .unwrap_or(default_sigstore_trusted_root());
            let id = verify_sigstore_bundle(
                release_bytes,
                bundle,
                root,
                repo,
                workflow,
                git_ref,
            )?;
            Ok(Some(id))
        }
        (
            TrustPolicy::UcloudDualKey { public_keys, .. },
            ReleaseSignature::UcloudDual(sig),
        ) => {
            if public_keys.is_empty() {
                return Err(DistroError::SignatureVerification(
                    "source has no trusted UcloudDualKey public keys".into(),
                ));
            }
            verify_dual_cms(release_bytes, sig, public_keys, 1).map_err(
                |e| {
                    DistroError::SignatureVerification(format!(
                        "Release.json dual signature verification failed: {e}"
                    ))
                },
            )?;
            Ok(None)
        }
        (TrustPolicy::InsecureLocalTest { .. }, _) => {
            if !opts.allow_insecure_local_test {
                return Err(DistroError::SignatureVerification(
                    "InsecureLocalTest trust policy is disabled".into(),
                ));
            }
            Ok(None)
        }
        _ => Err(DistroError::SignatureVerification(
            "signature format does not match source trust policy".into(),
        )),
    }
}

fn validate_release_invariants(
    source: &DistroSource,
    release: &DistroRelease,
    opts: &VerifyOptions<'_>,
) -> Result<(), DistroError> {
    if release.schema_version != SCHEMA_VERSION {
        return Err(DistroError::UnsupportedSchema {
            found: release.schema_version,
            max: SCHEMA_VERSION,
        });
    }
    let expected_repo = source.trust.expected_repo();
    if release.repo != expected_repo {
        return Err(DistroError::SourceMismatch(format!(
            "Release.repo '{}' != expected '{expected_repo}'",
            release.repo
        )));
    }
    if release.channel != source.channel {
        return Err(DistroError::SourceMismatch(format!(
            "Release.channel '{}' != configured channel '{}'",
            release.channel, source.channel
        )));
    }
    if release.serial < opts.last_seen_serial {
        return Err(DistroError::RollbackDetected {
            source_name: source.name.clone(),
            found: release.serial,
            last_seen: opts.last_seen_serial,
        });
    }
    if opts.now >= release.valid_until {
        return Err(DistroError::ReleaseExpired {
            release_id: release.release_id.clone(),
            valid_until: release.valid_until.to_rfc3339(),
        });
    }
    if release.phased_percent > 100 {
        return Err(DistroError::InvalidMetadata(format!(
            "invalid phased_percent {} (must be 0..=100)",
            release.phased_percent
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Channel;
    use chrono::Duration;
    use ucloud_pki::DualRootKeypair;

    fn sample_pair(
        channel: Channel,
        serial: u64,
        valid_until: DateTime<Utc>,
    ) -> (Vec<u8>, Vec<u8>) {
        let index = PackageIndex {
            schema_version: SCHEMA_VERSION,
            packages: Vec::new(),
        };
        let index_bytes = serde_json::to_vec(&index).unwrap();
        let release = DistroRelease {
            schema_version: SCHEMA_VERSION,
            repo: "private/dist-ucloud".into(),
            channel,
            release_id: format!("2026.12.31-{serial}"),
            serial,
            published_at: Utc::now(),
            valid_until,
            min_ucloud_version: "0.3.0".into(),
            phased_percent: 100,
            packages_index_path: "packages.json".into(),
            packages_index_sha256: hex::encode(Sha256::digest(&index_bytes)),
            packages_index_size: u64::try_from(index_bytes.len()).unwrap(),
            yanked: Vec::new(),
            advisories: Vec::new(),
        };
        (serde_json::to_vec(&release).unwrap(), index_bytes)
    }

    #[test]
    fn enforces_dual_key_signature_and_tuf_rollback_freeze_and_channel() {
        let kp = DualRootKeypair::generate().unwrap();
        let signer_cert_pem = ucloud_pki::generate_self_signed_root_ca(
            &kp,
            &ucloud_core::OrgId::new(),
            "dist-mirror",
            3650,
        )
        .unwrap();
        let source = DistroSource {
            name: "corp".into(),
            base_url: "https://mirror.example.internal/ucloud".into(),
            channel: Channel::Stable,
            priority: 600,
            enabled: true,
            trust: TrustPolicy::UcloudDualKey {
                repo: "private/dist-ucloud".into(),
                public_keys: vec![kp.public_key().unwrap()],
            },
        };

        let now = Utc::now();
        let (rel_bytes, idx_bytes) =
            sample_pair(Channel::Stable, 5, now + Duration::days(14));
        let sig =
            sign_release_dual_key(&rel_bytes, &kp, &signer_cert_pem).unwrap();

        // Happy path.
        let verified = verify_release_and_index(
            &source,
            &rel_bytes,
            ReleaseSignature::UcloudDual(&sig),
            &idx_bytes,
            &VerifyOptions::strict(now, 4),
        )
        .expect("valid archive verifies");
        assert_eq!(verified.release.serial, 5);

        // Rollback attack (last_seen_serial = 6 > 5).
        assert!(matches!(
            verify_release_and_index(
                &source,
                &rel_bytes,
                ReleaseSignature::UcloudDual(&sig),
                &idx_bytes,
                &VerifyOptions::strict(now, 6),
            ),
            Err(DistroError::RollbackDetected { .. })
        ));

        // Freeze attack (now past valid_until).
        assert!(matches!(
            verify_release_and_index(
                &source,
                &rel_bytes,
                ReleaseSignature::UcloudDual(&sig),
                &idx_bytes,
                &VerifyOptions::strict(now + Duration::days(15), 5),
            ),
            Err(DistroError::ReleaseExpired { .. })
        ));

        // Cross-channel mix-and-match (testing Release served on stable URL).
        let (testing_rel, testing_idx) =
            sample_pair(Channel::Testing, 10, now + Duration::days(14));
        let testing_sig =
            sign_release_dual_key(&testing_rel, &kp, &signer_cert_pem)
                .unwrap();
        assert!(matches!(
            verify_release_and_index(
                &source,
                &testing_rel,
                ReleaseSignature::UcloudDual(&testing_sig),
                &testing_idx,
                &VerifyOptions::strict(now, 5),
            ),
            Err(DistroError::SourceMismatch(_))
        ));

        // Tampered packages.json bytes.
        let mut bad_idx = idx_bytes;
        bad_idx.push(b' ');
        assert!(matches!(
            verify_release_and_index(
                &source,
                &rel_bytes,
                ReleaseSignature::UcloudDual(&sig),
                &bad_idx,
                &VerifyOptions::strict(now, 5),
            ),
            Err(DistroError::IntegrityMismatch(_))
        ));
    }
}
