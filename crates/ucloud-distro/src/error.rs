//! Error types for Cluster Distribution verification and solving.

use thiserror::Error;

/// Errors returned while validating, verifying, or solving a Cluster
/// Distribution archive.
#[derive(Debug, Error)]
pub enum DistroError {
    /// Release or package index JSON could not be parsed.
    #[error("invalid distribution metadata: {0}")]
    InvalidMetadata(String),

    /// Schema version is unsupported by this binary.
    #[error("unsupported distribution schema version {found} (max {max})")]
    UnsupportedSchema { found: u32, max: u32 },

    /// Release metadata does not match the configured source repo or channel.
    #[error("distribution source mismatch: {0}")]
    SourceMismatch(String),

    /// Monotonic serial went backwards (rollback attack or stale mirror).
    #[error(
        "distribution rollback detected for {source_name}: serial {found} < \
         last seen {last_seen}"
    )]
    RollbackDetected {
        source_name: String,
        found: u64,
        last_seen: u64,
    },

    /// Release validity window has expired (freeze attack or stale mirror).
    #[error("distribution release {release_id} expired at {valid_until}")]
    ReleaseExpired {
        release_id: String,
        valid_until: String,
    },

    /// Package index byte length or SHA-256 digest did not match `Release`.
    #[error("package index integrity failure: {0}")]
    IntegrityMismatch(String),

    /// Cryptographic signature or Sigstore OIDC identity verification failed.
    #[error("signature verification failed: {0}")]
    SignatureVerification(String),

    /// Dependency graph contains a cycle or unsatisfiable constraint.
    #[error("dependency resolution failed: {0}")]
    DependencyError(String),

    /// Requested operation violated package priority, hold, or yank policy.
    #[error("policy violation: {0}")]
    PolicyViolation(String),

    /// Package was not found in the active distribution catalog.
    #[error("package not found: {0}")]
    PackageNotFound(String),
}
