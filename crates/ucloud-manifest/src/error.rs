use thiserror::Error;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("manifest serialization error: {0}")]
    Serialization(String),

    #[error("manifest verification failed: {0}")]
    Verification(String),

    #[error("manifest downgrade rejected: {0}")]
    Downgrade(String),

    #[error(transparent)]
    Pki(#[from] ucloud_pki::PkiError),
}
