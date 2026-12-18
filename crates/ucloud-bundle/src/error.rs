use thiserror::Error;

#[derive(Debug, Error)]
pub enum BundleError {
    #[error("core error: {0}")]
    Core(#[from] ucloud_core::CoreError),

    #[error("PKI error: {0}")]
    Pki(#[from] ucloud_pki::PkiError),

    #[error("manifest error: {0}")]
    Manifest(#[from] ucloud_manifest::ManifestError),

    #[error("serialization error: {0}")]
    Serialization(String),
}
