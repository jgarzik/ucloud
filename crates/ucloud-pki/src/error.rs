use thiserror::Error;

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("cryptographic key error: {0}")]
    Key(String),

    #[error("certificate generation or parsing error: {0}")]
    Certificate(String),

    #[error("CMS signature error: {0}")]
    Cms(String),

    #[error("signature verification failed: {0}")]
    Verification(String),

    #[error("recovery kit error: {0}")]
    Recovery(String),

    #[error("Shamir secret sharing error: {0}")]
    Shamir(String),

    #[error("encoding error: {0}")]
    Encoding(String),
}
