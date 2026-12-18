use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("HTTP client error: {0}")]
    Http(String),
}
