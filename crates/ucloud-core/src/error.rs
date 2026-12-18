use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid identifier `{value}`: {reason}")]
    InvalidId { value: String, reason: String },

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("authorization denied: {0}")]
    Unauthorized(String),

    #[error("serialization error: {0}")]
    Serialization(String),
}
