use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use thiserror::Error;
use ucloud_api::ErrorResponse;

#[derive(Debug, Error)]
pub enum CtlError {
    #[error("authentication required: {0}")]
    Unauthenticated(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("too many requests: {0}")]
    TooManyRequests(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl From<ucloud_core::CoreError> for CtlError {
    fn from(err: ucloud_core::CoreError) -> Self {
        match err {
            ucloud_core::CoreError::Unauthorized(msg) => Self::Forbidden(msg),
            other => Self::BadRequest(other.to_string()),
        }
    }
}

impl From<ucloud_pki::PkiError> for CtlError {
    fn from(err: ucloud_pki::PkiError) -> Self {
        Self::Internal(err.to_string())
    }
}

impl From<ucloud_manifest::ManifestError> for CtlError {
    fn from(err: ucloud_manifest::ManifestError) -> Self {
        Self::Internal(err.to_string())
    }
}

impl From<ucloud_bundle::BundleError> for CtlError {
    fn from(err: ucloud_bundle::BundleError) -> Self {
        Self::Internal(err.to_string())
    }
}

impl IntoResponse for CtlError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Storage(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        let body = ErrorResponse {
            error: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}
