// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! HTTP errors, in the API's shape: `{"detail": ...}`, and for a 403 for
//! want of a permission, `{"detail": ..., "missing": "iam.manage"}`.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug)]
pub struct AppError {
    pub status: StatusCode,
    pub detail: String,
    pub missing: Option<&'static str>,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
            missing: None,
        }
    }

    /// A 403 for want of `permission`.
    pub fn missing(permission: &'static str) -> Self {
        let opens = iam::permission(permission).map_or(permission, |p| p.opens);
        Self {
            missing: Some(permission),
            ..Self::new(
                StatusCode::FORBIDDEN,
                format!(
                    "This needs the permission {permission} ({opens}), which your account \
                     hasn't got."
                ),
            )
        }
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, detail)
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, detail)
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, detail)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let body = match self.missing {
            Some(missing) => json!({"detail": self.detail, "missing": missing}),
            None => json!({"detail": self.detail}),
        };
        (self.status, Json(body)).into_response()
    }
}

impl From<anyhow::Error> for AppError {
    fn from(err: anyhow::Error) -> Self {
        tracing::error!("{err:#}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
    }
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        anyhow::Error::from(err).into()
    }
}
