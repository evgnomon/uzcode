// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! HTTP errors. Every error body is `{"detail": ...}`: a message string for
//! a handled failure, or a list of `{type, loc, msg}` entries for a request
//! that failed validation (422) — the shape API clients already parse. A
//! 403 for want of a permission also names it: `{"detail": ..., "missing":
//! "hosts.enroll"}`.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

#[derive(Debug)]
pub struct AppError {
    pub status: StatusCode,
    pub detail: Value,
    /// For a 403 for want of a permission, the permission: the body says
    /// it as `missing`, so the console can say what's needed.
    pub missing: Option<&'static str>,
    /// A passkey touch would open it (#186): the body says `"passkey":
    /// true`, so the console sends the browser to log in with one.
    pub touch: bool,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: Value::String(detail.into()),
            missing: None,
            touch: false,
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
                     hasn't got. A membership gives it, or ask us for it."
                ),
            )
        }
    }

    /// The 403 for an API key that wasn't given `permission`, whatever its
    /// account holds.
    pub fn missing_on_key(permission: &'static str) -> Self {
        let opens = iam::permission(permission).map_or(permission, |p| p.opens);
        Self {
            missing: Some(permission),
            ..Self::new(
                StatusCode::FORBIDDEN,
                format!(
                    "This needs the permission {permission} ({opens}), which this API key \
                     wasn't given. Make a key with it on your account page."
                ),
            )
        }
    }

    /// The 404 for an environment that isn't there, and for one the caller
    /// has no grant in: the same, so nobody learns which it is (ADR-0008).
    pub fn no_environment() -> Self {
        Self::not_found("There's no such environment, or you have no access to it.")
    }

    /// The 403 for an API key made for another environment.
    pub fn other_environment() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "This API key isn't for this environment: a key works only in the one it was made in.",
        )
    }

    /// The 403 for a staff permission the account holds, which a session
    /// carries only after a passkey touch at IAM (#186).
    pub fn wants_touch(permission: &'static str) -> Self {
        Self {
            missing: Some(permission),
            touch: true,
            ..Self::new(
                StatusCode::FORBIDDEN,
                format!(
                    "{permission} comes only after a passkey touch: log in again with your \
                     passkey (/auth/login?passkey=1); it holds for {} hours.",
                    iam::TOUCH_HOURS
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

    pub fn bad_gateway(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, detail)
    }

    /// A 422 naming the offending request field.
    pub fn invalid(loc: &[&str], msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            detail: json!([{"type": "value_error", "loc": loc, "msg": msg.into()}]),
            missing: None,
            touch: false,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let body = match (self.missing, self.touch) {
            (Some(missing), true) => {
                json!({"detail": self.detail, "missing": missing, "passkey": true})
            }
            (Some(missing), false) => json!({"detail": self.detail, "missing": missing}),
            (None, _) => json!({"detail": self.detail}),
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
