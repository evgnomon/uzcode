// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! HTTP errors, in the API's shape: `{"detail": ...}`, and for a 403 for
//! want of a permission, `{"detail": ..., "missing": "iam.manage"}`, with `"passkey": true`
//! when a passkey touch would give it (#186).

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Debug)]
pub struct AppError {
    pub status: StatusCode,
    pub detail: String,
    pub missing: Option<&'static str>,
    /// A passkey touch would open it.
    pub touch: bool,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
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
                     hasn't got."
                ),
            )
        }
    }

    /// A 403 for want of `permission`, a staff one the account holds but
    /// gets only after a passkey touch (#186). It names what's missing as
    /// [`AppError::missing`] does, and says how to get it.
    pub fn wants_touch(permission: &'static str) -> Self {
        Self {
            missing: Some(permission),
            touch: true,
            ..Self::new(
                StatusCode::FORBIDDEN,
                format!(
                    "{permission} comes only after a passkey touch: log in again and touch \
                     your passkey (it holds for {} hours).",
                    iam::TOUCH_HOURS
                ),
            )
        }
    }

    /// A 403 for a change to what someone holds that `refusal` says the
    /// caller may not make (#206).
    pub fn refused(change: iam::Change<'_>, refusal: iam::Refusal) -> Self {
        match refusal {
            iam::Refusal::Privileged => Self {
                missing: Some(iam::GRANT_PRIVILEGED),
                ..Self::new(
                    StatusCode::FORBIDDEN,
                    format!(
                        "Only an owner gives or takes away {change}: it needs the permission \
                         {}, which your account hasn't got.",
                        iam::GRANT_PRIVILEGED
                    ),
                )
            },
            iam::Refusal::Climbing { permission } => {
                let known = iam::permission(&permission);
                Self {
                    missing: known.map(|p| p.name),
                    ..Self::new(
                        StatusCode::FORBIDDEN,
                        format!(
                            "The {change} carries the permission {permission} ({}), which your \
                             account hasn't got, and nobody gives or takes away more than they \
                             hold.",
                            known.map_or("?", |p| p.opens)
                        ),
                    )
                }
            }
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
