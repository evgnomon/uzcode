// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! OpenID Connect discovery and keys, for the clusters' API servers: an
//! admin shell's kubectl logs in to its cluster with ID tokens the API
//! mints for the host's owner ([`crate::oidc::KubeTokens`], #140), and the
//! API server checks them against these keys.
//!
//! Sites log people in with IAM now (iam.clusterlean.com, #171), not here:
//! there's no authorization or token endpoint.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use serde_json::{Value, json};

use crate::App;
use crate::oidc::Keys;
use crate::routes::access::{Api, Need};

pub fn routes(api: Api) -> Api {
    api.get("/.well-known/openid-configuration", Need::Public, discovery)
        .get("/oauth/jwks", Need::Public, jwks)
}

fn keys(app: &App) -> Keys {
    Keys::new(&app.settings.secret_key)
}

async fn discovery(State(app): State<Arc<App>>) -> Json<Value> {
    let issuer = &app.settings.public_url;
    Json(json!({
        "issuer": issuer,
        "jwks_uri": format!("{issuer}/oauth/jwks"),
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nbf", "groups"],
    }))
}

async fn jwks(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!({"keys": [keys(&app).jwk()]}))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;
    use crate::testing::{self, Browser};

    /// What a cluster's API server reads to check an admin shell's tokens,
    /// and nothing that logs anyone in.
    #[tokio::test]
    async fn the_clusters_find_the_keys_and_nothing_else() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let mut browser = Browser::new(&t.app);
        let found = browser.get("/.well-known/openid-configuration").await.body;
        assert_eq!(found["issuer"], "http://localhost:8000");
        assert_eq!(found["jwks_uri"], "http://localhost:8000/oauth/jwks");
        let jwks = browser.get("/oauth/jwks").await.body;
        assert_eq!(jwks["keys"][0], keys(&t.app).jwk());
        for path in ["/oauth/authorize", "/oauth/userinfo"] {
            assert_eq!(browser.get(path).await.status, StatusCode::NOT_FOUND);
        }
        let token = browser.post("/oauth/token", serde_json::json!({})).await;
        assert_eq!(token.status, StatusCode::NOT_FOUND);
    }
}
