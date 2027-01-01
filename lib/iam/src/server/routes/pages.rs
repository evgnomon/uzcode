// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! IAM's pages: sign up, log in, a forgotten password, the account, its
//! passkeys and what's held on it, deleting it, a passkey touch, the
//! membership and "you need access". One small page, built into the
//! binary, that calls the account's JSON API; which view it shows goes by
//! the path. It wears the brand's look (clusterlean.com's), and its logo
//! goes back to the brand's site.
//!
//! A page may be given `next`, where to go once done: a path here, or an
//! address on a client's site (uzcode.ai's "Upgrade" sends people to
//! `/membership?next=https://uzcode.ai/account`). An address goes through
//! `/back`, which only follows it to the sites IAM knows.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;

use crate::server::App;
use crate::server::oidc;

const PAGE: &str = include_str!("../pages/index.html");
const SCRIPT: &str = include_str!("../pages/app.js");
/// Sign up's bot check, solved in a Web Worker (#202).
const CAPTCHA: &str = include_str!("../pages/captcha.js");
const STYLE: &str = include_str!("../pages/app.css");
const LOGO: &[u8] = include_bytes!("../pages/logo.jpeg");

/// Only what IAM serves itself, and never in a frame.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/", get(page))
        .route("/login", get(page))
        .route("/signup", get(page))
        .route("/reset", get(page))
        .route("/access", get(page))
        .route("/membership", get(page))
        .route("/passkey", get(page))
        .route("/delete", get(page))
        .route("/home", get(home))
        .route("/back", get(back))
        .route("/app.js", get(script))
        .route("/captcha.js", get(captcha))
        .route("/app.css", get(style))
        .route("/logo.jpeg", get(logo))
}

/// Where our own pages say how to run the software yourself.
const SOFTWARE: &str = "https://clusterlean.com/uzcode/";

/// The page, its links to the console going to the one at `site`, and so does
/// the one about the software, unless that's ours: an owner's people stay with
/// them. `site` is a plain address ([`endpoints`] takes no other), so nothing
/// in it needs escaping.
fn page_for(site: &str) -> String {
    let name = site.split_once("://").map_or(site, |(_, name)| name);
    let software = match site {
        endpoints::SITE => SOFTWARE.to_string(),
        theirs => format!("{theirs}/"),
    };
    PAGE.replace("{{site}}", site)
        .replace("{{software}}", &software)
        .replace("{{site_name}}", name)
}

async fn page(State(app): State<Arc<App>>) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        page_for(&app.settings.site_url),
    )
}

/// The brand's own site.
async fn home(State(app): State<Arc<App>>) -> Response {
    Redirect::to(&format!("{}/", app.settings.home_url)).into_response()
}

#[derive(Deserialize, Default)]
struct BackIn {
    to: Option<String>,
}

/// On to `to` when it's on a site IAM knows (a client's, or the brand's),
/// else to the account here.
async fn back(State(app): State<Arc<App>>, Query(q): Query<BackIn>) -> Response {
    let to =
        q.to.as_deref()
            .and_then(|to| oidc::back_to(&app.settings, to))
            .unwrap_or_else(|| "/".to_string());
    Redirect::to(&to).into_response()
}

async fn script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        SCRIPT,
    )
}

async fn captcha() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        CAPTCHA,
    )
}

async fn style() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        STYLE,
    )
}

async fn logo() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/jpeg"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        LOGO,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `page` links to outside IAM.
    fn outside(page: &str) -> Vec<&str> {
        page.split("href=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .filter(|to| to.contains("://"))
            .collect()
    }

    #[test]
    fn the_pages_link_to_the_owners_console() {
        let ours = page_for(endpoints::SITE);
        let links = outside(&ours);
        for to in [
            "https://uzcode.ai/privacy",
            "https://uzcode.ai/hosts",
            "https://clusterlean.com/uzcode/",
        ] {
            assert!(links.contains(&to), "{to}: {links:?}");
        }
        assert!(ours.contains(">uzcode.ai</a>") && ours.contains("On uzcode.ai, your"));

        let theirs = page_for("https://uz.acme.example");
        let links = outside(&theirs);
        for to in [
            "https://uz.acme.example/privacy",
            "https://uz.acme.example/hosts",
            "https://uz.acme.example/",
        ] {
            assert!(links.contains(&to), "{to}: {links:?}");
        }
        assert!(theirs.contains(">uz.acme.example</a>"));
        // Whatever else the page comes to say, it sends nobody to us.
        let ours_in = |to: &&&str| to.contains("uzcode.ai") || to.contains("clusterlean.");
        assert_eq!(links.iter().find(ours_in), None);
        assert!(!theirs.contains("uzcode.ai"));
        for page in [&ours, &theirs] {
            assert!(!page.contains("{{"), "nothing is left to fill in");
        }
    }
}
