// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Settings, read from `UZ_IAM_*` environment variables (and a `.env` file
//! in the working directory, which never overrides the environment).

use std::env;

use anyhow::{Context, Result, bail};
use endpoints::Endpoints;

#[derive(Debug, Clone)]
pub struct Settings {
    /// Where the HTTP server listens.
    pub bind: String,
    /// Where IAM is for the world, e.g. https://iam.clusterlean.com: the
    /// issuer of its tokens, and where its pages are.
    pub public_url: String,
    /// The domain the session cookie is set for; unset, it stays with
    /// IAM's own host.
    pub cookie_domain: Option<String>,
    /// The sites that log in with IAM, one file per client named by its
    /// id: `{"secret": "...", "redirect_uris": ["..."], "permission":
    /// "login.forgejo"}`. Read on each login, so a client added to the
    /// mounted secret works without a restart.
    pub oidc_clients_dir: String,
    /// Mail for the codes; without it they go to the log on an http://
    /// IAM, and can't go out at all on an https:// one.
    pub smtp: Option<Smtp>,
    /// The name the mail and the pages go by, e.g. `Clusterlean`.
    pub brand: String,
    /// The brand's own site, e.g. https://clusterlean.com: where the pages'
    /// logo goes (`/home`), and a place IAM may send a browser back to.
    pub home_url: String,
    /// The console people use with this IAM, e.g. https://uzcode.ai (that
    /// one unless set): where the pages send them for the privacy notice
    /// (`/privacy`, which goes on to the owner's own when the console has
    /// one) and for their hosts.
    pub site_url: String,
    pub database_url: String,
    /// What the token signing key is made from, and the keys the
    /// authenticator apps' secrets are encrypted and the recovery codes
    /// hashed with. Keep it stable: a new one makes every token out there
    /// worthless, and every app and recovery code too.
    pub secret_key: String,
    /// Paying for membership, on once all three Stripe settings are there.
    pub stripe: Option<Stripe>,
    /// Stripe's API; a fake one in the tests.
    pub stripe_api_base: String,
    /// How hard sign up's bot check is: the highest number a browser may
    /// have to try (`captcha::MAX_NUMBER` unless set).
    pub captcha_max_number: u64,
    /// The person a new IAM is for (`FIRST_OWNER`, an email): while nobody
    /// holds `owner`, their account is made owner as soon as it's there,
    /// through the audited `uz-iam iam` path (`first_owner.rs`, #205).
    pub first_owner: Option<String>,
    /// Whether every account has to have an authenticator app (#300). It
    /// does, unless `APP_REQUIRED=0`: then an account sets one up when it
    /// likes, and logs in as before until then.
    pub app_required: bool,
}

#[derive(Debug, Clone)]
pub struct Stripe {
    pub secret_key: String,
    /// The membership's monthly price.
    pub price_id: String,
    /// What the webhook endpoint signs its events with.
    pub webhook_secret: String,
}

#[derive(Debug, Clone)]
pub struct Smtp {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// The From: of the mail, e.g. `Clusterlean <no-reply@uzcode.ai>`.
    pub from: String,
}

const PREFIX: &str = "UZ_IAM_";
const DEV_SECRET: &str = "dev-insecure-secret-key-change-me";

fn var(name: &str) -> Option<String> {
    env::var(format!("{PREFIX}{name}"))
        .ok()
        .filter(|v| !v.trim().is_empty())
}

impl Settings {
    /// Cookies only travel over HTTPS once IAM is on it.
    pub fn secure_cookies(&self) -> bool {
        self.public_url.starts_with("https://")
    }

    /// The settings `migrate` and the commands need: the database.
    pub fn from_env() -> Result<Self> {
        let _ = dotenvy::from_filename(".env");
        let public_url = var("PUBLIC_URL")
            .unwrap_or_else(|| "http://localhost:8100".to_string())
            .trim()
            .trim_end_matches('/')
            .to_string();
        let brand = var("BRAND").unwrap_or_else(|| "Clusterlean".to_string());
        let smtp_user = var("SMTP_USER").unwrap_or_else(|| "no-reply@uzcode.ai".to_string());
        let smtp = var("SMTP_PASSWORD").map(|password| Smtp {
            host: var("SMTP_HOST").unwrap_or_else(|| "mail.clusterlean.net".to_string()),
            port: var("SMTP_PORT")
                .and_then(|p| p.trim().parse().ok())
                .unwrap_or(465),
            from: var("SMTP_FROM").unwrap_or_else(|| format!("{brand} <{smtp_user}>")),
            user: smtp_user,
            password,
        });
        Ok(Self {
            bind: var("BIND").unwrap_or_else(|| "127.0.0.1:8100".to_string()),
            cookie_domain: var("COOKIE_DOMAIN"),
            oidc_clients_dir: var("OIDC_CLIENTS_DIR")
                .unwrap_or_else(|| "/etc/uz-iam/oidc-clients".to_string()),
            smtp,
            brand,
            home_url: var("HOME_URL")
                .unwrap_or_else(|| "https://clusterlean.com".to_string())
                .trim()
                .trim_end_matches('/')
                .to_string(),
            site_url: site_url(var("SITE_URL"))?,
            database_url: var("DATABASE_URL")
                .unwrap_or_else(|| "postgres://iam:iam@localhost:5432/iam".to_string()),
            secret_key: var("SECRET_KEY").unwrap_or_else(|| DEV_SECRET.to_string()),
            stripe: match (
                var("STRIPE_SECRET_KEY"),
                var("STRIPE_PRICE_ID"),
                var("STRIPE_WEBHOOK_SECRET"),
            ) {
                (Some(secret_key), Some(price_id), Some(webhook_secret)) => Some(Stripe {
                    secret_key: secret_key.trim().to_string(),
                    price_id: price_id.trim().to_string(),
                    webhook_secret: webhook_secret.trim().to_string(),
                }),
                _ => None,
            },
            stripe_api_base: var("STRIPE_API_BASE")
                .unwrap_or_else(|| "https://api.stripe.com/v1".to_string())
                .trim_end_matches('/')
                .to_string(),
            captcha_max_number: var("CAPTCHA_MAX_NUMBER")
                .and_then(|n| n.trim().parse().ok())
                .unwrap_or(crate::server::captcha::MAX_NUMBER),
            first_owner: var("FIRST_OWNER").map(|e| e.trim().to_string()),
            app_required: app_required(var("APP_REQUIRED").as_deref()),
            public_url,
        })
    }

    /// What serving needs besides: a key of its own on a public IAM.
    pub fn check_serving(&self) -> Result<()> {
        if self.secure_cookies() && self.secret_key == DEV_SECRET {
            bail!("set {PREFIX}SECRET_KEY: {} is public", self.public_url);
        }
        Ok(())
    }
}

/// The console at `SITE_URL`, else uzcode's own.
fn site_url(set: Option<String>) -> Result<String> {
    let of = |flag: &str| set.clone().filter(|_| flag == "--uzcode-site");
    let endpoints = Endpoints::from(of).with_context(|| format!("reading {PREFIX}SITE_URL"))?;
    Ok(endpoints.site)
}

/// What `APP_REQUIRED` says: only a plain no makes the app optional, so a
/// typo doesn't.
fn app_required(set: Option<&str>) -> bool {
    !set.is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "0" | "false"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_console_is_uzcodes_own_unless_told_otherwise() {
        assert_eq!(site_url(None).unwrap(), "https://uzcode.ai");
        let own = site_url(Some(" https://uz.acme.example/ ".into()));
        assert_eq!(own.unwrap(), "https://uz.acme.example");
        for bad in ["javascript:alert(1)", "https://a.example/\"><script>"] {
            assert!(site_url(Some(bad.into())).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_app_is_mandatory_unless_told_otherwise() {
        for set in [None, Some(""), Some("1"), Some("true"), Some("flase")] {
            assert!(app_required(set), "{set:?}");
        }
        for set in ["0", "false", " False "] {
            assert!(!app_required(Some(set)), "{set:?}");
        }
    }
}
