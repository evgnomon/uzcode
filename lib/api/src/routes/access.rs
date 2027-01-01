// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What each route needs (ADR-0003): a permission from lib/iam, or a place
//! on one of two short lists. Routes are added through [`Api`], which takes
//! the permission along with the handler, checks it before the handler
//! runs, and won't add a route that names none unless it's listed:
//!
//! - [`PUBLIC`]: anyone, logged in or not: the health check, the version,
//!   the install script, signing up and logging in, OpenID Connect's discovery, keys,
//!   token and userinfo, the routes a host calls with its own secret (register, heartbeat, the relay socket), so a customer's
//!   hosts keep running whatever their owner holds; and the ones that take
//!   a signed ticket for one thing, whose permission was checked when the
//!   ticket was made.
//! - [`SIGNED_IN`]: any account, with no grant at all: seeing it, picking a
//!   username and logging out (paying is IAM's). A new account can do these and
//!   nothing else.
//!
//! A missing permission is a 403 that names it
//! ([`AppError::missing`](crate::error::AppError::missing)).
//!
//! And which environment a call is about (ADR-0008). A route that takes a
//! permission is over an environment's things, so [`Api`] adds it twice: at
//! `/environments/{environment}` and its path, for the environment named
//! there by id or by name, and at its path alone, the old address, for the
//! caller's first environment, until no client uses those. The ones that have
//! no environment are on a short list, [`WITHOUT_ENVIRONMENT`]; any other
//! route gets one without asking for it, so none is forgotten.
//!
//! The environment is checked before the permission, and both before the
//! handler, which finds the environment in its [`Client`]:
//!
//! - one that isn't there, or that the caller has no grant in, is a 404, the
//!   same for both;
//! - an API key is for one environment, and a 403 in any other.
//!
//! A host calling with its own secret names none: it's in the one it was
//! enrolled in.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::handler::Handler;
use axum::http::{HeaderMap, Method};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, MethodRouter, on};
use axum::{RequestExt, Router};

use crate::App;
use crate::environment::EnvironmentId;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, EnvironmentNamed, credential, iam_token};

/// What a route needs from its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Nothing: only for what's on [`PUBLIC`].
    Public,
    /// An account, with no permission: only for what's on [`SIGNED_IN`].
    /// The handler asks for the account itself.
    SignedIn,
    /// The caller's permission, as lib/iam names it.
    Permission(&'static str),
    /// The permission when a user calls; a host calling with its own secret
    /// (and no user credential) needs none, and its handler checks the
    /// secret.
    PermissionOrHost(&'static str),
}

impl Need {
    /// The permission it names, if any.
    pub fn permission(self) -> Option<&'static str> {
        match self {
            Need::Permission(p) | Need::PermissionOrHost(p) => Some(p),
            Need::Public | Need::SignedIn => None,
        }
    }
}

impl From<&'static str> for Need {
    fn from(permission: &'static str) -> Self {
        Need::Permission(permission)
    }
}

/// The routes anyone may call, as `(method, path)`.
pub const PUBLIC: &[(&str, &str)] = &[
    ("GET", "/"),
    ("GET", "/health"),
    ("GET", "/version"),
    ("GET", "/hosts/install"),
    // Logging in at IAM, and back.
    ("GET", "/auth/login"),
    ("GET", "/auth/callback"),
    // Off to the membership page at IAM, and back.
    ("GET", "/auth/membership"),
    // Off to the account at IAM: its data, and deleting it.
    ("GET", "/auth/account"),
    // The API's issuer: what a client checks its tokens with.
    ("GET", "/.well-known/openid-configuration"),
    ("GET", "/oauth/jwks"),
    // The public halves of an owner's admin passkeys, for `uz` (#152).
    ("GET", "/admin-passkeys"),
    // A host, with its enrollment token or its own secret.
    ("POST", "/hosts/register"),
    ("POST", "/hosts/heartbeat"),
    ("GET", "/hosts/connect"),
    // A signed ticket, good for one thing, made by a route that checked.
    ("GET", "/workspaces/shell"),
    ("POST", "/workspaces/act"),
    ("POST", "/hosts/signer"),
];

/// The routes any account may call, with no permission, as `(method, path)`.
pub const SIGNED_IN: &[(&str, &str)] = &[
    ("GET", "/account"),
    ("GET", "/auth/me"),
    ("POST", "/auth/logout"),
    // The environments they have a grant in.
    ("GET", "/environments"),
];

/// What takes a permission and is over no environment's things, each path
/// with everything under it.
pub const WITHOUT_ENVIRONMENT: &[&str] = &[
    // A person's own: the passkeys they'd confirm an admin shell with.
    "/account",
    // There's one board for the whole deployment until each environment has
    // its own (WP-102).
    "/work",
    // Staff's, which the edge keeps off the internet by this address
    // (ADR-0001's `staff` zone, `API_STAFF_PATHS` in lib/uz). It goes off
    // this list once the edge hides the one under an environment as well:
    // [`check`] refuses a staff route that isn't on it.
    "/servers/sync",
];

/// What stands in front of a route's path to name its environment.
const NAMED: &str = "/environments/{environment}";

/// Which environment a route is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// None: it's on one of the lists.
    Nowhere,
    /// The caller's first: an old address, which names none.
    First,
    /// The one its path names.
    Named,
}

fn without_environment(path: &str) -> bool {
    WITHOUT_ENVIRONMENT.iter().any(|listed| {
        path.strip_prefix(listed)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// A route, what it needs and which environment it's about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub method: Method,
    pub path: String,
    pub need: Need,
    pub place: Place,
}

/// The API's routes, each with what it needs.
#[derive(Default)]
pub struct Api {
    routes: Vec<(Route, MethodRouter<Arc<App>>)>,
}

impl Api {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get<H, T>(self, path: &'static str, need: impl Into<Need>, handler: H) -> Self
    where
        H: Handler<T, Arc<App>>,
        T: 'static,
    {
        self.add(Method::GET, path, need.into(), handler)
    }

    pub fn post<H, T>(self, path: &'static str, need: impl Into<Need>, handler: H) -> Self
    where
        H: Handler<T, Arc<App>>,
        T: 'static,
    {
        self.add(Method::POST, path, need.into(), handler)
    }

    pub fn put<H, T>(self, path: &'static str, need: impl Into<Need>, handler: H) -> Self
    where
        H: Handler<T, Arc<App>>,
        T: 'static,
    {
        self.add(Method::PUT, path, need.into(), handler)
    }

    pub fn patch<H, T>(self, path: &'static str, need: impl Into<Need>, handler: H) -> Self
    where
        H: Handler<T, Arc<App>>,
        T: 'static,
    {
        self.add(Method::PATCH, path, need.into(), handler)
    }

    pub fn delete<H, T>(self, path: &'static str, need: impl Into<Need>, handler: H) -> Self
    where
        H: Handler<T, Arc<App>>,
        T: 'static,
    {
        self.add(Method::DELETE, path, need.into(), handler)
    }

    /// Add `handler` at `method path`, to be put behind the check for
    /// `need`, and under an environment's address too when it's over an
    /// environment's things. There it takes a user with the permission, also
    /// where a host may call the old address: a host names no environment.
    ///
    /// # Panics
    ///
    /// When the route names no permission and isn't on the list for what it
    /// needs, or names a permission lib/iam doesn't know.
    fn add<H, T>(mut self, method: Method, path: &'static str, need: Need, handler: H) -> Self
    where
        H: Handler<T, Arc<App>>,
        T: 'static,
    {
        if let Err(why) = check(&method, path, need) {
            panic!("{why}");
        }
        let filter = MethodFilter::try_from(method.clone()).expect("a method axum routes");
        let endpoint = on(filter, handler);
        let mut place = Place::Nowhere;
        if let Some(permission) = need.permission()
            && !without_environment(path)
        {
            place = Place::First;
            let named = Route {
                method: method.clone(),
                path: format!("{NAMED}{path}"),
                need: Need::Permission(permission),
                place: Place::Named,
            };
            self.routes.push((named, endpoint.clone()));
        }
        let route = Route {
            method,
            path: path.to_string(),
            need,
            place,
        };
        self.routes.push((route, endpoint));
        self
    }

    /// Every route, with what it needs.
    #[cfg(test)]
    pub fn routes(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter().map(|(route, _)| route)
    }

    /// The router, each route behind the check for what it needs.
    pub fn into_router(self, app: &Arc<App>) -> Router<Arc<App>> {
        self.routes
            .into_iter()
            .fold(Router::new(), |router, (route, mut endpoint)| {
                if route.need.permission().is_some() {
                    endpoint = endpoint.route_layer(middleware::from_fn_with_state(
                        (app.clone(), route.need, route.place),
                        guard,
                    ));
                }
                router.route(&route.path, endpoint)
            })
    }
}

/// Why a route may not be added as it is.
pub fn check(method: &Method, path: &str, need: Need) -> Result<(), String> {
    let listed = |list: &[(&str, &str)]| list.contains(&(method.as_str(), path));
    match need {
        Need::Public if !listed(PUBLIC) => Err(format!(
            "{method} {path} names no permission and isn't on the public list (routes::access::PUBLIC)"
        )),
        Need::SignedIn if !listed(SIGNED_IN) => Err(format!(
            "{method} {path} names no permission and isn't on the list of what any account may do (routes::access::SIGNED_IN)"
        )),
        Need::Permission(p) | Need::PermissionOrHost(p) if iam::permission(p).is_none() => Err(
            format!("{method} {path} needs {p}, which lib/iam doesn't know"),
        ),
        Need::Permission(p) | Need::PermissionOrHost(p)
            if iam::staff_only(p) && !without_environment(path) =>
        {
            Err(format!(
                "{method} {path} is for staff, and the edge doesn't hide its address under an \
                 environment: put it on routes::access::WITHOUT_ENVIRONMENT"
            ))
        }
        _ => Ok(()),
    }
}

/// The check in front of a route that names a permission: the caller, who
/// has to have a grant in its environment and hold the permission. The
/// caller goes on to the handler in the request's extensions, so it isn't
/// looked up twice.
///
/// A call to a route of ADR-0001's `staff` zone ([`iam::staff_only`], #185)
/// goes in the audit log too, let through or not: who, what, from where
/// (as the edge saw it) and how it went. The edge serves those routes only
/// to the mesh; this is the record of what came through.
async fn guard(
    State((app, need, place)): State<(Arc<App>, Need, Place)>,
    mut request: Request,
    next: Next,
) -> Response {
    let staff = need
        .permission()
        .filter(|p| iam::staff_only(p))
        .map(|permission| Audit::of(permission, &request));
    let mut who = None;
    let named = match place {
        Place::Named => match request.extract_parts::<EnvironmentNamed>().await {
            Ok(EnvironmentNamed(named)) => Some(named),
            Err(err) => return err.into_response(),
        },
        Place::Nowhere | Place::First => None,
    };
    let response = match caller(&app, need, place, named.as_deref(), request.headers()).await {
        Ok(Some(client)) => {
            who = Some(Audit::who(&client));
            request.extensions_mut().insert(client);
            next.run(request).await
        }
        Ok(None) => next.run(request).await,
        Err(err) => err.into_response(),
    };
    if let Some(audit) = staff {
        if who.is_none() {
            // Refused: still say whose credential it was, if any.
            who = Client::of(&app, &audit.headers)
                .await
                .ok()
                .map(|c| Audit::who(&c));
        }
        audit.write(who.as_deref(), response.status().as_u16());
    }
    response
}

/// A staff call, for the audit log.
struct Audit {
    permission: &'static str,
    method: Method,
    path: String,
    headers: HeaderMap,
}

impl Audit {
    fn of(permission: &'static str, request: &Request) -> Audit {
        Audit {
            permission,
            method: request.method().clone(),
            path: request.uri().path().to_string(),
            headers: request.headers().clone(),
        }
    }

    /// Who a caller is: the account's email and id, and the key's label.
    fn who(client: &Client) -> String {
        let key = &client.0;
        format!(
            "{} ({}, key {:?})",
            key.email.as_deref().unwrap_or("-"),
            key.user_id,
            key.label
        )
    }

    fn write(&self, who: Option<&str>, status: u16) {
        let from = iam::forwarded_for(
            self.headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok()),
        )
        .unwrap_or("-");
        tracing::info!(
            target: iam::AUDIT,
            who = who.unwrap_or("-"),
            permission = self.permission,
            method = %self.method,
            path = self.path,
            status,
            from,
            "staff call"
        );
    }
}

/// The caller of a request to a route needing `need`, about the environment
/// `named` or the one at `place`, once it's checked; `None` for a host
/// calling with its own secret where that's enough.
async fn caller(
    app: &App,
    need: Need,
    place: Place,
    named: Option<&str>,
    headers: &HeaderMap,
) -> AppResult<Option<Client>> {
    let Some(permission) = need.permission() else {
        return Ok(None);
    };
    if matches!(need, Need::PermissionOrHost(_))
        && credential(headers).is_none()
        && iam_token(headers).is_none()
    {
        return Ok(None);
    }
    let mut client = Client::of(app, headers).await?;
    if place != Place::Nowhere {
        client.0.environment = environment(app, &client, named).await?;
    }
    client.require(permission)?;
    Ok(Some(client))
}

/// The environment `client`'s call is about, the one `named` or else their
/// first, if they may be in it with what they called with.
async fn environment(
    app: &App,
    Client(client, _): &Client,
    named: Option<&str>,
) -> AppResult<EnvironmentId> {
    let environment = match named {
        Some(named) => app
            .store
            .environment_named(&client.user_id, named)
            .await?
            .ok_or_else(AppError::no_environment)?,
        None => EnvironmentId::first_of(&client.user_id),
    };
    // Said only to someone with a grant here: to anyone else it's a 404,
    // whatever they call with.
    if client.only_in.is_some_and(|only| only != environment) {
        return Err(AppError::other_environment());
    }
    Ok(environment)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};

    use super::*;
    use crate::environment::EnvironmentId;
    use crate::routes::api;
    use crate::store::NewServer;
    use crate::testing::{self, Answer};

    const NOTHING: &str = "00000000-0000-0000-0000-000000000000";

    /// A route's path about `environment`, with each other parameter filled
    /// in with something that names nothing.
    fn filled(path: &str, environment: &str) -> String {
        path.split('/')
            .map(|part| match part {
                "{environment}" => environment,
                part if part.starts_with('{') => NOTHING,
                part => part,
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    async fn call(
        app: &Arc<App>,
        method: &Method,
        path: &str,
        key: Option<&str>,
        body: Option<Value>,
    ) -> Answer {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(key) = key {
            request = request.header("x-api-key", key);
        }
        let body = match body {
            Some(json) => {
                request = request.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        testing::request_app(app, request.body(body).unwrap()).await
    }

    #[test]
    fn every_route_names_a_permission_or_is_listed() {
        let api = api();
        let routes: Vec<&Route> = api.routes().collect();
        for route in &routes {
            let path = route.path.strip_prefix(NAMED).unwrap_or(&route.path);
            if let Err(why) = check(&route.method, path, route.need) {
                panic!("{why}");
            }
        }
        // The lists name only routes there are, so they stay short.
        for (list, need) in [(PUBLIC, Need::Public), (SIGNED_IN, Need::SignedIn)] {
            for (method, path) in list {
                assert!(
                    routes
                        .iter()
                        .any(|r| r.method.as_str() == *method && r.path == *path && r.need == need),
                    "{method} {path} is listed as {need:?}, but no such route is"
                );
            }
        }
        let need = |method: &str, path: &str| {
            routes
                .iter()
                .find(|r| r.method.as_str() == method && r.path == path)
                .unwrap_or_else(|| panic!("no {method} {path}"))
                .need
        };
        assert_eq!(need("POST", "/servers/sync"), "catalog.sync".into());
        assert_eq!(need("POST", "/servers"), "servers.create".into());
        assert_eq!(need("DELETE", "/hosts/{host_id}"), "hosts.delete".into());
        assert_eq!(
            need("POST", "/hosts/enrollments"),
            Need::PermissionOrHost("hosts.enroll")
        );
        assert_eq!(need("POST", "/hosts/heartbeat"), Need::Public);
        assert_eq!(need("GET", "/account"), Need::SignedIn);
    }

    /// Everything that takes a permission has an address that names its
    /// environment, but for what's listed, and the list names only routes
    /// there are.
    #[test]
    fn every_route_names_an_environment_or_is_listed() {
        let api = api();
        let routes: Vec<&Route> = api.routes().collect();
        for route in &routes {
            let what = format!("{} {}", route.method, route.path);
            let named = routes
                .iter()
                .find(|r| r.method == route.method && r.path == format!("{NAMED}{}", route.path));
            match route.place {
                Place::Named => assert!(route.path.starts_with(NAMED), "{what}"),
                Place::First => {
                    let named = named.unwrap_or_else(|| panic!("{what} names no environment"));
                    assert_eq!(named.place, Place::Named, "{what}");
                    let permission = route.need.permission().unwrap();
                    assert_eq!(named.need, Need::Permission(permission), "{what}");
                }
                Place::Nowhere => {
                    assert!(named.is_none(), "{what}");
                    let listed = without_environment(&route.path);
                    assert!(listed || route.need.permission().is_none(), "{what}");
                }
            }
        }
        for listed in WITHOUT_ENVIRONMENT {
            assert!(
                routes
                    .iter()
                    .any(|r| r.need.permission().is_some() && r.path.starts_with(listed)),
                "{listed} is listed, but no such route is"
            );
        }
        // `/work` isn't the start of every word.
        assert!(!without_environment("/workspaces"));
        assert!(without_environment("/work/{key}"));
    }

    #[test]
    #[should_panic(expected = "the edge doesn't hide its address")]
    fn a_staff_route_gets_no_address_the_edge_doesnt_hide() {
        let _ = Api::new().post("/catalog", "catalog.sync", || async {});
    }

    #[test]
    #[should_panic(expected = "isn't on the public list")]
    fn a_route_naming_no_permission_wont_build() {
        let _ = Api::new().get("/secret", Need::Public, || async {});
    }

    #[test]
    #[should_panic(expected = "isn't on the list of what any account may do")]
    fn a_route_for_any_account_has_to_be_listed() {
        let _ = Api::new().get("/hosts", Need::SignedIn, || async {});
    }

    #[test]
    #[should_panic(expected = "which lib/iam doesn't know")]
    fn a_route_naming_an_unknown_permission_wont_build() {
        let _ = Api::new().get("/hosts", "hosts.everything", || async {});
    }

    /// A new account gets 403 on every route but its account and the
    /// public ones, naming what's missing; a member gets past every check
    /// but the catalog's, and staff past all of them, the catalog's only
    /// with a session whose login had a passkey touched (#186).
    #[tokio::test]
    async fn a_new_account_gets_403_but_on_its_account() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let store = &app.store;
        let new = testing::user(store, "new@example.com").await;
        let news = new.to_string();
        let new = testing::session(store, &new).await;
        let member = testing::member(store, "member@example.com").await;
        let members = member.to_string();
        let member = testing::session(store, &member).await;
        let staff = testing::user(store, "staff@example.com").await;
        let staffs = staff.to_string();
        let pool = store.pool_for_user(&staff).await.unwrap();
        iam::join_group(&pool, &staff, "staff", "test")
            .await
            .unwrap();
        let untouched = testing::session(store, &staff).await;
        let staff = testing::touched_session(store, &staff).await;

        let mut checked = 0;
        for route in api().routes() {
            let Some(permission) = route.need.permission() else {
                continue;
            };
            let method = &route.method;
            // Each in their own environment, where the path names one.
            let path = |environment: &str| filled(&route.path, environment);
            let what = format!("{method} {}", route.path);

            let nobody = call(app, method, &path(&news), None, None).await;
            assert_eq!(nobody.status, StatusCode::UNAUTHORIZED, "{what}");

            let answer = call(app, method, &path(&news), Some(&new), None).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{what}");
            assert_eq!(answer.body["missing"], permission, "{what}");
            let detail = answer.body["detail"].as_str().unwrap();
            assert!(detail.contains(permission), "{what}: {detail}");

            // Work packages take a work role (ADR-0005), which neither a
            // membership nor staff carry; routes::work checks who gets in.
            let work = permission.starts_with("work.");
            let answer = call(app, method, &path(&members), Some(&member), None).await;
            if permission == "catalog.sync" || work {
                assert_eq!(answer.status, StatusCode::FORBIDDEN, "{what}");
                assert_eq!(answer.body["missing"], permission);
            } else {
                assert_ne!(
                    answer.status,
                    StatusCode::FORBIDDEN,
                    "{what}: {}",
                    answer.body
                );
            }
            let answer = call(app, method, &path(&staffs), Some(&untouched), None).await;
            if permission == "catalog.sync" {
                assert_eq!(answer.status, StatusCode::FORBIDDEN, "{what}");
                assert_eq!(answer.body["missing"], "catalog.sync");
                assert_eq!(answer.body["passkey"], true, "{}", answer.body);
            }
            let answer = call(app, method, &path(&staffs), Some(&staff), None).await;
            if work {
                assert_eq!(answer.status, StatusCode::FORBIDDEN, "{what}");
                assert_eq!(answer.body["missing"], permission);
            } else {
                assert_ne!(
                    answer.status,
                    StatusCode::FORBIDDEN,
                    "{what}: {}",
                    answer.body
                );
            }
            checked += 1;
        }
        assert!(checked > 20, "only {checked} routes name a permission");

        for path in ["/account", "/auth/me"] {
            let answer = call(app, &Method::GET, path, Some(&new), None).await;
            assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
        }
    }

    /// Every address that names an environment is a 404 without a grant
    /// there, the same one as for an environment that isn't there, whatever
    /// the caller holds elsewhere and whatever they call with.
    #[tokio::test]
    async fn an_environment_isnt_there_without_a_grant() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let store = &app.store;
        let ada = uuid::Uuid::new_v4();
        store
            .mirror(&ada, Some("ada@example.com"), Some("ada"))
            .await
            .unwrap();
        testing::grant(store, &ada, "member").await;
        let adas = EnvironmentId::first_of(&ada);

        // Others: a member; one whose grant there ended; staff who just
        // touched their passkey; and keys and tokens of theirs.
        let bob = testing::member(store, "bob@example.com").await;
        let late = testing::member(store, "late@example.com").await;
        let ended = chrono::Utc::now() - chrono::Duration::minutes(1);
        testing::let_in(store, &late, &adas, "owner", Some(ended)).await;
        let staff = testing::member(store, "staff@example.com").await;
        let pool = store.pool_for_user(&staff).await.unwrap();
        iam::join_group(&pool, &staff, "staff", "test")
            .await
            .unwrap();
        let everything: Vec<&str> = api()
            .routes()
            .filter(|r| r.place == Place::Named)
            .filter_map(|r| r.need.permission())
            .collect();
        let others = [
            ("bob", testing::session(store, &bob).await),
            ("bob's key", testing::key(store, &bob, &everything).await),
            ("late", testing::session(store, &late).await),
            ("staff", testing::touched_session(store, &staff).await),
        ];

        let mut checked = 0;
        for route in api().routes().filter(|r| r.place == Place::Named) {
            let what = format!("{} {}", route.method, route.path);
            for (who, key) in &others {
                let missing = filled(&route.path, NOTHING);
                let missing = call(app, &route.method, &missing, Some(key), None).await;
                assert_eq!(missing.status, StatusCode::NOT_FOUND, "{what} by {who}");
                let no = AppError::no_environment().detail;
                assert_eq!(missing.body["detail"], no, "{what} by {who}");
                for named in [ada.to_string(), "ada".into(), "nobody".into()] {
                    let path = filled(&route.path, &named);
                    let refused = call(app, &route.method, &path, Some(key), None).await;
                    let what = format!("{what} in {named} by {who}");
                    assert_eq!(refused.status, missing.status, "{what}");
                    assert_eq!(refused.body, missing.body, "{what}");
                    assert_eq!(refused.headers, missing.headers, "{what}");
                }
            }
            checked += 1;
        }
        assert!(checked > 20, "only {checked} routes name an environment");

        // Ada herself is in it, by id and by name.
        let session = testing::session(store, &ada).await;
        for named in [ada.to_string(), "ada".into()] {
            let path = format!("/environments/{named}/hosts");
            let hers = call(app, &Method::GET, &path, Some(&session), None).await;
            assert_eq!(hers.status, StatusCode::OK, "{named}: {}", hers.body);
        }
        // A token of IAM's goes where its user has a grant, too.
        let token = testing::access_token(&bob, "uzcode-console", &["hosts.list"]);
        for (environment, status) in [(ada, StatusCode::NOT_FOUND), (bob, StatusCode::OK)] {
            let request = Request::get(format!("/environments/{environment}/hosts"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            assert_eq!(testing::request_app(app, request).await.status, status);
        }
    }

    /// Every address that names an environment answers as the old one does,
    /// in the caller's own.
    #[tokio::test]
    async fn the_old_addresses_are_your_first_environment() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let ada = testing::member(&app.store, "ada@example.com").await;
        let key = testing::session(&app.store, &ada).await;
        for route in api().routes().filter(|r| r.place == Place::First) {
            // Each makes something new.
            if route.path == "/hosts/enrollments" {
                continue;
            }
            let what = format!("{} {}", route.method, route.path);
            let old = filled(&route.path, "");
            let named = filled(&format!("{NAMED}{}", route.path), &ada.to_string());
            let old = call(app, &route.method, &old, Some(&key), None).await;
            let named = call(app, &route.method, &named, Some(&key), None).await;
            assert_ne!(old.status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
            assert_eq!(named.status, old.status, "{what}: {}", named.body);
            assert_eq!(named.body, old.body, "{what}");
        }
    }

    /// With a grant in someone's environment, a call about it works on what's
    /// in there, and a call about one's own doesn't. A key is for the one it
    /// was made in.
    #[tokio::test]
    async fn a_key_works_in_its_own_environment_alone() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let store = &app.store;
        let ada = testing::member(store, "ada@example.com").await;
        let bob = testing::member(store, "bob@example.com").await;
        testing::let_in(store, &bob, &EnvironmentId::first_of(&ada), "admin", None).await;
        let session = testing::session(store, &bob).await;
        let (at_adas, at_bobs) = (
            format!("/environments/{ada}"),
            format!("/environments/{bob}"),
        );

        let mut keys = Vec::new();
        for at in [&at_adas, &at_bobs] {
            let asked = json!({"label": "k", "permissions":
                ["hosts.list", "hosts.enroll", "hosts.delete", "api_keys.manage"]});
            let path = format!("{at}/auth/api-keys");
            let made = call(app, &Method::POST, &path, Some(&session), Some(asked)).await;
            assert_eq!(made.status, StatusCode::OK, "{}", made.body);
            assert_eq!(made.body["environment"], at["/environments/".len()..]);
            let id = made.body["id"].as_str().unwrap().to_string();
            keys.push((made.body["api_key"].as_str().unwrap().to_string(), id));
        }
        let [(adas, adas_id), (bobs, bobs_id)] = &keys[..] else {
            unreachable!()
        };

        // Each in its own, and a 403 in the other, which bob may be in.
        for route in api().routes().filter(|r| r.place == Place::Named) {
            let what = format!("{} {}", route.method, route.path);
            for (key, elsewhere) in [(adas, bob), (bobs, ada)] {
                let path = filled(&route.path, &elsewhere.to_string());
                let refused = call(app, &route.method, &path, Some(key), None).await;
                assert_eq!(refused.status, StatusCode::FORBIDDEN, "{what}");
                let why = AppError::other_environment().detail;
                assert_eq!(refused.body, json!({"detail": why}), "{what}");
            }
        }
        // The old addresses are bob's first environment, so not for a key of
        // ada's.
        let old = call(app, &Method::GET, "/hosts", Some(adas), None).await;
        assert_eq!(old.status, StatusCode::FORBIDDEN, "{}", old.body);
        let old = call(app, &Method::GET, "/hosts", Some(bobs), None).await;
        assert_eq!(old.status, StatusCode::OK, "{}", old.body);

        // A host enrolled with ada's key is in ada's.
        let path = format!("{at_adas}/hosts/enrollments");
        let enrolled = call(app, &Method::POST, &path, Some(adas), None).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        let machine = json!({"token": enrolled.body["token"], "name": "h", "machine_id": "m"});
        let host = call(app, &Method::POST, "/hosts/register", None, Some(machine)).await;
        assert_eq!(host.status, StatusCode::OK, "{}", host.body);
        let host_id = host.body["id"].as_str().unwrap();
        for (at, total) in [(&at_adas, 1), (&at_bobs, 0)] {
            let path = format!("{at}/hosts");
            let listed = call(app, &Method::GET, &path, Some(&session), None).await;
            assert_eq!(listed.body["total"], total, "{at}");
            let path = format!("{at}/auth/api-keys");
            let listed = call(app, &Method::GET, &path, Some(&session), None).await;
            let listed = listed.body["api_keys"].as_array().unwrap();
            assert_eq!(listed.len(), 1, "{at}");
        }
        // Its secret names no environment, not even its own.
        let secret = host.body["secret"].as_str().unwrap();
        for (path, status) in [
            (path, StatusCode::UNAUTHORIZED),
            ("/hosts/enrollments".into(), StatusCode::OK),
        ] {
            let request = Request::post(&path)
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap();
            let answer = testing::request_app(app, request).await;
            assert_eq!(answer.status, status, "{path}: {}", answer.body);
        }

        // Nor does naming the one bob is in reach what's in the other.
        let delete = async |at: &str, what: &str| {
            let path = format!("{at}/{what}");
            let answer = call(app, &Method::DELETE, &path, Some(&session), None).await;
            answer.status
        };
        let host = format!("hosts/{host_id}");
        assert_eq!(delete(&at_bobs, &host).await, StatusCode::NOT_FOUND);
        assert_eq!(delete(&at_adas, &host).await, StatusCode::NO_CONTENT);
        let key = format!("auth/api-keys/{adas_id}");
        assert_eq!(delete(&at_bobs, &key).await, StatusCode::NOT_FOUND);
        assert_eq!(delete(&at_adas, &key).await, StatusCode::NO_CONTENT);
        let key = format!("auth/api-keys/{bobs_id}");
        assert_eq!(delete(&at_bobs, &key).await, StatusCode::NO_CONTENT);
    }

    /// Someone sees the environments they have a grant in now, and a key the
    /// one it's for.
    #[tokio::test]
    async fn you_see_the_environments_youre_in() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let store = &app.store;
        let (ada, bob) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        for (id, name) in [(&ada, "ada"), (&bob, "bob")] {
            store.mirror(id, None, Some(name)).await.unwrap();
        }
        let cy = testing::user(store, "cy@example.com").await;
        let hour = |n| Some(chrono::Utc::now() + chrono::Duration::hours(n));
        let adas = EnvironmentId::first_of(&ada);
        testing::let_in(store, &bob, &adas, "viewer", hour(1)).await;
        testing::let_in(store, &bob, &adas, "admin", None).await;
        let cys = EnvironmentId::first_of(&cy);
        testing::let_in(store, &bob, &cys, "admin", hour(-1)).await;

        let list = async |key: Option<&str>| {
            let answer = call(app, &Method::GET, "/environments", key, None).await;
            (answer.status, answer.body["environments"].clone())
        };
        let hers = json!({"id": ada, "name": "ada", "roles": ["owner"]});
        let in_adas = json!({"id": ada, "name": "ada", "roles": ["admin", "viewer"]});
        let his = json!({"id": bob, "name": "bob", "roles": ["owner"]});
        let nameless = json!({"id": cy, "name": null, "roles": ["owner"]});
        for (who, sees) in [
            (&ada, json!([hers])),
            (&bob, json!([in_adas, his])),
            (&cy, json!([nameless])),
        ] {
            let session = testing::session(store, who).await;
            assert_eq!(list(Some(&session)).await, (StatusCode::OK, sees));
        }
        let key = testing::key(store, &bob, &["hosts.list"]).await;
        assert_eq!(list(Some(&key)).await, (StatusCode::OK, json!([his])));
        assert_eq!(list(None).await.0, StatusCode::UNAUTHORIZED);
    }

    /// What a user makes is theirs: another user neither sees it nor
    /// deletes it.
    #[tokio::test]
    async fn owners_stay_the_rule() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let store = &app.store;
        struct Made {
            key: String,
            host: String,
            server: String,
        }
        let mut made = Vec::new();
        for (who, provider_id) in [("ada@example.com", "1"), ("bob@example.com", "2")] {
            let user = testing::member(store, who).await;
            let key = testing::session(store, &user).await;
            let enrolled = call(app, &Method::POST, "/hosts/enrollments", Some(&key), None).await;
            assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
            let registered = call(
                app,
                &Method::POST,
                "/hosts/register",
                None,
                Some(json!({"token": enrolled.body["token"], "name": who, "machine_id": who})),
            )
            .await;
            assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
            let server = NewServer {
                provider: "hetzner",
                provider_server_id: provider_id,
                r#type: "x1-fsn",
                name: who,
                status: "running",
                public_ip4: None,
                public_ip6: None,
            };
            let (row, _) = store
                .upsert_server_by_provider_id(&EnvironmentId::first_of(&user), server)
                .await
                .unwrap();
            let set = call(
                app,
                &Method::PUT,
                "/providers/hetzner/credentials",
                Some(&key),
                Some(json!({"credentials": {"apiKey": who}})),
            )
            .await;
            assert_eq!(set.status, StatusCode::OK, "{}", set.body);
            made.push(Made {
                key,
                host: registered.body["id"].as_str().unwrap().to_string(),
                server: row.id.to_string(),
            });
        }

        for (me, other) in [(&made[0], &made[1]), (&made[1], &made[0])] {
            let key = Some(me.key.as_str());
            let hosts = call(app, &Method::GET, "/hosts", key, None).await.body;
            let hosts: Vec<&Value> = hosts["hosts"].as_array().unwrap().iter().collect();
            assert_eq!(hosts.len(), 1);
            assert_eq!(hosts[0]["id"], me.host.as_str());
            let servers = call(app, &Method::GET, "/servers", key, None).await.body;
            let servers = servers["servers"].as_array().unwrap();
            assert!(
                servers.iter().all(|s| s["id"] != other.server.as_str()),
                "{servers:?}"
            );
            let theirs = format!("/servers/{}", other.server);
            assert_eq!(
                call(app, &Method::GET, &theirs, key, None).await.status,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                call(app, &Method::DELETE, &theirs, key, None).await.status,
                StatusCode::NOT_FOUND
            );
            let theirs = format!("/hosts/{}", other.host);
            assert_eq!(
                call(app, &Method::DELETE, &theirs, key, None).await.status,
                StatusCode::NOT_FOUND
            );
        }
        // Bob takes his credentials away; Ada's stay.
        let bob = Some(made[1].key.as_str());
        let gone = call(
            app,
            &Method::DELETE,
            "/providers/hetzner/credentials",
            bob,
            None,
        )
        .await;
        assert_eq!(gone.status, StatusCode::NO_CONTENT);
        let path = "/providers/hetzner/credentials";
        let ada = Some(made[0].key.as_str());
        assert_eq!(
            call(app, &Method::GET, path, ada, None).await.body["configured"],
            true
        );
        assert_eq!(
            call(app, &Method::GET, path, bob, None).await.body["configured"],
            false
        );
        // Everything of Ada's is still there.
        for (path, field) in [("/hosts", "hosts"), ("/servers", "servers")] {
            let listed = call(app, &Method::GET, path, ada, None).await.body;
            assert_eq!(
                listed[field].as_array().unwrap().len(),
                1,
                "{path}: {listed}"
            );
        }
    }
}
