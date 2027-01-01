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

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::handler::Handler;
use axum::http::{HeaderMap, Method};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, MethodRouter, on};

use crate::App;
use crate::error::AppResult;
use crate::extract::{Client, credential, iam_token};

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
];

/// A route and what it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub method: Method,
    pub path: &'static str,
    pub need: Need,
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
    /// `need`.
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
        self.routes
            .push((Route { method, path, need }, on(filter, handler)));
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
                        (app.clone(), route.need),
                        guard,
                    ));
                }
                router.route(route.path, endpoint)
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
        _ => Ok(()),
    }
}

/// The check in front of a route that names a permission: the caller, who
/// has to hold it. The caller goes on to the handler in the request's
/// extensions, so it isn't looked up twice.
///
/// A call to a route of ADR-0001's `staff` zone ([`iam::staff_only`], #185)
/// goes in the audit log too, let through or not: who, what, from where
/// (as the edge saw it) and how it went. The edge serves those routes only
/// to the mesh; this is the record of what came through.
async fn guard(
    State((app, need)): State<(Arc<App>, Need)>,
    mut request: Request,
    next: Next,
) -> Response {
    let staff = need
        .permission()
        .filter(|p| iam::staff_only(p))
        .map(|permission| Audit::of(permission, &request));
    let mut who = None;
    let response = match caller(&app, need, request.headers()).await {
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

/// The caller of a request to a route needing `need`, once it's checked;
/// `None` for a host calling with its own secret where that's enough.
async fn caller(app: &App, need: Need, headers: &HeaderMap) -> AppResult<Option<Client>> {
    let Some(permission) = need.permission() else {
        return Ok(None);
    };
    if matches!(need, Need::PermissionOrHost(_))
        && credential(headers).is_none()
        && iam_token(headers).is_none()
    {
        return Ok(None);
    }
    let client = Client::of(app, headers).await?;
    client.require(permission)?;
    Ok(Some(client))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};

    use super::*;
    use crate::routes::api;
    use crate::store::NewServer;
    use crate::testing::{self, Answer};

    /// A route's path with each parameter filled in with something that
    /// names nothing.
    fn filled(path: &str) -> String {
        path.split('/')
            .map(|part| {
                if part.starts_with('{') {
                    "00000000-0000-0000-0000-000000000000"
                } else {
                    part
                }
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
            if let Err(why) = check(&route.method, route.path, route.need) {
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
        let new = testing::session(store, &new).await;
        let member = testing::member(store, "member@example.com").await;
        let member = testing::session(store, &member).await;
        let staff = testing::user(store, "staff@example.com").await;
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
            let (method, path) = (&route.method, filled(route.path));
            let what = format!("{method} {}", route.path);

            let nobody = call(app, method, &path, None, None).await;
            assert_eq!(nobody.status, StatusCode::UNAUTHORIZED, "{what}");

            let answer = call(app, method, &path, Some(&new), None).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{what}");
            assert_eq!(answer.body["missing"], permission, "{what}");
            let detail = answer.body["detail"].as_str().unwrap();
            assert!(detail.contains(permission), "{what}: {detail}");

            // Work packages take a work role (ADR-0005), which neither a
            // membership nor staff carry; routes::work checks who gets in.
            let work = permission.starts_with("work.");
            let answer = call(app, method, &path, Some(&member), None).await;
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
            let answer = call(app, method, &path, Some(&untouched), None).await;
            if permission == "catalog.sync" {
                assert_eq!(answer.status, StatusCode::FORBIDDEN, "{what}");
                assert_eq!(answer.body["missing"], "catalog.sync");
                assert_eq!(answer.body["passkey"], true, "{}", answer.body);
            }
            let answer = call(app, method, &path, Some(&staff), None).await;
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
            let partition = store.db().partition_for_user(&user).await.unwrap();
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
                .upsert_server_by_provider_id(&partition, &user, server)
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
