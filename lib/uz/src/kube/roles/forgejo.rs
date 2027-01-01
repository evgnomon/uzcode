// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `forgejo`: your own Git forge on the cluster, through the official chart
//! (`oci://code.forgejo.org/forgejo-helm/forgejo`).
//!
//! Everything Forgejo keeps (repositories, its SQLite database, LFS,
//! packages, avatars) lives on one Hetzner Cloud Volume from
//! [`hcloud_csi`](super::hcloud_csi), in the `hcloud-volumes` class, so the
//! pod can move to any Hetzner worker in the primary location and keep its
//! data. It runs on worker nodes only, never on a control plane. The volume
//! survives `helm uninstall`; only deleting the claim
//! deletes it.
//!
//! The web UI is on `https://<forgejo_host>` through the edge
//! ([`envoy_gateway`](super::envoy_gateway)), with a Let's Encrypt
//! certificate from its `letsencrypt` ClusterIssuer. The Envoys reach it
//! through its gate only, by their certificate ([`mesh`](super::mesh), #10).
//! With `forgejo_dns_target` the role
//! keeps the name a CNAME to it on Cloudflare, with `cf`; otherwise point it
//! at the workers yourself (`lib/infra/dns.sh <forgejo_host>`).
//!
//! Variables (`-e` or the user config):
//!
//! * `forgejo_host`: the name Forgejo answers on, e.g. `git.example.com`.
//!   Without it the role does nothing.
//! * `forgejo_old_hosts`: names Forgejo answered on before, kept while
//!   people move over, e.g. `[git.example.org]`. Each sends every request
//!   to the same path on `forgejo_host` with a 301, which browsers and git
//!   over HTTPS both follow.
//! * `forgejo_size`: the volume size (default: 10Gi, Hetzner's smallest). It
//!   can grow later, never shrink: a bigger volume keeps its size.
//! * `forgejo_storage_class`: (default: `hcloud-volumes`).
//! * `forgejo_admin`: who runs the site. With `forgejo_oidc`, an account
//!   from the issuer, e.g. `evgnomon`: once it has logged in for the first
//!   time, the role makes it the site admin (default: nobody). Without it,
//!   the local admin login (default: `uzcode`).
//! * `forgejo_admin_email`: the local admin's email, without `forgejo_oidc`
//!   only (default: `admin@<forgejo_host>`).
//! * `forgejo_ssh_port`: serve git over SSH on this port of the edge (of
//!   every node, while Traefik runs), e.g. 2222 (default: off; clone over
//!   HTTPS). Not 22, which the nodes' own sshd has.
//! * `forgejo_dns_target`: a name that already points at the workers, e.g.
//!   `example.com` (as `lib/infra/dns.sh` leaves it); `forgejo_host` becomes
//!   a CNAME to it, so it follows the workers too. Needs
//!   `CLOUDFLARE_API_TOKEN` (`source ~/.bashrc.d/cloudflare.sh`).
//! * `forgejo_dns_zone`: the Cloudflare zone of `forgejo_host` (default: the
//!   host without its first label).
//! * `forgejo_version`: the chart version.
//! * `forgejo_oidc`: an OpenID Connect issuer to log in and sign up with,
//!   e.g. `https://iam.clusterlean.com` (see [`iam`](super::iam)). Forgejo then has no logins or accounts
//!   of its own: no password form, no password over HTTP, and a new account
//!   comes only from a first login there, named by the username there, by
//!   someone the issuer gives `login.forgejo` (group `staff` has it). Git
//!   over HTTPS takes an access token. There is no local admin then: the
//!   admin is `forgejo_admin`'s account from the issuer, and the command
//!   line (`kubectl -n forgejo exec deploy/forgejo -- forgejo admin`) needs
//!   none. Without it, nobody signs up, and the admin makes the accounts.
//!   Its client is a key of iam/oidc-clients, on the same cluster. An
//!   account keeps its link when the issuer moves, as long as the new one
//!   gives it the same `sub`: IAM kept the API's user ids (#171).
//! * `forgejo_name`: the site's name in titles and mails (default: `uzcode`).
//! * `forgejo_brand`: a directory with the site's own logo and favicons,
//!   relative to `~/.config/uzcode`, e.g. `kube/core/forgejo-brand`. Any of
//!   `logo.svg`, `favicon.svg`, `logo.png` (512px), `favicon.png` (192px)
//!   and `apple-touch-icon.png` (180px) in it replaces uzcode's, and a
//!   `header.tmpl` replaces uzcode's colours: a `custom/header` template,
//!   like `forgejo-theme/header.tmpl` here (default: none, uzcode's icon
//!   and amber everywhere). An organization's own logo is its
//!   avatar, set on Forgejo, not here.
//! * `forgejo_mail_from`: the mail account notifications go out from, e.g.
//!   `git@example.com` (default: `git@<forgejo_dns_zone>`; empty turns mail
//!   off). Forgejo logs in to it with the password from `FORGEJO_SMTP_PASSWORD`
//!   in the environment of a run, kept in forgejo/forgejo-smtp; until that is
//!   there, no mail goes out. Make the account with
//!   `uz mail account add git@example.com --random`.
//! * `forgejo_smtp_host`: the server it sends through (default: `mail_host`,
//!   else `mail.<forgejo_dns_zone>`).
//! * `forgejo_smtp_port`: 465 for TLS from the first byte, else STARTTLS
//!   (default: 465).
//! * `forgejo_repo_limit`: how many repositories an account that isn't an
//!   admin may own, forks too (default: 5; -1 for no limit). An
//!   organization's own repositories count against the organization, for
//!   anyone but an admin.
//! * `forgejo_quota`: how much an account or organization may keep, all
//!   told: repositories, LFS, packages, attachments, artifacts (default:
//!   1GiB; -1 for no limit).
//! * `forgejo_uncapped`: the accounts and organizations with no quota,
//!   besides `forgejo_admin` (default: `[uzcode]`). The role puts them in
//!   Forgejo's `uncapped` quota group; one that doesn't exist yet is put
//!   there on a later run.
//! * `forgejo_rate_limit`: how many requests a minute one address may make
//!   (default: 300; 0 for no limit). Past it, Envoy answers 429.
//! * `forgejo_rate_limit_expensive`: how many of them may go to the pages
//!   that cost the most to make: files, commits, blame, compare, search,
//!   explore, source archives (default: 30; 0 for no limit).
//! * `forgejo_rate_limit_anonymous`: how many history pages (files,
//!   commits, blame, compare, the commit graph) a minute everyone who isn't
//!   signed in gets, all of them together, at each Envoy (default: 10; 0
//!   for no limit).
//!
//! That last one is for crawlers that come from more addresses than a limit
//! per address can hold: on 1 January 2027 over a thousand at once, a few
//! pages each, and a pull request couldn't be opened (WP-148). A history
//! page takes seconds of Forgejo's one core, so what strangers get of them
//! is bounded, and the rest of the core is for who works there. In a flood
//! a real visitor who isn't signed in gets a 429 there too. Signed in is
//! who sends Forgejo's session or sign-in cookie, which Forgejo gives
//! nobody for just looking around. Envoy can't tell whether the cookie is
//! good, so one made up gets past this limit, but not past the address's
//! own.
//!
//! Crawlers that collect pages for AI get a 403 from Envoy, by the name in
//! their user agent ([`AI_CRAWLERS`]), on every path: Meta's alone made
//! half of Forgejo's work, from too many addresses for a rate limit, on
//! pages `robots.txt` asks it to leave alone (#305). Search engines, and
//! the agents that fetch a page because a person asked, still get in.
//!
//! No one client can wear the forge down (#70). Besides the rate limits,
//! a request has a minute, except git over HTTPS, LFS, uploads and
//! downloads, the registries and the Actions runners, which have an hour;
//! a client has 10s to send a request's headers; an idle connection
//! closes after a minute; Forgejo gets one core at most; and there are no
//! source archives to download (releases attach their own files).
//!
//! Only an admin makes organizations. With the quota and the repository
//! limit, a new account can fork and open a pull request, but can't fill
//! the volume.
//!
//! git.clusterlean.com doesn't host anyone's public repositories: a new one is
//! private (`FORCE_PRIVATE`), and only an admin makes one public, in an
//! organization. Every account is private (`ALLOWED_USER_VISIBILITY_MODES`),
//! admins too, so what an account owns is seen only by it, its
//! collaborators and admins: a fork of a public repository, which Forgejo
//! makes public, too. `forgejo/private` makes the accounts from before that
//! private, once.
//!
//! What anyone signed in can still put up in the public repositories, for
//! everyone to see (#75): files attached to issues, pull requests and
//! comments are screenshots and text only (`[attachment] ALLOWED_TYPES`),
//! 4MiB a file at most, which Envoy holds them to (Forgejo checks the size
//! only in the browser), and 10 uploads a minute from one address (#76).
//! Issues, comments and pull requests, whose branch Forgejo keeps in the
//! base repository as `refs/pull/<n>/head`: nobody gets an account by
//! signing up (with `forgejo_oidc`, only those the issuer gives
//! `login.forgejo`, which uzcode.ai gives by hand, with staff access),
//! anyone can report spam to the admins (`[moderation]`), and deleting a
//! pull request, which a repository's admins can, removes its ref too
//! (#77).
//!
//! Issues have no time tracker (`ENABLE_TIMETRACKING`): nobody logs hours.
//! Nor dependencies: the agent writes them in the issue's text. A new
//! repository has them off (`DEFAULT_ENABLE_DEPENDENCIES`), the theme hides
//! the setting, and `forgejo/no-dependencies` turns them off, once, in the
//! repositories from before.
//! Nor projects (`DISABLED_REPO_UNITS`) or due dates: the theme hides
//! what Forgejo still shows of them (`forgejo-theme/unused.tmpl`).
//! Repositories have no wiki, Forgejo's or an external one: the docs live
//! in the repository.
//!
//! Forgejo runs on gVisor's kernel (`forgejo_gvisor`, see
//! [`sandbox`](super::sandbox), #236): git, the markdown renderer, uploads
//! and everything else that parses what comes in through the edge. It
//! keeps the host's sockets (the `gvisor-hostnet` class), so `uz forward
//! forgejo` still reaches its web port. The chart has no value for a pod's
//! RuntimeClass, so `forgejo/kernel` puts it on the Deployment after helm;
//! helm leaves a field it never set alone on its later upgrades. Git there
//! spends three to four times the CPU it does on runc, so Forgejo packs
//! every repository each day (`[cron.git_gc_repos]`): a clone of a packed
//! one reuses its deltas, which on gVisor is still faster than runc was
//! on loose objects.
//!
//! `forgejo/patch` fails when code.forgejo.org has a newer patch release
//! of the Forgejo that runs (15.0.x for 15.0), so a security release shows
//! up in `uz kube sync -C -t forgejo`; it names the chart that carries it.
//!
//! It wears uzcode's colours, unless `forgejo_brand` has the site's own:
//! the console's icon is the logo and favicon (from the `forgejo-brand`
//! ConfigMap, over Forgejo's own in `$GITEA_CUSTOM/public/assets/img`),
//! the icon's amber is the primary colour of the light, dark and auto
//! themes (`forgejo-theme`, a `custom/header` template), and someone not
//! logged in lands on
//! the login page rather than Forgejo's home page. The footer doesn't say
//! "Powered by Forgejo" or which version it runs.
//!
//! Without `forgejo_oidc`, the admin password is made once, at random, and
//! kept in forgejo/forgejo-admin: the secret is the source of truth, so changing it
//! is editing the secret and restarting the deployment. So is the client
//! secret Forgejo logs in to the issuer with, in forgejo/forgejo-oauth-uzcode;
//! the role hands it to the issuer as the `forgejo` key of its
//! `oidc-clients` secret, with the address to send people back to and the
//! permission a person needs to log in (`login.forgejo`, ADR-0003): the
//! issuer hands nobody else a code, so Forgejo makes no account for them.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::modules::copy;
use crate::configure::vars::Vars;
use crate::kube::cloudflare::{self, Cloudflare};
use crate::kube::cluster::{CONTROL_PLANE, Cluster, Node};
use crate::kube::roles::console::secret_field;
use crate::kube::roles::envoy_gateway::{
    self, Exposure, ISSUER, Leftovers, Passthrough, Port, Site, TRAEFIK_REDIRECT, forget_traefik,
    release_lb, traefik_redirect,
};
use crate::kube::roles::hcloud_csi::{
    DRIVER, GENERIC_CLASS, LOCATION_LABEL, PROVIDER, PROVIDER_KEY, TOPOLOGY_KEY,
};
use crate::kube::roles::iam::keep_client;
use crate::kube::roles::netpol;
use crate::kube::roles::{mesh, sandbox};
use crate::kube::{
    apply, files_dir, get_json, helm, kubectl, restricted_container, restricted_pod, unset, var,
};
use crate::password::{self, Charset};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub(super) const NAMESPACE: &str = "forgejo";
/// What the edge's WAF (Coraza, see [`envoy_gateway`](super::envoy_gateway))
/// skips on Forgejo, before the Core Rule Set. A forge's bodies are code:
/// issues, comments, wiki pages, file edits, API calls and git packs read
/// as shell, SQL and script to the CRS, so only the sign-in forms anyone
/// can post to keep their bodies checked; URIs, query strings and headers
/// are checked everywhere. On top of that, in detect on core:
///
/// * git over HTTP, LFS, Actions runners and the package registries send
///   their own content types (920420), LFS and the registries `PUT` and
///   `PATCH`, and so does the API (911100);
/// * paths with `.git` in them (930130), and files like `.gitignore` or
///   `.env` in a repository, in its URLs and in `redirect_to` (930120,
///   930130, 920440, 920500).
pub(super) const WAF_DIRECTIVES: &[&str] = &[
    r#"SecRule REQUEST_FILENAME "!@rx ^/user/(login|sign_up|forgot_password|recover_account)" "id:10400,phase:1,pass,nolog,ctl:requestBodyAccess=Off""#,
    r#"SecRule REQUEST_FILENAME "@rx ^/[^/]+/[^/]+/(info/refs|git-upload-pack|git-receive-pack|info/lfs/)" "id:10401,phase:1,pass,nolog,ctl:ruleRemoveById=920420,ctl:ruleRemoveById=911100,ctl:ruleRemoveById=930130""#,
    r#"SecRule REQUEST_FILENAME "@rx ^/(api/|v2/)" "id:10402,phase:1,pass,nolog,ctl:ruleRemoveById=911100,ctl:ruleRemoveById=920420""#,
    r#"SecRule REQUEST_FILENAME "@rx ^/[^/]+/[^/]+/(src|raw|blame|commits|commit|media|compare|history|tree|blob)/" "id:10403,phase:1,pass,nolog,ctl:ruleRemoveById=930120,ctl:ruleRemoveById=930130,ctl:ruleRemoveById=920440,ctl:ruleRemoveById=920500""#,
    r#"SecAction "id:10404,phase:1,pass,nolog,ctl:ruleRemoveTargetById=930120;ARGS:redirect_to,ctl:ruleRemoveTargetById=930130;ARGS:redirect_to,ctl:ruleRemoveTargetById=932235;ARGS:redirect_to""#,
];
const RELEASE: &str = "forgejo";
const CHART: &str = "oci://code.forgejo.org/forgejo-helm/forgejo";
/// The chart version this role was written against (Forgejo 15.0.13).
const CHART_VERSION: &str = "17.3.4";
/// How often Forgejo runs `git gc` on every repository (`[cron.git_gc_repos]`).
const GC_SCHEDULE: &str = "@every 24h";
/// Where Forgejo's and its chart's releases are published.
const FORGEJO_RELEASES: &str = "https://code.forgejo.org/api/v1/repos/forgejo/forgejo/releases";
const CHART_RELEASES: &str =
    "https://code.forgejo.org/api/v1/repos/forgejo-helm/forgejo-helm/releases";
const CHART_RAW: &str = "https://code.forgejo.org/forgejo-helm/forgejo-helm/raw/tag";
/// The quota group with no cap, its one rule, and the ConfigMap that keeps
/// who the role has put in it.
const UNCAPPED: &str = "uncapped";
const UNCAPPED_RULE: &str = "uncapped-all";
const UNCAPPED_MAP: &str = "forgejo-uncapped";
/// Says every account from before was made private.
const PRIVATE_MAP: &str = "forgejo-private";
/// Says every repository from before had its issue dependencies turned off.
const NO_DEPENDENCIES_MAP: &str = "forgejo-no-dependencies";
const CLAIM: &str = "forgejo-data";
const ADMIN_SECRET: &str = "forgejo-admin";
const TLS_SECRET: &str = "forgejo-tls";
/// The chart's web Service and its port.
const HTTP_SERVICE: &str = "forgejo-http";
const HTTP_PORT: u16 = 3000;
/// The rootless image's `git` user, which owns everything on the volume.
const UID: u32 = 1000;
/// The port SSH listens on inside the rootless image.
const SSH_LISTEN_PORT: u16 = 2222;
/// The chart's Service for git over SSH, and its Gateway on the edge.
const SSH_SERVICE: &str = "forgejo-ssh";
/// The gate's door for git over SSH (#193), and its port's name on the pod
/// and on the web's Service, which the edge's SSH route goes to.
const SSH_DOOR: u16 = 15022;
const SSH_DOOR_NAME: &str = "mesh-ssh";
/// The OpenID Connect login source: its name is in the callback's path and
/// on the button.
const OIDC_SOURCE: &str = "uzcode";
/// The client id Forgejo has with the issuer, and its key in oidc-clients.
const OIDC_CLIENT_ID: &str = "forgejo";
/// What the issuer asks of a person before logging them in here: group
/// `staff` gives it, membership doesn't (ADR-0003, #167).
const OIDC_PERMISSION: &str = "login.forgejo";
/// The client id and secret, as the chart reads them (`key`, `secret`).
const OAUTH_SECRET: &str = "forgejo-oauth-uzcode";
/// The ConfigMap with the logo and favicons, and where Forgejo looks for
/// them (`$GITEA_CUSTOM` is /data/gitea in the chart).
const BRAND: &str = "forgejo-brand";
const BRAND_DIR: &str = "/data/gitea/public/assets/img";
/// The console's icon, built into uz.
const ICON_SVG: &str = include_str!("../../../../console/public/icon.svg");
const ICON_192: &[u8] = include_bytes!("../../../../console/public/icon-192.png");
const ICON_512: &[u8] = include_bytes!("../../../../console/public/icon-512.png");
const APPLE_TOUCH_ICON: &[u8] = include_bytes!("../../../../console/public/apple-touch-icon.png");
/// The ConfigMap with the `custom/header` template that puts uzcode's
/// amber over Forgejo's orange, and where Forgejo looks for it.
const THEME: &str = "forgejo-theme";
const THEME_DIR: &str = "/data/gitea/templates/custom";
const HEADER_TMPL: &str = include_str!("forgejo-theme/header.tmpl");
/// What hides due dates and projects, after the header template, the
/// site's own too.
const UNUSED_TMPL: &str = include_str!("forgejo-theme/unused.tmpl");
/// The template's name, in the ConfigMap and in `forgejo_brand`.
const THEME_FILE: &str = "header.tmpl";
/// The password of the mail account notifications go out from, its key,
/// and the environment variable a run takes it from.
const SMTP_SECRET: &str = "forgejo-smtp";
const SMTP_KEY: &str = "password";
const SMTP_PASSWORD: &str = "FORGEJO_SMTP_PASSWORD";

/// Requests a minute each address may make (`forgejo_rate_limit`), and of
/// those to the [`EXPENSIVE`] pages (`forgejo_rate_limit_expensive`).
const RATE_LIMIT: u32 = 300;
const RATE_LIMIT_EXPENSIVE: u32 = 30;
/// [`HISTORY`] pages a minute for everyone who isn't signed in, together, at
/// each Envoy (`forgejo_rate_limit_anonymous`).
const RATE_LIMIT_ANONYMOUS: u32 = 10;
/// The pages git makes from a repository's history, seconds of work each.
/// Not `lastcommit`, which a browser asks for after a directory's page: that
/// one was counted.
const HISTORY: &str = r"/[^/]+/[^/]+/((archive|blame|compare|src|commits?)/.*|graph([/?].*)?)";
/// A `Cookie` header of someone signed in: Forgejo's session, or what signs
/// them in again after it ends (`persistent`, which Forgejo empties for
/// everyone else).
const SIGNED_IN: &str = r"(.*;\s*)?(session|persistent)=[^;\s]+.*";
/// The pages that cost Forgejo the most to make, which crawlers love:
/// source archives, blame, compare, files and commits (git reads each from
/// history), search, explore. Matched on the path, with or without its
/// query. Someone reading code opens a handful a minute: the most anyone
/// did in a day was 5 (#305).
const EXPENSIVE: &str = r"/([^/]+/[^/]+/((archive|blame|compare|src|commits?)/.*|search([/?].*)?)|explore([/?].*)?|api/v1/repos/search([/?].*)?)";
/// The crawlers that collect pages for AI, as their user agents name them
/// (#305), in any case. Not the agents that fetch one page for a person who
/// asked (`ChatGPT-User`, `Claude-User`, `facebookexternalhit`), and not
/// search engines.
const AI_CRAWLERS: [&str; 20] = [
    "meta-externalagent",
    "meta-webindexer",
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "Claude-SearchBot",
    "Claude-Web",
    "anthropic-ai",
    "CCBot",
    "Bytespider",
    "TikTokSpider",
    "PerplexityBot",
    "Amazonbot",
    "cohere-ai",
    "Diffbot",
    "AI2Bot",
    "ImagesiftBot",
    "Omgilibot",
    "Timpibot",
    "PetalBot",
];
/// The `HTTPRouteFilter` that answers them, with a 403.
const CRAWLER_FILTER: &str = "forgejo-ai-crawlers";
/// The route for what may take long: git over HTTPS and LFS, uploads,
/// downloads, the registries and the Actions runners. Everything else is
/// on Forgejo's own route, which gives a request [`REQUEST_TIMEOUT`].
const LONG_ROUTE: &str = "forgejo-git";
const LONG_REGEX: [&str; 6] = [
    // git over HTTPS and LFS.
    r"/[^/]+/[^/]+/(info/refs|git-upload-pack|git-receive-pack|info/lfs/.*)",
    // Uploads in the web UI and to the API, but the ones to issues and
    // comments, which are on [`ATTACHMENT_ROUTE`].
    r"/[^/]+/[^/]+/(releases/attachments|upload-file)",
    r"/api/v1/repos/[^/]+/[^/]+/releases/[0-9]+/assets",
    // Release files, raw files and LFS objects.
    r"/[^/]+/[^/]+/(releases/download|raw|media)/.*",
    // Merging a pull request, by the button and by the API: a big repository
    // takes over a minute, and a request that's cut off merges nothing.
    r"(/api/v1/repos)?/[^/]+/[^/]+/pulls/[0-9]+/merge",
    // Opening one by the API, as drive does: a minute isn't always enough on
    // a busy day, and a request that's cut off opens it halfway or not at all.
    r"/api/v1/repos/[^/]+/[^/]+/pulls",
];
/// Opening a pull request by the button, which posts to the page that
/// compares the branches: on [`LONG_ROUTE`] too, for the same reason. Looking
/// at that page isn't.
const OPEN_PULL: &str = r"/[^/]+/[^/]+/compare/.*";
const LONG_PREFIXES: [&str; 6] = [
    "/attachments",
    "/api/packages",
    "/v2",
    "/api/actions",
    "/api/actions_pipeline",
    "/twirp",
];
/// The route for files attached to issues, pull requests and comments,
/// which anyone signed in can put up in the public repositories (#76): in
/// the web UI and to the API. Envoy takes each whole, up to
/// [`ATTACHMENT_BODY`], and turns a bigger one down with 413: Forgejo
/// checks `MAX_SIZE` only in the browser, and the quota counts them
/// against the repository's owner, which has none. An address may send
/// [`UPLOAD_RATE_LIMIT`] of them a minute, so it can't make Envoy hold
/// much at once either.
const ATTACHMENT_ROUTE: &str = "forgejo-attachments";
const ATTACHMENT_REGEX: [&str; 2] = [
    r"/[^/]+/[^/]+/issues/attachments",
    r"/api/v1/repos/[^/]+/[^/]+/(issues|issues/comments)/[0-9]+/assets",
];
/// What may be attached there: screenshots, text, logs, patches. No
/// archives, binaries, videos or HTML. Forgejo takes a file when what it
/// sniffs from the content is one of the types, or its name has one of the
/// extensions; the browser goes by the type it guesses, else by the name,
/// so text files with types it doesn't know need their extensions.
const ATTACHMENT_TYPES: &str =
    "image/png,image/jpeg,image/gif,image/webp,text/plain,.txt,.log,.md,.patch,.diff,.json";
/// The most a file may be (`MAX_SIZE`, in MiB), and files at once.
const ATTACHMENT_MAX_MB: u32 = 4;
const ATTACHMENT_MAX_FILES: u32 = 5;
/// The most Envoy takes of one upload: a file of `ATTACHMENT_MAX_MB`, and
/// the form around it.
const ATTACHMENT_BODY: &str = "5Mi";
/// Uploads a minute each address may send there, below `forgejo_rate_limit`.
const UPLOAD_RATE_LIMIT: u32 = 10;
/// How long a request on Forgejo's route may take, and on [`LONG_ROUTE`]:
/// a big clone or push over a slow line.
const REQUEST_TIMEOUT: &str = "60s";
const LONG_TIMEOUT: &str = "1h";
/// How long a client has to send a request's headers, and how long a
/// connection stays open with no request on it.
const HEADER_TIMEOUT: &str = "10s";
const IDLE_TIMEOUT: &str = "60s";
/// The most requests at once on one HTTP/2 connection.
const STREAMS: u32 = 100;
/// The policy on the Gateway with them, and the connection limit.
const CLIENT_POLICY: &str = "forgejo-client";
/// Forgejo's share of a worker's two cores: the most it gets, and what it
/// is sure of when the others on the node want them too. At 100m, a busy
/// node left its pages waiting for seconds (#305).
const CPU: &str = "1";

/// The files of the `forgejo-brand` ConfigMap, with uzcode's own.
const BRAND_FILES: [(&str, &[u8]); 5] = [
    ("logo.svg", ICON_SVG.as_bytes()),
    ("favicon.svg", ICON_SVG.as_bytes()),
    ("logo.png", ICON_512),
    ("favicon.png", ICON_192),
    ("apple-touch-icon.png", APPLE_TOUCH_ICON),
];

/// The `ClientTrafficPolicy` of Forgejo's Gateway, so slow clients can't
/// hold connections: a client has [`HEADER_TIMEOUT`] to send a request's
/// headers, a connection with no request on it closes after
/// [`IDLE_TIMEOUT`], one HTTP/2 connection carries at most [`STREAMS`]
/// requests at once, and the Gateway keeps to
/// [`envoy_gateway::CONNECTION_LIMIT`], which it can't take from a policy
/// of its own beside this one.
fn client_policy() -> Value {
    json!({
        "apiVersion": "gateway.envoyproxy.io/v1alpha1",
        "kind": "ClientTrafficPolicy",
        "metadata": {"name": CLIENT_POLICY, "namespace": NAMESPACE},
        "spec": {
            "targetRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "name": RELEASE,
            }],
            "timeout": {"http": {
                "requestHeadersReceivedTimeout": HEADER_TIMEOUT,
                "idleTimeout": IDLE_TIMEOUT,
            }},
            "http2": {"maxConcurrentStreams": STREAMS},
            "connection": {"connectionLimit": {"value": envoy_gateway::CONNECTION_LIMIT}},
        },
    })
}

/// The rate limits that give each address `limit` requests a minute on the
/// paths that match the regex `path`, or on all of them; 0 is no limit.
fn each_address(limit: u32, path: Option<&str>) -> Vec<Value> {
    if limit == 0 {
        return Vec::new();
    }
    ["0.0.0.0/0", "::/0"]
        .iter()
        .map(|cidr| {
            let mut select = json!({"sourceCIDR": {"type": "Distinct", "value": cidr}});
            if let Some(path) = path {
                select["path"] = json!({"type": "RegularExpression", "value": path});
            }
            json!({
                "clientSelectors": [select],
                "limit": {"requests": limit, "unit": "Minute"},
            })
        })
        .collect()
}

/// The rate limit everyone who isn't signed in ([`SIGNED_IN`]) shares on the
/// [`HISTORY`] pages, whatever their address: `limit` requests a minute; 0
/// is no limit.
fn anonymous_together(limit: u32) -> Option<Value> {
    (limit > 0).then(|| {
        json!({
            "clientSelectors": [{
                "path": {"type": "RegularExpression", "value": HISTORY},
                "headers": [{
                    "name": "Cookie",
                    "type": "RegularExpression",
                    "value": SIGNED_IN,
                    "invert": true,
                }],
            }],
            "limit": {"requests": limit, "unit": "Minute"},
        })
    })
}

/// The `BackendTrafficPolicy` of the route `route`, with the rate limits
/// `limits`. Envoy sees the client's own address: its Service keeps it
/// (`externalTrafficPolicy: Local`). Each Envoy counts on its own, and each
/// route has its own counters.
///
/// It takes the place of the Gateway's policy for the route, so its `buffer`
/// is at least the WAF's request buffer. On most routes Envoy holds that much
/// of a body for Coraza and streams the rest (`LimitOnly`): no cap on a
/// body's size, which would have Envoy hold every body whole, in the memory
/// every site shares. Only [`ATTACHMENT_ROUTE`] has one, a small one.
fn route_policy(route: &str, limits: Vec<Value>, buffer: Value) -> Value {
    let mut spec = json!({
        "targetRefs": [{
            "group": "gateway.networking.k8s.io",
            "kind": "HTTPRoute",
            "name": route,
        }],
        "requestBuffer": buffer,
    });
    if !limits.is_empty() {
        spec["rateLimit"] = json!({"local": {"rules": limits}});
    }
    json!({
        "apiVersion": "gateway.envoyproxy.io/v1alpha1",
        "kind": "BackendTrafficPolicy",
        "metadata": {"name": route, "namespace": NAMESPACE},
        "spec": spec,
    })
}

/// What Envoy answers an AI crawler with, before Forgejo hears of it.
fn crawler_filter() -> Value {
    json!({
        "apiVersion": "gateway.envoyproxy.io/v1alpha1",
        "kind": "HTTPRouteFilter",
        "metadata": {"name": CRAWLER_FILTER, "namespace": NAMESPACE},
        "spec": {"directResponse": {
            "contentType": "text/plain",
            "statusCode": 403,
            "body": {"type": "Inline", "inline": "No AI crawlers here, please: see /robots.txt.\n"},
        }},
    })
}

/// Adds the rule to `route` that turns [`AI_CRAWLERS`] away. It has each
/// of the route's own matches again, with the user agent on top: of two
/// rules with the same path, the one that asks for a header wins, and on
/// another path it could lose to a longer or more exact one.
fn refuse_crawlers(route: &mut Value) {
    let agent = json!([{
        "type": "RegularExpression",
        "name": "User-Agent",
        "value": format!("(?i).*({}).*", AI_CRAWLERS.join("|")),
    }]);
    let rules = route["spec"]["rules"]
        .as_array_mut()
        .expect("a route has rules");
    let mut matches = match &rules[0]["matches"] {
        Value::Array(own) => own.clone(),
        // A rule without matches takes every path.
        _ => vec![json!({"path": {"type": "PathPrefix", "value": "/"}})],
    };
    for m in &mut matches {
        m["headers"] = agent.clone();
    }
    rules.push(json!({
        "matches": matches,
        "filters": [{
            "type": "ExtensionRef",
            "extensionRef": {
                "group": "gateway.envoyproxy.io",
                "kind": "HTTPRouteFilter",
                "name": CRAWLER_FILTER,
            },
        }],
    }));
}

/// The files in `forgejo_brand`'s directory, by name: the ones Forgejo
/// knows, and nothing else, so a misspelt one doesn't go unnoticed.
fn read_brand(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    let entries = std::fs::read_dir(dir)
        .with_context(|| format!("reading forgejo_brand {}", dir.display()))?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let mut known: Vec<&str> = BRAND_FILES.iter().map(|(n, _)| *n).collect();
        known.push(THEME_FILE);
        if !known.contains(&name.as_str()) {
            bail!(
                "forgejo_brand: {} isn't one of {}",
                entry.path().display(),
                known.join(", ")
            );
        }
        let bytes = std::fs::read(entry.path())?;
        if (name.ends_with(".svg") || name == THEME_FILE) && std::str::from_utf8(&bytes).is_err() {
            bail!("forgejo_brand: {} isn't text", entry.path().display());
        }
        files.insert(name, bytes);
    }
    Ok(files)
}

/// The ConfigMap Forgejo takes its logo and favicons from: the SVG for the
/// header and browsers, PNGs where an SVG won't do (link previews, mails,
/// home screens). `own` replaces uzcode's, file by file.
fn brand(own: &BTreeMap<String, Vec<u8>>) -> Value {
    use base64::Engine;
    let mut data = serde_json::Map::new();
    let mut binary = serde_json::Map::new();
    for (name, uzcode) in BRAND_FILES {
        let bytes = own.get(name).map_or(uzcode, Vec::as_slice);
        if name.ends_with(".svg") {
            data.insert(name.into(), String::from_utf8_lossy(bytes).into());
        } else {
            let png = base64::engine::general_purpose::STANDARD.encode(bytes);
            binary.insert(name.into(), png.into());
        }
    }
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": BRAND, "namespace": NAMESPACE},
        "data": data,
        "binaryData": binary,
    })
}

/// The `custom/header` template: the site's own from `forgejo_brand`, else
/// uzcode's, and after it what hides due dates and projects.
fn header(own: &BTreeMap<String, Vec<u8>>) -> String {
    let colours = own.get(THEME_FILE).map_or(HEADER_TMPL.into(), |t| {
        String::from_utf8_lossy(t).into_owned()
    });
    format!("{colours}\n{UNUSED_TMPL}")
}

/// The ConfigMap Forgejo takes its `custom/header` template from.
fn theme(header: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": THEME, "namespace": NAMESPACE},
        "data": {THEME_FILE: header},
    })
}

/// A short hash of the header template on the pod: Forgejo reads its
/// templates once, at start, so a new one restarts it.
fn theme_version(header: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(header.as_bytes())[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What the user decided, from the variables.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub host: Option<String>,
    /// `forgejo_old_hosts`: they redirect to `host`.
    pub old_hosts: Vec<String>,
    pub size: String,
    pub class: String,
    /// The local admin's login, or with `oidc` the issuer's account that
    /// is made the site admin.
    pub admin: Option<String>,
    pub admin_email: String,
    pub ssh_port: Option<u16>,
    pub version: String,
    /// k3s's Traefik still runs, so the chart keeps its Ingress for it.
    pub traefik: bool,
    /// The CNAME target for `host`, when the role manages its record.
    pub dns_target: Option<String>,
    pub dns_zone: String,
    /// The OpenID Connect issuer that logs people in and makes accounts.
    pub oidc: Option<String>,
    /// The site's name (`APP_NAME`).
    pub name: String,
    /// The mail account notifications go out from; none turns mail off.
    pub mail_from: Option<String>,
    pub smtp_host: String,
    pub smtp_port: u16,
    /// `FORGEJO_SMTP_PASSWORD` from this run's environment.
    pub smtp_password: Option<String>,
    /// How many repositories an account may own (`MAX_CREATION_LIMIT`).
    pub repo_limit: i64,
    /// What an account may keep, all told (`[quota.default] TOTAL`).
    pub quota: String,
    /// Who has no quota, besides `admin`.
    pub uncapped: Vec<String>,
    /// The site's own logo and favicons from `forgejo_brand`, by file name.
    pub brand: BTreeMap<String, Vec<u8>>,
    /// Requests a minute from one address, all told and to the expensive
    /// pages; 0 is no limit.
    pub rate_limit: u32,
    pub rate_limit_expensive: u32,
    /// [`HISTORY`] pages a minute for everyone who isn't signed in,
    /// together; 0 is no limit.
    pub rate_limit_anonymous: u32,
    /// The RuntimeClass Forgejo runs with ([`sandbox::Settings::forgejo_class`],
    /// #236): gVisor with the host's sockets, or runc without one.
    pub runtime_class: Option<String>,
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let host: Option<String> = var(vars, "forgejo_host")?;
        let host = host
            .map(|h| h.trim().trim_end_matches('.').to_lowercase())
            .filter(|h| !h.is_empty());
        let name = |v: Option<String>| {
            v.map(|n| n.trim().trim_end_matches('.').to_lowercase())
                .filter(|n| !n.is_empty())
        };
        let old_hosts: Vec<String> = var::<Vec<String>>(vars, "forgejo_old_hosts")?
            .unwrap_or_default()
            .into_iter()
            .filter_map(|h| name(Some(h)))
            .filter(|h| Some(h) != host.as_ref())
            .collect();
        let dns_target = name(var(vars, "forgejo_dns_target")?);
        if dns_target.is_some() && dns_target == host {
            bail!("forgejo_dns_target can't be forgejo_host itself");
        }
        let dns_zone = name(var(vars, "forgejo_dns_zone")?).unwrap_or_else(|| {
            let host = host.as_deref().unwrap_or_default();
            host.split_once('.')
                .map_or(host, |(_, zone)| zone)
                .to_string()
        });
        let oidc: Option<String> = var(vars, "forgejo_oidc")?;
        let oidc = oidc
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        if let Some(issuer) = &oidc
            && !issuer.starts_with("https://")
        {
            bail!("forgejo_oidc has to be an https:// URL, not {issuer:?}");
        }
        let ssh_port: Option<u16> = var(vars, "forgejo_ssh_port")?;
        if ssh_port == Some(22) {
            bail!("forgejo_ssh_port can't be 22: the nodes' own sshd listens there");
        }
        let admin: Option<String> = var(vars, "forgejo_admin")?;
        let admin = admin
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .or_else(|| oidc.is_none().then(|| "uzcode".into()));
        let repo_limit: i64 = var(vars, "forgejo_repo_limit")?.unwrap_or(5);
        if repo_limit < -1 {
            bail!("forgejo_repo_limit is a number of repositories, or -1 for no limit");
        }
        // A string or a bare -1.
        let quota = match var::<Value>(vars, "forgejo_quota")? {
            None => "1GiB".to_string(),
            Some(Value::String(q)) => q.trim().to_string(),
            Some(other) => other.to_string(),
        };
        if quota.is_empty() {
            bail!("forgejo_quota is a size like 1GiB, or -1 for no limit");
        }
        let uncapped: Vec<String> =
            var(vars, "forgejo_uncapped")?.unwrap_or_else(|| vec!["uzcode".into()]);
        let brand = match var::<String>(vars, "forgejo_brand")? {
            Some(dir) if !dir.trim().is_empty() => {
                read_brand(&vars.home.join(".config/uzcode").join(dir.trim()))?
            }
            _ => BTreeMap::new(),
        };
        Ok(Settings {
            brand,
            rate_limit: var(vars, "forgejo_rate_limit")?.unwrap_or(RATE_LIMIT),
            rate_limit_expensive: var(vars, "forgejo_rate_limit_expensive")?
                .unwrap_or(RATE_LIMIT_EXPENSIVE),
            rate_limit_anonymous: var(vars, "forgejo_rate_limit_anonymous")?
                .unwrap_or(RATE_LIMIT_ANONYMOUS),
            old_hosts,
            repo_limit,
            quota,
            uncapped: uncapped
                .iter()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .collect(),
            admin,
            admin_email: var(vars, "forgejo_admin_email")?
                .unwrap_or_else(|| format!("admin@{}", host.as_deref().unwrap_or("localhost"))),
            host,
            size: var(vars, "forgejo_size")?.unwrap_or_else(|| "10Gi".into()),
            class: var(vars, "forgejo_storage_class")?.unwrap_or_else(|| GENERIC_CLASS.into()),
            ssh_port: ssh_port.filter(|p| *p != 0),
            version: var(vars, "forgejo_version")?.unwrap_or_else(|| CHART_VERSION.into()),
            traefik: false,
            dns_target,
            oidc,
            name: var(vars, "forgejo_name")?.unwrap_or_else(|| "uzcode".into()),
            mail_from: match var::<String>(vars, "forgejo_mail_from")? {
                Some(from) => Some(from.trim().to_lowercase()).filter(|f| !f.is_empty()),
                None => Some(format!("git@{dns_zone}")),
            },
            smtp_host: name(var(vars, "forgejo_smtp_host")?)
                .or(name(var(vars, "mail_host")?))
                .unwrap_or_else(|| format!("mail.{dns_zone}")),
            smtp_port: var(vars, "forgejo_smtp_port")?.unwrap_or(465),
            smtp_password: std::env::var(SMTP_PASSWORD)
                .ok()
                .filter(|p| !p.trim().is_empty()),
            dns_zone,
            runtime_class: None,
        })
    }

    /// Where the issuer sends people back to after they log in.
    pub fn callback(&self) -> String {
        let host = self.host.as_deref().unwrap_or_default();
        format!("https://{host}/user/oauth2/{OIDC_SOURCE}/callback")
    }

    /// The `[mailer]` section: off without `mail_from`.
    pub fn mailer(&self) -> Value {
        let Some(from) = &self.mail_from else {
            return json!({"ENABLED": false});
        };
        json!({
            "ENABLED": true,
            "PROTOCOL": if self.smtp_port == 465 { "smtps" } else { "smtp" },
            "SMTP_ADDR": self.smtp_host,
            "SMTP_PORT": self.smtp_port,
            "USER": from,
            "FROM": format!("{} <{from}>", self.name),
        })
    }

    /// Forgejo's gate: the Envoys, by their certificate, and no one else,
    /// onto the web UI and, with git over SSH on, onto SSH through a door
    /// of its own (#193). Forgejo sees SSH clients come from 127.0.0.1, as
    /// it saw them come from an Envoy before: the edge never sent it their
    /// address.
    pub fn gate(&self) -> mesh::Gate<'static> {
        let gate = mesh::Gate::behind_the_edge(NAMESPACE, HTTP_SERVICE, HTTP_PORT);
        if self.ssh_port.is_none() {
            return gate;
        }
        gate.with(mesh::Door::for_the_edge(
            SSH_DOOR_NAME,
            SSH_DOOR,
            SSH_LISTEN_PORT,
            mesh::Proxy::None,
        ))
    }

    /// The namespace's policies: nothing comes in but the Envoys, on the
    /// gate's doors, and the namespace's own pods.
    fn policies(&self) -> Vec<Value> {
        let edge = envoy_gateway::edge_only_through(NAMESPACE, &[], &self.gate().edge_ports());
        let solver = envoy_gateway::solver_policy(NAMESPACE);
        vec![netpol::deny(NAMESPACE), edge, solver]
    }

    /// Where the web UI answers on the edge.
    pub fn site(&self) -> Site<'_> {
        Site {
            namespace: NAMESPACE,
            name: RELEASE,
            host: self.host.as_deref().unwrap_or_default(),
            tls_secret: TLS_SECRET,
            service: HTTP_SERVICE,
            port: mesh::PORT,
            also: &[],
            moved: &self.old_hosts,
            exposure: Exposure::Public,
        }
    }

    /// The site on the edge, held to what one client may take (#70): its
    /// route split in three, [`LONG_ROUTE`] with a long timeout,
    /// [`ATTACHMENT_ROUTE`] with a cap on a body (#76) and Forgejo's own,
    /// both with [`REQUEST_TIMEOUT`]; a rate limit for each address on all
    /// of them; and on the Gateway, header and idle timeouts, the
    /// connection limit and a cap on requests at once on one connection.
    pub fn edge(&self) -> Vec<Value> {
        let connections = envoy_gateway::connection_limit_name(RELEASE);
        let mut objects: Vec<Value> = self
            .site()
            .objects()
            .into_iter()
            .filter(|o| o["metadata"]["name"] != connections.as_str())
            .collect();
        let route = objects
            .iter_mut()
            .find(|o| o["kind"] == "HTTPRoute" && o["metadata"]["name"] == RELEASE)
            .expect("a site has its route");
        let mut long = route.clone();
        let mut attachments = route.clone();
        route["spec"]["rules"][0]["timeouts"] = json!({"request": REQUEST_TIMEOUT});
        let regex = |r: &&str| json!({"path": {"type": "RegularExpression", "value": r}});
        let matches: Vec<Value> = LONG_REGEX
            .iter()
            .map(regex)
            .chain(
                LONG_PREFIXES
                    .iter()
                    .map(|p| json!({"path": {"type": "PathPrefix", "value": p}})),
            )
            .chain([json!({
                "method": "POST",
                "path": {"type": "RegularExpression", "value": OPEN_PULL},
            })])
            .collect();
        long["metadata"]["name"] = json!(LONG_ROUTE);
        long["spec"]["rules"][0]["matches"] = json!(matches);
        long["spec"]["rules"][0]["timeouts"] = json!({"request": LONG_TIMEOUT});
        let matches: Vec<Value> = ATTACHMENT_REGEX.iter().map(regex).collect();
        attachments["metadata"]["name"] = json!(ATTACHMENT_ROUTE);
        attachments["spec"]["rules"][0]["matches"] = json!(matches);
        attachments["spec"]["rules"][0]["timeouts"] = json!({"request": REQUEST_TIMEOUT});
        for route in [&mut *route, &mut long, &mut attachments] {
            refuse_crawlers(route);
        }
        objects.push(crawler_filter());
        objects.push(long);
        objects.push(attachments);
        // The WAF's buffer: Envoy holds that much of a body for Coraza and
        // streams the rest.
        let streamed = json!({"limit": envoy_gateway::WAF_BUFFER, "mode": "LimitOnly"});
        let mut limits = each_address(self.rate_limit, None);
        limits.extend(each_address(self.rate_limit_expensive, Some(EXPENSIVE)));
        limits.extend(anonymous_together(self.rate_limit_anonymous));
        objects.push(route_policy(RELEASE, limits, streamed.clone()));
        let limits = each_address(self.rate_limit, None);
        objects.push(route_policy(LONG_ROUTE, limits, streamed));
        // 0 is no limit here too.
        objects.push(route_policy(
            ATTACHMENT_ROUTE,
            each_address(self.rate_limit.min(UPLOAD_RATE_LIMIT), None),
            json!({"limit": ATTACHMENT_BODY, "mode": "BufferAndLimit"}),
        ));
        objects.push(client_policy());
        objects
    }

    /// The chart values.
    pub fn values(&self) -> Value {
        let host = self.host.as_deref().unwrap_or_default();
        let mut server = json!({
            "DOMAIN": host,
            "ROOT_URL": format!("https://{host}/"),
            "SSH_DOMAIN": host,
            "SSH_LISTEN_PORT": SSH_LISTEN_PORT,
            // Someone not logged in starts at the login page.
            "LANDING_PAGE": "login",
        });
        match self.ssh_port {
            Some(port) => server["SSH_PORT"] = json!(port),
            None => server["DISABLE_SSH"] = json!(true),
        }
        let header = header(&self.brand);
        let gate = self.gate();
        let mut extra = [
            self.edge(),
            gate.objects(),
            vec![brand(&self.brand), theme(&header)],
        ]
        .concat();
        if !self.traefik {
            if let Some(port) = self.ssh_port {
                extra.extend(ssh_objects(port));
            }
            extra.extend(self.policies());
        }
        let (gate_key, gate_hash) = gate.annotation();
        let [gate_config, gate_tls, gate_run] = gate.volumes();
        let mut values = json!({
            "persistence": {
                "enabled": true,
                "create": true,
                "claimName": CLAIM,
                "size": self.size,
                "storageClass": self.class,
                "accessModes": ["ReadWriteOnce"],
                "annotations": {"helm.sh/resource-policy": "keep"},
            },
            // A Hetzner Volume is attached to one node at a time.
            "strategy": {"type": "Recreate"},
            // Workers only, and Hetzner Cloud ones, which volumes reach.
            "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [{"matchExpressions": [
                    {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                    {"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]},
                ]}]
            }}},
            "gitea": {
                "podAnnotations": {
                    "uzcode.ai/theme": theme_version(&header),
                    gate_key: gate_hash,
                },
                "admin": {
                    "existingSecret": ADMIN_SECRET,
                    "email": self.admin_email,
                    "passwordMode": "keepUpdated",
                },
                "config": {
                    "APP_NAME": self.name,
                    "server": server,
                    "service": {"DISABLE_REGISTRATION": true},
                    // Not the old OpenID 2.0 logins, ever.
                    "openid": {"ENABLE_OPENID_SIGNIN": false, "ENABLE_OPENID_SIGNUP": false},
                    // No "Powered by Forgejo" and no version in the footer.
                    "other": {"SHOW_FOOTER_POWERED_BY": false, "SHOW_FOOTER_VERSION": false},
                    "mailer": self.mailer(),
                },
            },
            // The Gateway and its routes, next to the chart's own objects.
            "extraDeploy": extra,
            // uzcode's logo, favicons and colours over Forgejo's.
            "extraVolumes": [
                {"name": "brand", "configMap": {"name": BRAND}},
                {"name": "theme", "configMap": {"name": THEME}},
                gate_config,
                gate_tls,
                gate_run,
            ],
            // The gate, beside Forgejo: the chart takes no init containers
            // of ours for a native sidecar.
            "extraContainers": [gate.container()],
            // The edge comes in through the gate, git over SSH too. The
            // chart's own ports (3000, and SSH's) stay for the namespace's
            // own pods and port-forwards, which the Envoys don't reach
            // (`policies`).
            "service": {"http": {"extraPorts": gate.service_ports()}},
            "extraContainerVolumeMounts": [
                {"name": "brand", "mountPath": BRAND_DIR, "readOnly": true},
                {"name": "theme", "mountPath": THEME_DIR, "readOnly": true},
            ],
            // One busy request can't take the node's every core, and a busy
            // node can't take Forgejo's.
            "resources": {
                "requests": {"cpu": CPU, "memory": "256Mi"},
                "limits": {"cpu": CPU, "memory": "1Gi"},
            },
            // Restricted Pod Security; the chart's init containers take the
            // container's context too.
            "podSecurityContext": restricted_pod(UID),
            "containerSecurityContext": restricted_container(),
            // Forgejo never calls the Kubernetes API: an account of its own
            // that mounts no token (the chart sets none on the pod).
            "serviceAccount": {"create": true, "automountServiceAccountToken": false},
        });
        if self.traefik {
            values["ingress"] = json!({
                "enabled": true,
                "className": "traefik",
                "annotations": {
                    "cert-manager.io/cluster-issuer": ISSUER,
                    "traefik.ingress.kubernetes.io/router.middlewares":
                        format!("{NAMESPACE}-{TRAEFIK_REDIRECT}@kubernetescrd"),
                },
                "hosts": [{"host": host, "paths": [
                    {"path": "/", "pathType": "Prefix", "port": "http"}
                ]}],
                "tls": [{"secretName": TLS_SECRET, "hosts": [host]}],
            });
        } else {
            values["ingress"] = json!({"enabled": false});
        }
        if let Some(port) = self.ssh_port {
            // On the edge once Traefik is off; until then a LoadBalancer of
            // its own, on every node.
            let kind = if self.traefik {
                "LoadBalancer"
            } else {
                "ClusterIP"
            };
            values["service"]["ssh"] = json!({"type": kind, "port": port});
        }
        if self.mail_from.is_some() {
            // The password from forgejo-smtp, into app.ini without being in
            // the values; without the secret, Forgejo starts all the same.
            values["gitea"]["additionalConfigFromEnvs"] = json!([{
                "name": "FORGEJO__MAILER__PASSWD",
                "valueFrom": {"secretKeyRef": {
                    "name": SMTP_SECRET, "key": SMTP_KEY, "optional": true,
                }},
            }]);
        }
        if let Some(issuer) = &self.oidc {
            let gitea = &mut values["gitea"];
            // No local admin: the site admin is an account from the issuer.
            gitea["admin"] = json!({"existingSecret": null, "username": "", "email": ""});
            gitea["oauth"] = json!([{
                "name": OIDC_SOURCE,
                "provider": "openidConnect",
                "existingSecret": OAUTH_SECRET,
                "autoDiscoverUrl": format!("{issuer}/.well-known/openid-configuration"),
            }]);
            // Logins and accounts come only from the issuer, which logs in
            // only those holding OIDC_PERMISSION: auto-registration makes
            // no account for anyone else.
            gitea["config"]["service"] = json!({
                "DISABLE_REGISTRATION": false,
                "ALLOW_ONLY_EXTERNAL_REGISTRATION": true,
                "SHOW_REGISTRATION_BUTTON": false,
                // No password form on the login page,
                "ENABLE_INTERNAL_SIGNIN": false,
                // nor passwords over HTTP Basic; access tokens still work.
                "ENABLE_BASIC_AUTHENTICATION": false,
            });
            gitea["config"]["oauth2_client"] = json!({
                "ENABLE_AUTO_REGISTRATION": true,
                // The issuer's username, which never changes there.
                "USERNAME": "nickname",
                // The issuer checked the email already.
                "REGISTER_EMAIL_CONFIRM": false,
                // A name or email Forgejo has already: log in to that
                // account to link it, rather than taking it over.
                "ACCOUNT_LINKING": "login",
                "OPENID_CONNECT_SCOPES": "email profile",
            });
        }
        let config = &mut values["gitea"]["config"];
        // Mail watchers about issues, pull requests and comments.
        config["service"]["ENABLE_NOTIFY_MAIL"] = json!(self.mail_from.is_some());
        // Only an admin makes organizations: a new account can't, and
        // neither can one from before this was set.
        config["service"]["DEFAULT_ALLOW_CREATE_ORGANIZATION"] = json!(false);
        config["admin"] = json!({"DISABLE_REGULAR_ORG_CREATION": true});
        // Nobody hosts anything public of their own: every account is
        // private, so what it owns, forks too, is seen only by it, its
        // collaborators and admins. A fork of a public repository is public,
        // and can become a repository of its own; this hides it all the
        // same. Organizations aren't accounts here and keep their own.
        config["service"]["DEFAULT_USER_VISIBILITY"] = json!("private");
        config["service"]["ALLOWED_USER_VISIBILITY_MODES"] = json!("private");
        // No time tracker on issues: nobody here logs hours.
        config["service"]["ENABLE_TIMETRACKING"] = json!(false);
        config["service"]["DEFAULT_ENABLE_TIMETRACKING"] = json!(false);
        // No dependencies between issues: the agent writes them in the
        // text. Off in a new repository; `forgejo/no-dependencies` turns
        // them off in the ones from before.
        config["service"]["DEFAULT_ENABLE_DEPENDENCIES"] = json!(false);
        config["service"]["ALLOW_CROSS_REPOSITORY_DEPENDENCIES"] = json!(false);
        // A few repositories each, forks too; admins aren't capped. Each new
        // one private: only an admin makes a repository public.
        // No projects, nobody here uses them: not in repositories, nor in
        // accounts and organizations. Due dates have no setting; the
        // theme hides them (`forgejo-theme/unused.tmpl`). No wiki either,
        // Forgejo's or an external one.
        // No source archives either: each is a whole repository packed on
        // request, a crawler's favourite. Releases attach their own files.
        config["repository"] = json!({
            "MAX_CREATION_LIMIT": self.repo_limit,
            "FORCE_PRIVATE": true,
            "DEFAULT_PRIVATE": "private",
            "DISABLED_REPO_UNITS": "repo.projects,repo.wiki,repo.ext_wiki",
            "DISABLE_DOWNLOAD_SOURCE_ARCHIVES": true,
        });
        // And not much room for them: nobody fills the volume.
        config["quota"] = json!({"ENABLED": true});
        config["quota.default"] = json!({"TOTAL": self.quota});
        // Anyone signed in can attach files on issues, pull requests and
        // comments in the public repositories: screenshots and text only,
        // and small (#76). Envoy holds the size to it, too
        // (`ATTACHMENT_ROUTE`). Releases are made by those who can write
        // to the repository, and carry its builds: any type there.
        config["attachment"] = json!({
            "ALLOWED_TYPES": ATTACHMENT_TYPES,
            "MAX_SIZE": ATTACHMENT_MAX_MB,
            "MAX_FILES": ATTACHMENT_MAX_FILES,
        });
        // Anyone can report spam or abuse, and admins see the reports in
        // the site administration (#77).
        config["moderation"] = json!({"ENABLED": true});
        // Every repository packed into one pack with a bitmap, each day:
        // a clone then reuses the pack's deltas rather than working them
        // out again. On gVisor (#236) git spends three to four times the
        // CPU it does on runc, and the loose objects and many small packs
        // pushes leave took a shallow clone of uzcode from 2.6s to 12s;
        // packed, its server side is faster than on runc unpacked.
        config["cron.git_gc_repos"] = json!({"ENABLED": true, "SCHEDULE": GC_SCHEDULE});
        values
    }

    /// Who the role puts in the quota group without a cap.
    pub fn uncapped(&self) -> Vec<String> {
        let mut names: Vec<String> = self.admin.iter().chain(&self.uncapped).cloned().collect();
        names.sort_by_key(|n| n.to_lowercase());
        names.dedup_by_key(|n| n.to_lowercase());
        names
    }
}

pub fn tasks(
    plan: &mut Plan,
    cluster: &Arc<Cluster>,
    vars: &Vars,
    runtime_class: Option<String>,
) -> Result<()> {
    let settings = Arc::new(Settings {
        traefik: cluster.traefik(),
        runtime_class,
        ..Settings::load(vars)?
    });
    let start = plan.tasks().len();
    let values_file = files_dir(vars, cluster).join("forgejo-values.yaml");
    let values_yaml = format!(
        "# Written by `uz kube sync -t forgejo` for context {}.\n\
         # It is rewritten on every run: change the variables, not this file.\n{}",
        cluster.context,
        serde_yaml::to_string(&settings.values())?
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("forgejo/report", "Plan Forgejo: its name, volume and login")
            .tags(&["git"])
            .run(move |ctx| async move { report(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    let namespace = super::tokens::namespace_without_token(super::sandbox::label(
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": NAMESPACE},
        }),
        settings.runtime_class.as_deref(),
    ))
    .to_string();
    plan.add(
        Task::new("forgejo/namespace", "Create the forgejo namespace")
            .tags(&["git"])
            .after(["forgejo/report"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/admin",
            "Keep the admin login in forgejo/forgejo-admin",
        )
        .tags(&["git"])
        .after(["forgejo/namespace"])
        .when(
            settings.oidc.is_none(),
            "with forgejo_oidc there is no local admin",
        )
        .run(move |ctx| async move { admin(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/oidc",
            "Give the OpenID Connect issuer Forgejo's client",
        )
        .tags(&["git"])
        .after(["forgejo/namespace"])
        .when(
            settings.oidc.is_some(),
            "forgejo_oidc is not set; Forgejo keeps to its own logins",
        )
        .run(move |ctx| async move { oidc_client(&ctx, &c, &s).await }),
    );

    let s = settings.clone();
    plan.add(
        Task::new("forgejo/dns", "Point the name at the workers on Cloudflare")
            .tags(&["git", "dns"])
            .after(["forgejo/report"])
            .when(
                settings.dns_target.is_some(),
                "forgejo_dns_target is not set; the name is yours to point at the workers",
            )
            .run(move |ctx| async move {
                let host = s.host.as_deref().unwrap_or_default();
                let target = s.dns_target.as_deref().unwrap_or_default();
                dns(&ctx, host, target, &s.dns_zone).await
            }),
    );

    let vf = values_file.clone();
    plan.add(
        Task::new("forgejo/files", "Write the chart values")
            .tags(&["git"])
            .after(["forgejo/report"])
            .run(move |ctx| async move {
                let outcome = copy::content(&ctx, &values_yaml, &vf, Some(0o644), false).await?;
                ctx.log(&vf.display().to_string());
                Ok(outcome)
            }),
    );

    // Before the chart drops its Ingress: deleting it here touches the
    // Gateway, so cert-manager moves the certificate over.
    let c = cluster.clone();
    plan.add(
        Task::new("forgejo/traefik", "Delete what Traefik served Forgejo with")
            .tags(&["git"])
            .after(["forgejo/report"])
            .when(
                !cluster.traefik(),
                "Traefik still runs, and serves Forgejo until it is off",
            )
            .run(move |ctx| async move {
                let left = Leftovers {
                    namespace: NAMESPACE,
                    ingresses: &[RELEASE],
                    traefik: &[("middleware.traefik.io", TRAEFIK_REDIRECT)],
                    gateways: &[RELEASE],
                };
                forget_traefik(&ctx, &c, &left).await
            }),
    );

    let (c, s, vf) = (cluster.clone(), settings.clone(), values_file);
    plan.add(
        Task::new("forgejo/install", "Install Forgejo with helm")
            .tags(&["git"])
            .after([
                "forgejo/admin",
                "forgejo/oidc",
                "forgejo/files",
                "forgejo/traefik",
                // cert-manager asks Let's Encrypt as soon as the Gateway is
                // there, so the name has to resolve by then.
                "forgejo/dns",
                // Its volume needs the driver and the storage class.
                "hcloud_csi/storage-classes",
                // Its Gateway needs the class.
                envoy_gateway::READY,
                // The gate's certificate comes from the mesh's CA.
                "mesh/ca",
            ])
            .run(move |ctx| async move { install(&ctx, &c, &s, &vf).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/kernel",
            "Run Forgejo on gVisor's kernel, not the node's",
        )
        .tags(&["git", "sandbox", "security"])
        .after(["forgejo/install", sandbox::READY])
        .run(move |ctx| async move { kernel(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/verify",
            "Check Forgejo runs on its Hetzner Volume and has its certificate",
        )
        .tags(&["git"])
        .after(["forgejo/kernel"])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/smtp",
            "Keep the password of the mail account notifications go out from in forgejo/forgejo-smtp",
        )
        .tags(&["git"])
        .after(["forgejo/install"])
        .when(
            settings.mail_from.is_some() && settings.smtp_password.is_some(),
            "FORGEJO_SMTP_PASSWORD is not set; the mail password stays as it is",
        )
        .run(move |ctx| async move { smtp(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/site-admin",
            "Make forgejo_admin's account from the issuer the site admin",
        )
        .tags(&["git"])
        .after(["forgejo/verify"])
        .when(
            settings.oidc.is_some() && settings.admin.is_some(),
            "forgejo_oidc or forgejo_admin is not set",
        )
        .run(move |ctx| async move { site_admin(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/uncapped",
            "Give forgejo_admin and forgejo_uncapped no quota",
        )
        .tags(&["git"])
        // A new admin's account is in the group as soon as it is an admin.
        .after(["forgejo/site-admin"])
        .when(
            !settings.uncapped().is_empty(),
            "forgejo_admin and forgejo_uncapped are empty",
        )
        .run(move |ctx| async move { uncap(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/private",
            "Make every account private, the ones from before too",
        )
        .tags(&["git"])
        .after(["forgejo/verify"])
        .run(move |ctx| async move { private_accounts(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/no-dependencies",
            "Turn off issue dependencies in every repository, the ones from before too",
        )
        .tags(&["git"])
        .after(["forgejo/verify"])
        .run(move |ctx| async move { no_dependencies(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "forgejo/patch",
            "Check Forgejo runs the latest patch release of its version",
        )
        .tags(&["git"])
        .after(["forgejo/verify"])
        .run(move |ctx| async move { patch(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.host.is_some(),
        &unset(cluster, "forgejo_host", "git.example.com"),
    );
    Ok(())
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let host = s.host.clone().unwrap_or_default();
    ctx.note(&format!(
        "https://{host}, {} on {} (claim {NAMESPACE}/{CLAIM})",
        s.size, s.class
    ));
    let admin = s.admin.as_deref().unwrap_or_default();
    ctx.note(&match &s.oidc {
        Some(issuer) if s.admin.is_some() => format!(
            "logins and accounts come only from {issuer}; its account {admin} is the site admin"
        ),
        Some(issuer) => format!(
            "logins and accounts come only from {issuer}; nobody is the site admin \
             (set forgejo_admin to an account there)"
        ),
        None => format!(
            "nobody signs up; the admin {admin} <{}> makes the accounts (or set forgejo_oidc)",
            s.admin_email
        ),
    });
    let limit = match s.repo_limit {
        -1 => "any number of repositories".to_string(),
        n => format!("{n} repositories"),
    };
    ctx.note(&format!(
        "an account has {limit} and {} quota; only admins make organizations; \
         no quota for {}",
        s.quota,
        s.uncapped().join(", ")
    ));
    ctx.note(
        "every account is private, forks and all; a new repository is private, \
         and only an admin makes one public",
    );
    ctx.note(&format!(
        "attachments on issues and comments: screenshots and text, {ATTACHMENT_MAX_MB}MiB \
         a file at most; anyone can report spam to the admins"
    ));
    ctx.note(&match s.ssh_port {
        Some(port) => format!("git over SSH: ssh://git@{host}:{port}/<owner>/<repo>.git"),
        None => "git over SSH is off; set forgejo_ssh_port to turn it on".into(),
    });

    match &s.mail_from {
        None => ctx.note("mail is off: no notifications (set forgejo_mail_from)"),
        Some(from) => {
            let have = s.smtp_password.is_some()
                || secret_field(cluster, NAMESPACE, SMTP_SECRET, SMTP_KEY)
                    .await
                    .is_some();
            ctx.note(&if have {
                format!(
                    "mails go out from {from} through {}:{}",
                    s.smtp_host, s.smtp_port
                )
            } else {
                format!(
                    "no mail goes out until {NAMESPACE}/{SMTP_SECRET} has the password of {from}: \
                     run again with {SMTP_PASSWORD}"
                )
            });
        }
    }

    let mut problems = Vec::new();
    let class_known = cluster.storage_classes.iter().any(|c| c.name == s.class);
    // hcloud_csi makes `hcloud-volumes` in the same run.
    if !class_known && s.class != GENERIC_CLASS {
        problems.push(format!("the storage class {} does not exist", s.class));
    }
    if let Some(class) = cluster.storage_classes.iter().find(|c| c.name == s.class)
        && class.provisioner != DRIVER
    {
        ctx.note(&format!(
            "{} is provisioned by {}, not the Hetzner CSI driver",
            s.class, class.provisioner
        ));
    }

    let (usable, place) =
        volume_workers(ctx, cluster, &s.class, class_known, (NAMESPACE, CLAIM)).await?;
    match usable.len() {
        0 => problems.push(format!(
            "Forgejo runs on Hetzner Cloud workers only, and there is none{place}: \
             add a worker there, or pick a class in a location that has one \
             (forgejo_storage_class)"
        )),
        1 => ctx.note(&format!(
            "warning: {} is the only worker{place}: if it goes down, Forgejo waits for it, \
             since its volume never leaves that location",
            usable[0]
        )),
        _ => ctx.note(&format!(
            "runs on the workers{place}: {}",
            usable.join(", ")
        )),
    }

    let issuer = kubectl(ctx, cluster)
        .args(["get", "clusterissuer", ISSUER, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !issuer.success() {
        ctx.note(&format!(
            "there is no ClusterIssuer {ISSUER} yet, so no certificate until there is \
             (lib/infra/bootstrap.sh adds it)"
        ));
    }

    // forgejo/dns sees to the name when it manages the record.
    if s.dns_target.is_none() {
        check_resolves(ctx, cluster, &host).await?;
    }

    if problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!("fix these first:\n- {}", problems.join("\n- "))
}

/// The Hetzner Cloud workers a pod with a volume in `class` can run on, and
/// " in <location>" when the class keeps its volumes in one.
pub(super) async fn volume_workers(
    ctx: &Ctx,
    cluster: &Cluster,
    class: &str,
    class_known: bool,
    (namespace, claim): (&str, &str),
) -> Result<(Vec<String>, String)> {
    // Where the claim's volume is, once it has one: a volume moved to
    // another location (`uz kube volume move`) keeps its claim's class.
    let bound = get_json(
        ctx,
        cluster,
        &["-n", namespace, "get", "pvc", claim, "--ignore-not-found"],
    )
    .await
    .ok()
    .and_then(|c| c["spec"]["volumeName"].as_str().map(str::to_string));
    let volume_location = match bound {
        Some(pv) => get_json(ctx, cluster, &["get", "pv", &pv, "--ignore-not-found"])
            .await
            .ok()
            .and_then(|pv| crate::kube::volume::place_of(&pv))
            .filter(|(key, _)| key == TOPOLOGY_KEY)
            .map(|(_, location)| location),
        None => None,
    };
    // Else the location the class keeps its volumes in; on the first run
    // hcloud-volumes doesn't exist yet, and the scheduler picks a worker in
    // the primary location.
    let class_location = if volume_location.is_some() {
        volume_location
    } else if class_known {
        let class = get_json(ctx, cluster, &["get", "storageclass", class]).await?;
        class["allowedTopologies"][0]["matchLabelExpressions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| e["key"] == TOPOLOGY_KEY)
            .and_then(|e| e["values"][0].as_str())
            .map(str::to_string)
    } else {
        None
    };
    let usable = cluster
        .nodes
        .iter()
        // The ingress zone runs the Envoys alone.
        .filter(|n| !n.control_plane && !n.ingress() && n.label(PROVIDER_KEY) == Some(PROVIDER))
        .filter(|n| match &class_location {
            Some(loc) => worker_location(n) == Some(loc.as_str()),
            None => true,
        })
        .map(|n| n.name.clone())
        .collect();
    let place = class_location
        .as_deref()
        .map(|l| format!(" in {l}"))
        .unwrap_or_default();
    Ok((usable, place))
}

/// Notes when `host` does not resolve to a node.
pub(super) async fn check_resolves(ctx: &Ctx, cluster: &Cluster, host: &str) -> Result<()> {
    let lookup = host.to_string();
    let resolved: Vec<IpAddr> = tokio::task::spawn_blocking(move || {
        (lookup.as_str(), 443)
            .to_socket_addrs()
            .map(|addrs| addrs.map(|a| a.ip()).collect())
            .unwrap_or_default()
    })
    .await?;
    let node_ips: Vec<&str> = cluster
        .nodes
        .iter()
        .flat_map(|n| n.addresses.iter().map(String::as_str))
        .collect();
    if resolved.is_empty() {
        ctx.note(&format!(
            "{host} does not resolve; point it at the workers: lib/infra/dns.sh {host}"
        ));
    } else if !resolved
        .iter()
        .any(|ip| node_ips.contains(&ip.to_string().as_str()))
    {
        ctx.note(&format!(
            "{host} resolves to {}, none of them a node; lib/infra/dns.sh {host} fixes it \
             (unless a proxy is in front)",
            resolved
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(())
}

/// Keeps `host` a CNAME to `target` on Cloudflare, the only record for
/// that name in `zone`, then waits until public DNS follows it.
pub(super) async fn dns(ctx: &Ctx, host: &str, target: &str, zone: &str) -> Result<Outcome> {
    let cf = Cloudflare::from_env()?;
    // A CNAME to a name that resolves nowhere would only take the host down.
    let want = cloudflare::resolve(target).await?;
    if want.is_empty() {
        bail!("{target} does not resolve, so neither would {host}; lib/infra/dns.sh {target}");
    }

    let zone_id = cf.zone_id(zone).await?;
    let records = cf.records(&zone_id, host).await?;
    let wanted = |r: &Value| {
        r["type"] == "CNAME"
            && r["proxied"] == false
            && r["content"]
                .as_str()
                .is_some_and(|c| c.trim_end_matches('.').eq_ignore_ascii_case(target))
    };
    let keep = records.iter().find(|r| wanted(r)).cloned();
    // A CNAME can't share its name, and the old ones point elsewhere.
    let stale: Vec<&Value> = records
        .iter()
        .filter(|r| matches!(r["type"].as_str(), Some("A" | "AAAA" | "CNAME")))
        .filter(|r| keep.as_ref().is_none_or(|k| k["id"] != r["id"]))
        .collect();

    let mut outcome = Outcome::Ok;
    for r in &stale {
        let id = r["id"].as_str().unwrap_or_default();
        let what = format!(
            "{} {host} -> {}",
            r["type"].as_str().unwrap_or("?"),
            r["content"].as_str().unwrap_or("?")
        );
        if !ctx.check() {
            cf.delete(&zone_id, id).await?;
        }
        ctx.log(&format!("removed {what}"));
        outcome = Outcome::Changed;
    }
    if keep.is_none() {
        // Not proxied: the edge answers Let's Encrypt itself, as for the
        // other names.
        let record = json!({
            "type": "CNAME",
            "name": host,
            "content": target,
            "proxied": false,
            "ttl": 60,
        });
        if !ctx.check() {
            cf.create(&zone_id, &record).await?;
        }
        ctx.log(&format!("CNAME {host} -> {target} (new)"));
        outcome = Outcome::Changed;
    }
    if ctx.check() {
        return Ok(outcome);
    }

    for _ in 0..60 {
        if cloudflare::resolve(host).await? == want {
            ctx.log(&format!("{host} resolves to the workers"));
            return Ok(outcome);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    bail!("public DNS still does not resolve {host} like {target} after 5 minutes")
}

/// A node's Hetzner location, as hcloud_csi labels it.
fn worker_location(node: &Node) -> Option<&str> {
    node.label(LOCATION_LABEL).or(node.label(TOPOLOGY_KEY))
}

async fn admin(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", ADMIN_SECRET, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if found.success() {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let password = password::generate(
        32,
        Charset {
            letters: true,
            digits: true,
            symbols: false,
        },
    )?;
    // `create`, not `apply`: apply would keep a copy of the password in the
    // last-applied annotation.
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": ADMIN_SECRET, "namespace": NAMESPACE},
        "stringData": {"username": s.admin, "password": password},
    });
    kubectl(ctx, cluster)
        .args(["create", "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// Keeps the mail password of this run in forgejo/forgejo-smtp, and
/// restarts Forgejo when it changed, so app.ini gets it.
async fn smtp(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let Some(password) = &s.smtp_password else {
        return Ok(Outcome::Ok);
    };
    if secret_field(cluster, NAMESPACE, SMTP_SECRET, SMTP_KEY)
        .await
        .as_ref()
        == Some(password)
    {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": SMTP_SECRET, "namespace": NAMESPACE},
        "stringData": {SMTP_KEY: password},
    });
    // `create` or `replace`, never `apply`, which would keep a copy of the
    // password in the last-applied annotation.
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", SMTP_SECRET, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    let verb = if found.success() { "replace" } else { "create" };
    kubectl(ctx, cluster)
        .args([verb, "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "rollout", "restart", "deployment", RELEASE])
        .output()
        .await?;
    ctx.log(&format!(
        "{NAMESPACE}/{SMTP_SECRET} has the password of {}; Forgejo restarts with it",
        s.mail_from.as_deref().unwrap_or_default()
    ));
    Ok(Outcome::Changed)
}

/// Forgejo's client with the issuer: its secret made once, in
/// forgejo/forgejo-oauth-uzcode, and handed to the issuer with the address
/// to send people back to, as the `forgejo` key of its oidc-clients secret.
async fn oidc_client(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    keep_client(
        ctx,
        cluster,
        OIDC_CLIENT_ID,
        NAMESPACE,
        OAUTH_SECRET,
        |secret| json!({"key": OIDC_CLIENT_ID, "secret": secret}),
        json!({"redirect_uris": [s.callback()], "permission": OIDC_PERMISSION}),
    )
    .await
}

async fn install(
    ctx: &Ctx,
    cluster: &Cluster,
    s: &Settings,
    values_file: &Path,
) -> Result<Outcome> {
    let list = helm(ctx, cluster)
        .args([
            "list",
            "-n",
            NAMESPACE,
            "--filter",
            &format!("^{RELEASE}$"),
            "-o",
            "json",
        ])
        .read_only()
        .output()
        .await?;
    let releases: Vec<Value> = serde_json::from_str(&list.stdout)?;
    let deployed = releases.first().is_some_and(|r| {
        r["status"] == "deployed" && r["chart"] == format!("forgejo-{}", s.version)
    });
    // A claim can't shrink: one bigger than forgejo_size keeps its size.
    let claim = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "pvc", CLAIM])
        .args(["-o", "jsonpath={.spec.resources.requests.storage}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    let current = claim.stdout.trim();
    let kept = (claim.success() && bytes(current) > bytes(&s.size)).then(|| current.to_string());
    let mut values = s.values();
    if let Some(size) = &kept {
        ctx.note(&format!(
            "{CLAIM} keeps its {size}: a volume grows, never shrinks, so forgejo_size={} \
             only applies to a new one",
            s.size
        ));
        values["persistence"]["size"] = json!(size);
    }
    if deployed {
        let got = helm(ctx, cluster)
            .args(["get", "values", RELEASE, "-n", NAMESPACE, "-o", "json"])
            .read_only()
            .output()
            .await?;
        let got: Value = serde_json::from_str(&got.stdout)?;
        if got == values {
            return traefik_middleware(ctx, cluster).await;
        }
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    // ServiceLB's pods hold the port until the chart's LoadBalancer is gone.
    if !s.traefik && s.ssh_port.is_some() {
        release_lb(ctx, cluster, NAMESPACE, SSH_SERVICE).await?;
    }
    let installed = helm(ctx, cluster)
        .args([
            "upgrade",
            "--install",
            RELEASE,
            CHART,
            "-n",
            NAMESPACE,
            "--version",
            &s.version,
        ])
        .arg("-f")
        .arg(values_file.display().to_string())
        .args(
            kept.iter()
                .flat_map(|size| ["--set-string".into(), format!("persistence.size={size}")]),
        )
        // The first start attaches a new volume and migrates the database.
        .args(["--wait", "--timeout", "10m"])
        .output()
        .await;
    if let Err(err) = installed {
        bail!("{err:#}\n\n{}", logs(ctx, cluster).await);
    }
    traefik_middleware(ctx, cluster).await?;
    Ok(Outcome::Changed)
}

/// Puts Forgejo's pod on its RuntimeClass, or back on runc without one.
/// The chart has no value for it, so it goes on the Deployment after helm,
/// which leaves it there on later upgrades: the field was never helm's.
/// `forgejo/verify` waits for the pod it starts.
async fn kernel(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let got = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "deployment", RELEASE])
        .args(["-o", "jsonpath={.spec.template.spec.runtimeClassName}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    let want = s.runtime_class.as_deref().unwrap_or_default();
    let what = |class: &str| match class {
        "" => "runc".to_string(),
        class => format!("RuntimeClass {class}"),
    };
    if got.success() && got.stdout.trim() == want {
        ctx.log(&format!("Forgejo runs on {}", what(want)));
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    if !got.success() {
        bail!(
            "deployment/{RELEASE} isn't there: {}",
            got.combined().trim()
        );
    }
    kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "patch",
            "deployment",
            RELEASE,
            "--type",
            "merge",
        ])
        .args(["-p", &kernel_patch(s.runtime_class.as_deref()).to_string()])
        .output()
        .await?;
    ctx.log(&format!(
        "Forgejo moves from {} to {}",
        what(got.stdout.trim()),
        what(want)
    ));
    Ok(Outcome::Changed)
}

/// The merge patch that puts Forgejo's pod on `class`; `None` takes it off.
fn kernel_patch(class: Option<&str>) -> Value {
    json!({"spec": {"template": {"spec": {"runtimeClassName": class}}}})
}

/// The redirect the chart's Ingress names, while Traefik runs. Not in the
/// chart's extraDeploy: once Traefik is off its CRD is gone, and helm can't
/// upgrade a release whose last manifest has a kind the cluster doesn't know.
async fn traefik_middleware(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    if !cluster.traefik() {
        return Ok(Outcome::Ok);
    }
    let list = json!({"apiVersion": "v1", "kind": "List", "items": [traefik_redirect(NAMESPACE)]});
    apply(ctx, cluster, &list.to_string()).await
}

/// git over SSH on the edge: `port` passed through to the gate's SSH door,
/// on the web's Service, where the Envoys present their certificate.
fn ssh_objects(port: u16) -> Vec<Value> {
    let ports = [Port {
        name: "ssh",
        port,
        to: SSH_DOOR,
        udp: false,
    }];
    Passthrough {
        namespace: NAMESPACE,
        name: SSH_SERVICE,
        service: HTTP_SERVICE,
        ports: &ports,
        proxy_protocol: false,
    }
    .objects()
}

/// The bytes in a Kubernetes quantity like `10Gi`, `20G` or `512Mi`.
pub(super) fn bytes(quantity: &str) -> Option<u128> {
    let q = quantity.trim();
    let split = q.find(|c: char| !c.is_ascii_digit()).unwrap_or(q.len());
    let (n, unit) = q.split_at(split);
    let mult: u128 = match unit {
        "" => 1,
        "Ki" => 1 << 10,
        "Mi" => 1 << 20,
        "Gi" => 1 << 30,
        "Ti" => 1 << 40,
        "k" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        _ => return None,
    };
    Some(n.parse::<u128>().ok()? * mult)
}

/// The tail of Forgejo's logs and the claim's events, for a failure message.
async fn logs(ctx: &Ctx, cluster: &Cluster) -> String {
    let mut text = String::new();
    for args in [
        vec![
            "logs",
            "deployment/forgejo",
            "--all-containers",
            "--tail=30",
        ],
        vec!["describe", "pvc", CLAIM],
    ] {
        let out = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE])
            .args(args.iter().copied())
            .any_code()
            .read_only()
            .output()
            .await;
        if let Ok(out) = out {
            text.push_str(&format!(
                "kubectl {}:\n{}\n",
                args.join(" "),
                out.combined().trim_end()
            ));
        }
    }
    text
}

async fn verify(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once it is installed".into()));
    }
    let mut problems = Vec::new();
    let rollout = kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "rollout",
            "status",
            "deployment/forgejo",
            "--timeout=300s",
        ])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !rollout.success() {
        problems.push(format!(
            "deployment/forgejo is not ready: {}",
            rollout.combined().trim()
        ));
    }

    let claim = get_json(ctx, cluster, &["-n", NAMESPACE, "get", "pvc", CLAIM]).await?;
    let class = claim["spec"]["storageClassName"]
        .as_str()
        .unwrap_or_default();
    if class != s.class {
        problems.push(format!(
            "the claim {CLAIM} is in class {class}, not {}; a claim's class can't change, \
             so move the data to a new claim or set forgejo_storage_class={class}",
            s.class
        ));
    }
    if claim["status"]["phase"] != "Bound" {
        problems.push(format!(
            "the claim {CLAIM} is {}, not Bound",
            claim["status"]["phase"].as_str().unwrap_or("unknown")
        ));
    } else if let Some(pv) = claim["spec"]["volumeName"].as_str() {
        let volume = get_json(ctx, cluster, &["get", "pv", pv]).await?;
        let driver = volume["spec"]["csi"]["driver"].as_str().unwrap_or("none");
        if driver != DRIVER && s.class == GENERIC_CLASS {
            problems.push(format!("the volume {pv} comes from {driver}, not {DRIVER}"));
        } else {
            ctx.log(&format!(
                "data on {pv} ({}, {driver})",
                volume["spec"]["capacity"]["storage"]
                    .as_str()
                    .unwrap_or("?")
            ));
        }
    }

    let host = s.host.as_deref().unwrap_or_default();
    let cert = kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "get",
            "certificate",
            TLS_SECRET,
            "-o",
            "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}",
        ])
        .any_code()
        .read_only()
        .output()
        .await?;
    if cert.stdout.trim() != "True" {
        ctx.note(&format!(
            "the certificate for {host} is not ready yet; once DNS points at the workers \
             and the {ISSUER} ClusterIssuer exists, cert-manager gets it \
             (kubectl -n {NAMESPACE} describe certificate {TLS_SECRET})"
        ));
    }

    // The limits on the edge are only there once Envoy Gateway took them.
    for (kind, name) in [
        ("backendtrafficpolicy", RELEASE),
        ("backendtrafficpolicy", LONG_ROUTE),
        ("backendtrafficpolicy", ATTACHMENT_ROUTE),
        ("clienttrafficpolicy", CLIENT_POLICY),
    ] {
        let why = match get_json(ctx, cluster, &["-n", NAMESPACE, "get", kind, name]).await {
            Ok(policy) => envoy_gateway::policy_refused(&policy),
            Err(e) => Some(format!("{e:#}")),
        };
        if let Some(why) = why {
            problems.push(format!("the {kind} {name} isn't in force: {why}"));
        }
    }

    if !problems.is_empty() {
        bail!("{}\n\n{}", problems.join("\n"), logs(ctx, cluster).await);
    }
    ctx.log(&format!("https://{host} is up"));
    if let Some(issuer) = &s.oidc {
        ctx.note(&format!("log in with {issuer}"));
    } else {
        ctx.note(&format!(
            "log in as {}: kubectl -n {NAMESPACE} get secret {ADMIN_SECRET} \
             -o jsonpath='{{.data.password}}' | base64 -d",
            s.admin.as_deref().unwrap_or_default()
        ));
    }
    Ok(Outcome::Ok)
}

/// `forgejo` on the command line of the running pod.
pub(super) async fn forgejo(
    ctx: &Ctx,
    cluster: &Cluster,
    args: &[&str],
    read_only: bool,
) -> Result<String> {
    let cmd = kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "exec",
            "deploy/forgejo",
            "-c",
            "forgejo",
            "--",
            "forgejo",
        ])
        .args(args.iter().copied());
    let cmd = if read_only { cmd.read_only() } else { cmd };
    Ok(cmd.output().await?.stdout)
}

/// The usernames in `forgejo admin user list`'s table, which may have log
/// lines above it.
pub(super) fn usernames(table: &str) -> Vec<String> {
    table
        .lines()
        .skip_while(|l| {
            let mut words = l.split_whitespace();
            !(words.next() == Some("ID") && words.next() == Some("Username"))
        })
        .skip(1)
        .filter_map(|l| l.split_whitespace().nth(1).map(str::to_lowercase))
        .collect()
}

/// Makes `forgejo_admin`, an account the issuer made, the site admin.
/// Forgejo's command line can't change an account, so a local admin made
/// for this alone does it over the API with a token, and goes again.
async fn site_admin(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let (Some(admin), Some(issuer)) = (s.admin.as_deref(), s.oidc.as_deref()) else {
        return Ok(Outcome::Ok);
    };
    let host = s.host.as_deref().unwrap_or_default();
    let name = admin.to_lowercase();
    let list = |admins: bool| async move {
        let mut args = vec!["admin", "user", "list"];
        if admins {
            args.push("--admin");
        }
        forgejo(ctx, cluster, &args, true)
            .await
            .map(|t| usernames(&t))
    };
    if list(true).await?.contains(&name) {
        return Ok(Outcome::Ok);
    }
    if !list(false).await?.contains(&name) {
        ctx.note(&format!(
            "{admin} has no account yet: log in once at https://{host} with {issuer}, \
             then run this again to make it the site admin"
        ));
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    with_admin_token(ctx, cluster, host, async |token| {
        promote(host, token, admin).await
    })
    .await?;
    ctx.log(&format!("{admin} is the site admin"));
    Ok(Outcome::Changed)
}

/// Runs `job` with the API token of a local admin made for it alone, which
/// goes again afterwards, and its token with it: Forgejo's command line
/// can't change an account or a quota, its API can.
async fn with_admin_token<T>(
    ctx: &Ctx,
    cluster: &Cluster,
    host: &str,
    job: impl AsyncFnOnce(&str) -> Result<T>,
) -> Result<T> {
    let helper = format!(
        "uz-admin-{}",
        password::generate(
            8,
            Charset {
                letters: true,
                digits: true,
                symbols: false,
            },
        )?
        .to_lowercase()
    );
    let email = format!("{helper}@{host}");
    forgejo(
        ctx,
        cluster,
        &[
            "admin",
            "user",
            "create",
            "--username",
            &helper,
            "--email",
            &email,
            "--random-password",
            "--admin",
            "--must-change-password=false",
        ],
        false,
    )
    .await?;
    let done = async {
        let out = forgejo(
            ctx,
            cluster,
            &[
                "admin",
                "user",
                "generate-access-token",
                "--username",
                &helper,
                "--token-name",
                "uz",
                "--scopes",
                "write:admin,read:user,write:repository",
                "--raw",
            ],
            false,
        )
        .await?;
        let token = out.lines().rev().map(str::trim).find(|l| !l.is_empty());
        let token = token.ok_or_else(|| anyhow::anyhow!("forgejo printed no access token"))?;
        job(token).await
    }
    .await;
    // Its token goes with it.
    let deleted = forgejo(
        ctx,
        cluster,
        &["admin", "user", "delete", "--username", &helper],
        false,
    )
    .await;
    let done = done?;
    deleted?;
    Ok(done)
}

/// Puts `s.uncapped()` in the quota group with no cap. A ConfigMap keeps
/// who is in it already, so a run with nothing new makes no helper admin
/// and a check run needs no token.
async fn uncap(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let want = s.uncapped();
    let map = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "configmap", UNCAPPED_MAP])
        .args(["-o", "jsonpath={.data.names}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    let have: Vec<String> = map
        .stdout
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let new: Vec<&String> = want
        .iter()
        .filter(|n| !have.contains(&n.to_lowercase()))
        .collect();
    if new.is_empty() {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let host = s.host.as_deref().unwrap_or_default();
    let missing = with_admin_token(ctx, cluster, host, async |token| {
        uncapped_group(host, token).await?;
        let mut missing = Vec::new();
        for name in &new {
            if !add_to_uncapped(host, token, name).await? {
                missing.push(name.to_string());
            }
        }
        Ok(missing)
    })
    .await?;
    for name in &missing {
        ctx.note(&format!(
            "{name} has no account or organization yet; it gets no quota on a run after it does"
        ));
    }
    let names: Vec<&String> = want.iter().filter(|n| !missing.contains(n)).collect();
    let manifest = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": UNCAPPED_MAP, "namespace": NAMESPACE},
        "data": {"names": names.iter().map(|n| n.as_str()).collect::<Vec<_>>().join("\n")},
    });
    apply(ctx, cluster, &manifest.to_string()).await?;
    for name in new.iter().filter(|n| !missing.contains(n)) {
        ctx.log(&format!("{name} has no quota"));
    }
    Ok(Outcome::Changed)
}

/// Makes every account private. One made now is private from the start and
/// can't change back, so only the ones from before need it: this goes
/// through them once, and a ConfigMap says it did, so a later run makes no
/// helper admin and a check run needs no token.
async fn private_accounts(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let map = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "configmap", PRIVATE_MAP])
        .args(["-o", "jsonpath={.data.accounts}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if map.stdout.trim() == "private" {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let host = s.host.as_deref().unwrap_or_default();
    let made = with_admin_token(ctx, cluster, host, async |token| {
        make_private(host, token).await
    })
    .await?;
    let manifest = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": PRIVATE_MAP, "namespace": NAMESPACE},
        "data": {"accounts": "private"},
    });
    apply(ctx, cluster, &manifest.to_string()).await?;
    for name in &made {
        ctx.log(&format!("{name} is private"));
    }
    Ok(Outcome::Changed)
}

/// Makes each account that isn't private private; the names it changed.
async fn make_private(host: &str, token: &str) -> Result<Vec<String>> {
    let mut accounts = Vec::new();
    for page in 1.. {
        let url = format!("https://{host}/api/v1/admin/users?page={page}&limit=50");
        let (status, body) = api(reqwest::Method::GET, &url, token, None).await?;
        if !status.is_success() {
            bail!("GET {url}: HTTP {status}: {body}");
        }
        match body.as_array() {
            Some(users) if !users.is_empty() => accounts.extend(users.iter().cloned()),
            _ => break,
        }
    }
    let mut made = Vec::new();
    for user in accounts.iter().filter(|u| u["visibility"] != "private") {
        let name = user["login"].as_str().unwrap_or_default();
        let url = format!("https://{host}/api/v1/admin/users/{name}");
        // The API wants the login source with every change.
        let body = json!({
            "visibility": "private",
            "login_name": user["login_name"],
            "source_id": user["source_id"],
        });
        let (status, reply) = api(reqwest::Method::PATCH, &url, token, Some(&body)).await?;
        if !status.is_success() || reply["visibility"] != "private" {
            bail!("PATCH {url}: HTTP {status}: {reply}");
        }
        made.push(name.to_string());
    }
    Ok(made)
}

/// Turns off issue dependencies in every repository. A new one has them off
/// from the start, and the theme hides the setting, so only the ones from
/// before need it: this goes through them once, and a ConfigMap says it
/// did, so a later run makes no helper admin and a check run needs no token.
async fn no_dependencies(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let map = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "configmap", NO_DEPENDENCIES_MAP])
        .args(["-o", "jsonpath={.data.dependencies}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if map.stdout.trim() == "off" {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let host = s.host.as_deref().unwrap_or_default();
    let turned = with_admin_token(ctx, cluster, host, async |token| {
        turn_off_dependencies(host, token).await
    })
    .await?;
    let manifest = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": NO_DEPENDENCIES_MAP, "namespace": NAMESPACE},
        "data": {"dependencies": "off"},
    });
    apply(ctx, cluster, &manifest.to_string()).await?;
    for name in &turned {
        ctx.log(&format!("{name} has no issue dependencies"));
    }
    Ok(Outcome::Changed)
}

/// Turns issue dependencies off in each repository that has them on; the
/// names it changed. An admin's search finds every repository, private
/// ones too.
async fn turn_off_dependencies(host: &str, token: &str) -> Result<Vec<String>> {
    let mut repos = Vec::new();
    for page in 1.. {
        let url = format!("https://{host}/api/v1/repos/search?page={page}&limit=50");
        let (status, body) = api(reqwest::Method::GET, &url, token, None).await?;
        if !status.is_success() {
            bail!("GET {url}: HTTP {status}: {body}");
        }
        match body["data"].as_array() {
            Some(found) if !found.is_empty() => repos.extend(found.iter().cloned()),
            _ => break,
        }
    }
    let mut turned = Vec::new();
    for repo in repos.iter().filter(|r| depends(r)) {
        let name = repo["full_name"].as_str().unwrap_or_default();
        let url = format!("https://{host}/api/v1/repos/{name}");
        let body = json!({"internal_tracker": without_dependencies(&repo["internal_tracker"])});
        let (status, reply) = api(reqwest::Method::PATCH, &url, token, Some(&body)).await?;
        if !status.is_success() || depends(&reply) {
            bail!("PATCH {url}: HTTP {status}: {reply}");
        }
        turned.push(name.to_string());
    }
    Ok(turned)
}

/// Whether a repository from the API has Forgejo's issues with
/// dependencies on.
fn depends(repo: &Value) -> bool {
    repo["has_issues"] == true && repo["internal_tracker"]["enable_issue_dependencies"] == true
}

/// A repository's issue settings with dependencies off and the rest as they
/// are: the API sets them all at once.
fn without_dependencies(tracker: &Value) -> Value {
    json!({
        "enable_time_tracker": tracker["enable_time_tracker"].as_bool().unwrap_or(false),
        "allow_only_contributors_to_track_time":
            tracker["allow_only_contributors_to_track_time"].as_bool().unwrap_or(true),
        "enable_issue_dependencies": false,
    })
}

/// A call to Forgejo's API with an admin's token: its status and body.
async fn api(
    method: reqwest::Method,
    url: &str,
    token: &str,
    body: Option<&Value>,
) -> Result<(reqwest::StatusCode, Value)> {
    let auth = format!("token {token}");
    let reply = cloudflare::send(&format!("{method} {url}"), || {
        let r = cloudflare::client()
            .request(method.clone(), url)
            .header("Authorization", &auth);
        match body {
            Some(b) => r.json(b),
            None => r,
        }
    })
    .await?;
    let status = reply.status();
    let body = reply.json().await.unwrap_or(Value::Null);
    Ok((status, body))
}

/// Makes the quota group with no cap, unless it is there already.
async fn uncapped_group(host: &str, token: &str) -> Result<()> {
    let url = format!("https://{host}/api/v1/admin/quota/groups");
    let group = json!({
        "name": UNCAPPED,
        "rules": [{"name": UNCAPPED_RULE, "limit": -1, "subjects": ["size:all"]}],
    });
    let (status, body) = api(reqwest::Method::POST, &url, token, Some(&group)).await?;
    if !status.is_success() && status != reqwest::StatusCode::CONFLICT {
        bail!("POST {url}: HTTP {status}: {body}");
    }
    Ok(())
}

/// Puts the account or organization `name` in the group with no cap;
/// false when there is none by that name.
async fn add_to_uncapped(host: &str, token: &str, name: &str) -> Result<bool> {
    let url = format!("https://{host}/api/v1/admin/quota/groups/{UNCAPPED}/users/{name}");
    let (status, body) = api(reqwest::Method::PUT, &url, token, None).await?;
    match status {
        s if s.is_success() || s == reqwest::StatusCode::CONFLICT => Ok(true),
        reqwest::StatusCode::NOT_FOUND => Ok(false),
        s => bail!("PUT {url}: HTTP {s}: {body}"),
    }
}

/// The quota group with no room at all, and its one rule.
const NO_ROOM: &str = "no-room";

/// Leaves the account `name` no room for a repository of its own, a fork
/// included, which Forgejo's limit on their number doesn't hold for. What it
/// pushes elsewhere counts as the owner's there.
pub(super) async fn no_room(ctx: &Ctx, cluster: &Cluster, host: &str, name: &str) -> Result<()> {
    with_admin_token(ctx, cluster, host, async |token| {
        let groups = format!("https://{host}/api/v1/admin/quota/groups");
        let group = json!({
            "name": NO_ROOM,
            "rules": [{"name": NO_ROOM, "limit": 0, "subjects": ["size:all"]}],
        });
        let member = format!("{groups}/{NO_ROOM}/users/{name}");
        for (method, url, body) in [
            (reqwest::Method::POST, &groups, Some(&group)),
            (reqwest::Method::PUT, &member, None),
        ] {
            let (status, reply) = api(method.clone(), url, token, body).await?;
            if !status.is_success() && status != reqwest::StatusCode::CONFLICT {
                bail!("{method} {url}: HTTP {status}: {reply}");
            }
        }
        Ok(())
    })
    .await
}

/// A version like `15.0.13`, from `15.0.13`, `v15.0.13` or an image tag
/// like `15.0.13-rootless`.
fn version(text: &str) -> Option<(u64, u64, u64)> {
    let text = text.trim().trim_start_matches('v');
    let core = text.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let v = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(v)
}

/// The newest patch of `major.minor` among release tags.
fn newest_patch<'a>(
    tags: impl IntoIterator<Item = &'a str>,
    (major, minor): (u64, u64),
) -> Option<(u64, u64, u64)> {
    tags.into_iter()
        .filter_map(version)
        .filter(|v| (v.0, v.1) == (major, minor))
        .max()
}

/// The tags of the releases at `url` that are out: no drafts, no
/// pre-releases.
async fn release_tags(url: &str) -> Result<Vec<String>> {
    let reply = cloudflare::send(&format!("GET {url}"), || cloudflare::client().get(url)).await?;
    let status = reply.status();
    if !status.is_success() {
        bail!("GET {url}: HTTP {status}");
    }
    let releases: Vec<Value> = reply.json().await?;
    Ok(releases
        .iter()
        .filter(|r| r["draft"] != true && r["prerelease"] != true)
        .filter_map(|r| r["tag_name"].as_str().map(str::to_string))
        .collect())
}

/// The newest chart that ships Forgejo `want`, if one does yet.
async fn chart_for(want: (u64, u64, u64)) -> Result<Option<String>> {
    let tags = release_tags(&format!("{CHART_RELEASES}?limit=20")).await?;
    let mut charts: Vec<_> = tags
        .iter()
        .filter_map(|t| version(t).map(|v| (v, t)))
        .collect();
    charts.sort_by_key(|c| std::cmp::Reverse(c.0));
    for (v, tag) in charts {
        let url = format!("{CHART_RAW}/{tag}/Chart.yaml");
        let reply =
            cloudflare::send(&format!("GET {url}"), || cloudflare::client().get(&url)).await?;
        if !reply.status().is_success() {
            continue;
        }
        let chart: Value = serde_yaml::from_str(&reply.text().await?).unwrap_or(Value::Null);
        let app = chart["appVersion"].as_str().and_then(version);
        match app {
            Some(app) if app == want => return Ok(Some(format!("{}.{}.{}", v.0, v.1, v.2))),
            // Older charts ship older Forgejos.
            Some(app) if app < want && (app.0, app.1) == (want.0, want.1) => return Ok(None),
            _ => {}
        }
    }
    Ok(None)
}

/// Fails when code.forgejo.org has a newer patch release of the Forgejo
/// that runs, naming the chart that ships it.
async fn patch(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let image = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "deployment", RELEASE])
        .args([
            "-o",
            "jsonpath={.spec.template.spec.containers[?(@.name==\"forgejo\")].image}",
        ])
        .any_code()
        .read_only()
        .output()
        .await?;
    let tag = image.stdout.trim().rsplit(':').next().unwrap_or_default();
    let Some(running) = image.success().then(|| version(tag)).flatten() else {
        return Ok(Outcome::Skipped(
            "Forgejo doesn't run yet, or its image has no version".into(),
        ));
    };
    let tags = release_tags(&format!("{FORGEJO_RELEASES}?limit=50")).await?;
    let latest = newest_patch(tags.iter().map(String::as_str), (running.0, running.1));
    let show = |v: (u64, u64, u64)| format!("{}.{}.{}", v.0, v.1, v.2);
    let Some(latest) = latest.filter(|l| *l > running) else {
        ctx.log(&format!(
            "Forgejo {} is the latest {}.{}.x",
            show(running),
            running.0,
            running.1
        ));
        return Ok(Outcome::Ok);
    };
    let fix = match chart_for(latest).await? {
        Some(chart) if chart == s.version => {
            format!("chart {chart} has it: run uz kube sync -t forgejo")
        }
        Some(chart) => format!(
            "chart {chart} has it: bump CHART_VERSION in uz's forgejo role to {chart}, \
             or run with -e forgejo_version={chart}"
        ),
        None => "no chart ships it yet; run this again once one does".into(),
    };
    bail!(
        "Forgejo {} runs, and {} is out on code.forgejo.org: {fix}",
        show(running),
        show(latest)
    )
}

/// Sets the admin flag on `name` through Forgejo's API, keeping the login
/// source it has (the API wants it with every change).
async fn promote(host: &str, token: &str, name: &str) -> Result<()> {
    let auth = format!("token {token}");
    let url = format!("https://{host}/api/v1/users/{name}");
    let reply = cloudflare::send(&format!("GET {url}"), || {
        cloudflare::client()
            .get(&url)
            .header("Authorization", &auth)
    })
    .await?;
    let status = reply.status();
    let user: Value = reply.json().await?;
    if !status.is_success() {
        bail!("GET {url}: HTTP {status}: {user}");
    }
    let body = json!({
        "admin": true,
        "login_name": user["login_name"],
        "source_id": user["source_id"],
    });
    let url = format!("https://{host}/api/v1/admin/users/{name}");
    let reply = cloudflare::send(&format!("PATCH {url}"), || {
        cloudflare::client()
            .patch(&url)
            .header("Authorization", &auth)
            .json(&body)
    })
    .await?;
    let status = reply.status();
    let user: Value = reply.json().await.unwrap_or(Value::Null);
    if !status.is_success() || user["is_admin"] != true {
        bail!("PATCH {url}: HTTP {status}: {user}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(ssh_port: Option<u16>) -> Settings {
        Settings {
            host: Some("git.example.com".into()),
            old_hosts: Vec::new(),
            size: "10Gi".into(),
            class: GENERIC_CLASS.into(),
            admin: Some("uzcode".into()),
            admin_email: "admin@git.example.com".into(),
            ssh_port,
            version: CHART_VERSION.into(),
            traefik: false,
            dns_target: None,
            dns_zone: "example.com".into(),
            oidc: None,
            name: "uzcode".into(),
            mail_from: Some("git@example.com".into()),
            smtp_host: "mail.example.com".into(),
            smtp_port: 465,
            smtp_password: None,
            repo_limit: 5,
            quota: "1GiB".into(),
            uncapped: vec!["uzcode".into()],
            brand: BTreeMap::new(),
            rate_limit: RATE_LIMIT,
            rate_limit_expensive: RATE_LIMIT_EXPENSIVE,
            rate_limit_anonymous: RATE_LIMIT_ANONYMOUS,
            runtime_class: None,
        }
    }

    #[test]
    fn every_repository_is_packed_each_day() {
        let v = settings(None).values();
        let gc = &v["gitea"]["config"]["cron.git_gc_repos"];
        assert_eq!(gc["ENABLED"], true);
        assert_eq!(gc["SCHEDULE"], GC_SCHEDULE);
    }

    #[test]
    fn the_kernel_patch_puts_forgejo_on_its_class_or_takes_it_off() {
        let on = kernel_patch(Some("gvisor-hostnet"));
        assert_eq!(
            on["spec"]["template"]["spec"]["runtimeClassName"],
            "gvisor-hostnet"
        );
        // A merge patch's null removes the field: back on runc.
        let off = kernel_patch(None);
        assert!(off["spec"]["template"]["spec"]["runtimeClassName"].is_null());
        assert!(
            off["spec"]["template"]["spec"]
                .as_object()
                .unwrap()
                .contains_key("runtimeClassName")
        );
    }

    #[test]
    fn the_site_can_have_its_own_logo() {
        let mut s = settings(None);
        s.brand
            .insert("logo.svg".into(), b"<svg id=\"own\"/>".to_vec());
        s.brand.insert("favicon.png".into(), b"own".to_vec());
        let v = s.values();
        let brand = v["extraDeploy"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "ConfigMap" && o["metadata"]["name"] == BRAND)
            .unwrap();
        assert_eq!(brand["data"]["logo.svg"], "<svg id=\"own\"/>");
        assert_eq!(brand["data"]["favicon.svg"], ICON_SVG);
        assert_eq!(brand["binaryData"]["favicon.png"], "b3du");
        s.brand
            .insert(THEME_FILE.into(), b"<style>own</style>".to_vec());
        let v = s.values();
        let theme = v["extraDeploy"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "ConfigMap" && o["metadata"]["name"] == THEME)
            .unwrap();
        let own = theme["data"][THEME_FILE].as_str().unwrap();
        assert!(own.starts_with("<style>own</style>\n"));
        assert!(own.ends_with(UNUSED_TMPL));
        assert!(!own.contains(HEADER_TMPL));
        assert_eq!(
            v["gitea"]["podAnnotations"]["uzcode.ai/theme"],
            theme_version(own)
        );
        assert_ne!(theme_version(own), theme_version(&header(&BTreeMap::new())));
        assert!(
            brand["binaryData"]["logo.png"]
                .as_str()
                .unwrap()
                .starts_with("iVBOR")
        );
    }

    #[test]
    fn brand_takes_only_the_files_forgejo_knows() {
        let dir = std::env::temp_dir().join(format!("uz-forgejo-brand-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("logo.svg"), "<svg/>").unwrap();
        assert_eq!(read_brand(&dir).unwrap()["logo.svg"], b"<svg/>");
        std::fs::write(dir.join("logo.jpeg"), "x").unwrap();
        assert!(read_brand(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn caps_what_an_account_can_do() {
        for oidc in [None, Some("https://iam.example.com".to_string())] {
            let v = Settings {
                oidc,
                ..settings(None)
            }
            .values();
            let config = &v["gitea"]["config"];
            assert_eq!(
                config["service"]["DEFAULT_ALLOW_CREATE_ORGANIZATION"],
                false
            );
            assert_eq!(config["admin"]["DISABLE_REGULAR_ORG_CREATION"], true);
            assert_eq!(config["repository"]["MAX_CREATION_LIMIT"], 5);
            assert_eq!(config["repository"]["FORCE_PRIVATE"], true);
            assert_eq!(config["repository"]["DEFAULT_PRIVATE"], "private");
            assert_eq!(
                config["repository"]["DISABLED_REPO_UNITS"],
                "repo.projects,repo.wiki,repo.ext_wiki"
            );
            assert_eq!(config["service"]["DEFAULT_USER_VISIBILITY"], "private");
            assert_eq!(
                config["service"]["ALLOWED_USER_VISIBILITY_MODES"],
                "private"
            );
            assert_eq!(config["service"]["ENABLE_TIMETRACKING"], false);
            assert_eq!(config["service"]["DEFAULT_ENABLE_TIMETRACKING"], false);
            assert_eq!(config["service"]["DEFAULT_ENABLE_DEPENDENCIES"], false);
            assert_eq!(
                config["service"]["ALLOW_CROSS_REPOSITORY_DEPENDENCIES"],
                false
            );
            assert_eq!(config["quota"]["ENABLED"], true);
            assert_eq!(config["quota.default"]["TOTAL"], "1GiB");
            // Screenshots and text, small, on issues and comments.
            let types: Vec<&str> = config["attachment"]["ALLOWED_TYPES"]
                .as_str()
                .unwrap()
                .split(',')
                .collect();
            for ok in ["image/png", "image/jpeg", "text/plain", ".log", ".patch"] {
                assert!(types.contains(&ok), "{ok}");
            }
            for no in [".zip", ".gz", ".tgz", ".mp4", ".exe", ".html", ".svg"] {
                assert!(!types.contains(&no), "{no}");
            }
            assert!(
                types
                    .iter()
                    .all(|t| !t.ends_with("/*") && !t.starts_with("application/"))
            );
            assert_eq!(config["attachment"]["MAX_SIZE"], 4);
            assert_eq!(config["attachment"]["MAX_FILES"], 5);
            assert!(config.get("repository.release").is_none());
            assert_eq!(config["moderation"]["ENABLED"], true);
        }
        let s = Settings {
            admin: Some("Evgnomon".into()),
            uncapped: vec!["uzcode".into(), "evgnomon".into()],
            ..settings(None)
        };
        assert_eq!(s.uncapped(), ["Evgnomon", "uzcode"]);
        let none = Settings {
            admin: None,
            uncapped: vec![],
            ..settings(None)
        };
        assert!(none.uncapped().is_empty());
    }

    #[test]
    fn finds_the_newest_patch() {
        assert_eq!(version("15.0.13-rootless"), Some((15, 0, 13)));
        assert_eq!(version("v15.0.9"), Some((15, 0, 9)));
        assert_eq!(version("15.0.9+gitea-1.22.0"), Some((15, 0, 9)));
        assert_eq!(version("latest"), None);
        assert_eq!(version("15.0"), None);
        let tags = ["v17.0.3", "v15.0.13", "v16.0.7", "v15.0.9", "v15.0.12"];
        assert_eq!(newest_patch(tags, (15, 0)), Some((15, 0, 13)));
        assert_eq!(newest_patch(tags, (14, 0)), None);
    }

    #[test]
    fn mails_notifications() {
        let v = settings(None).values();
        let mailer = &v["gitea"]["config"]["mailer"];
        assert_eq!(mailer["ENABLED"], true);
        assert_eq!(mailer["PROTOCOL"], "smtps");
        assert_eq!(mailer["SMTP_ADDR"], "mail.example.com");
        assert_eq!(mailer["USER"], "git@example.com");
        assert_eq!(mailer["FROM"], "uzcode <git@example.com>");
        assert_eq!(mailer["PASSWD"], Value::Null);
        assert_eq!(v["gitea"]["config"]["service"]["ENABLE_NOTIFY_MAIL"], true);
        let env = &v["gitea"]["additionalConfigFromEnvs"][0];
        assert_eq!(env["name"], "FORGEJO__MAILER__PASSWD");
        assert_eq!(env["valueFrom"]["secretKeyRef"]["name"], SMTP_SECRET);

        let s = Settings {
            oidc: Some("https://iam.example.com".into()),
            smtp_port: 587,
            ..settings(None)
        };
        let v = s.values();
        assert_eq!(v["gitea"]["config"]["mailer"]["PROTOCOL"], "smtp");
        assert_eq!(v["gitea"]["config"]["service"]["ENABLE_NOTIFY_MAIL"], true);

        let off = Settings {
            mail_from: None,
            ..settings(None)
        };
        let v = off.values();
        assert_eq!(v["gitea"]["config"]["mailer"]["ENABLED"], false);
        assert_eq!(v["gitea"]["config"]["service"]["ENABLE_NOTIFY_MAIL"], false);
        assert_eq!(v["gitea"]["additionalConfigFromEnvs"], Value::Null);
    }

    #[test]
    fn wears_uzcode_colours() {
        let v = settings(None).values();
        assert_eq!(v["gitea"]["config"]["APP_NAME"], "uzcode");
        assert_eq!(v["gitea"]["config"]["server"]["LANDING_PAGE"], "login");
        assert_eq!(
            v["gitea"]["config"]["other"]["SHOW_FOOTER_POWERED_BY"],
            false
        );
        assert_eq!(v["gitea"]["config"]["other"]["SHOW_FOOTER_VERSION"], false);
        let brand = v["extraDeploy"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "ConfigMap" && o["metadata"]["name"] == BRAND)
            .unwrap();
        assert!(brand["data"]["logo.svg"].as_str().unwrap().contains("<svg"));
        assert_eq!(brand["data"]["favicon.svg"], brand["data"]["logo.svg"]);
        for png in ["logo.png", "favicon.png", "apple-touch-icon.png"] {
            assert!(
                brand["binaryData"][png]
                    .as_str()
                    .unwrap()
                    .starts_with("iVBOR")
            );
        }
        assert_eq!(v["extraVolumes"][0]["configMap"]["name"], BRAND);
        assert_eq!(v["extraContainerVolumeMounts"][0]["mountPath"], BRAND_DIR);
        let theme = v["extraDeploy"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "ConfigMap" && o["metadata"]["name"] == THEME)
            .unwrap();
        let header = theme["data"]["header.tmpl"].as_str().unwrap();
        assert!(header.contains(":root[data-theme=\"forgejo-dark\"]"));
        assert!(header.contains("--color-primary: #dc9723;"));
        assert!(header.contains("#deadline-loader"));
        assert!(header.contains("a.item[href$=\"/-/projects\"]"));
        assert_eq!(v["extraVolumes"][1]["configMap"]["name"], THEME);
        assert_eq!(v["extraContainerVolumeMounts"][1]["mountPath"], THEME_DIR);
        assert_eq!(
            v["gitea"]["podAnnotations"]["uzcode.ai/theme"],
            theme_version(header)
        );
    }

    #[test]
    fn accounts_come_only_from_the_issuer() {
        let v = settings(None).values();
        assert_eq!(
            v["gitea"]["config"]["service"]["DISABLE_REGISTRATION"],
            true
        );
        assert_eq!(v["gitea"]["oauth"], Value::Null);
        assert_eq!(
            v["gitea"]["config"]["openid"]["ENABLE_OPENID_SIGNUP"],
            false
        );

        let s = Settings {
            oidc: Some("https://iam.example.com".into()),
            ..settings(None)
        };
        let v = s.values();
        let source = &v["gitea"]["oauth"][0];
        assert_eq!(source["name"], OIDC_SOURCE);
        assert_eq!(source["provider"], "openidConnect");
        assert_eq!(source["existingSecret"], OAUTH_SECRET);
        assert_eq!(
            source["autoDiscoverUrl"],
            "https://iam.example.com/.well-known/openid-configuration"
        );
        let service = &v["gitea"]["config"]["service"];
        assert_eq!(service["DISABLE_REGISTRATION"], false);
        assert_eq!(service["ALLOW_ONLY_EXTERNAL_REGISTRATION"], true);
        assert_eq!(service["SHOW_REGISTRATION_BUTTON"], false);
        assert_eq!(service["ENABLE_INTERNAL_SIGNIN"], false);
        assert_eq!(service["ENABLE_BASIC_AUTHENTICATION"], false);
        let client = &v["gitea"]["config"]["oauth2_client"];
        assert_eq!(client["ENABLE_AUTO_REGISTRATION"], true);
        assert_eq!(client["ACCOUNT_LINKING"], "login");
        // No local admin; the chart makes none with an empty username.
        assert_eq!(v["gitea"]["admin"]["username"], "");
        assert_eq!(v["gitea"]["admin"]["existingSecret"], Value::Null);
        assert_eq!(
            settings(None).values()["gitea"]["admin"]["existingSecret"],
            ADMIN_SECRET
        );
        assert_eq!(
            s.callback(),
            "https://git.example.com/user/oauth2/uzcode/callback"
        );
    }

    #[test]
    fn runs_under_restricted_pod_security() {
        let v = settings(None).values();
        let pod = json!({
            "securityContext": v["podSecurityContext"],
            "volumes": v["extraVolumes"],
            "containers": [{"name": "forgejo", "securityContext": v["containerSecurityContext"]}],
        });
        assert_eq!(
            crate::kube::restricted_violations(&pod),
            Vec::<String>::new()
        );
    }

    #[test]
    fn keeps_the_data_on_a_hetzner_volume() {
        let v = settings(None).values();
        assert_eq!(v["persistence"]["storageClass"], "hcloud-volumes");
        assert_eq!(v["persistence"]["claimName"], CLAIM);
        assert_eq!(
            v["persistence"]["annotations"]["helm.sh/resource-policy"],
            "keep"
        );
        assert_eq!(v["strategy"]["type"], "Recreate");
    }

    #[test]
    fn runs_on_hetzner_workers_only() {
        let v = settings(None).values();
        let terms = &v["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
            ["nodeSelectorTerms"];
        let exprs = terms[0]["matchExpressions"].as_array().unwrap();
        assert!(exprs.contains(&json!(
            {"key": CONTROL_PLANE, "operator": "DoesNotExist"}
        )));
        assert!(exprs.contains(&json!(
            {"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]}
        )));
    }

    #[test]
    fn reads_the_user_table() {
        let table = "2025/01/01 WARN something\n\
                     ID   Username Email               IsActive IsAdmin 2FA\n\
                     1    uzcode  admin@git.example.com true   true    false\n\
                     2    Evgnomon e@example.com         true   false   false\n";
        assert_eq!(usernames(table), ["uzcode", "evgnomon"]);
        assert!(usernames("no table").is_empty());
    }

    #[test]
    fn turns_off_issue_dependencies_only() {
        let tracker = json!({
            "enable_time_tracker": true,
            "allow_only_contributors_to_track_time": false,
            "enable_issue_dependencies": true,
        });
        let repo = json!({"has_issues": true, "internal_tracker": tracker});
        assert!(depends(&repo));
        assert!(!depends(
            &json!({"has_issues": false, "internal_tracker": tracker})
        ));
        assert_eq!(
            without_dependencies(&tracker),
            json!({
                "enable_time_tracker": true,
                "allow_only_contributors_to_track_time": false,
                "enable_issue_dependencies": false,
            })
        );
        let header = header(&BTreeMap::new());
        assert!(header.contains("input[name=\"enable_issue_dependencies\"]"));
    }

    #[test]
    fn reads_quantities() {
        assert_eq!(bytes("10Gi"), Some(10 << 30));
        assert_eq!(bytes("20G"), Some(20_000_000_000));
        assert!(bytes("20Gi") > bytes("10Gi"));
        assert_eq!(bytes("lots"), None);
    }

    #[test]
    fn serves_https_on_the_host() {
        let v = settings(None).values();
        assert_eq!(v["ingress"]["enabled"], false);
        let gateway = v["extraDeploy"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "Gateway")
            .unwrap();
        assert_eq!(
            gateway["spec"]["listeners"][0]["hostname"],
            "git.example.com"
        );
        let with = Settings {
            traefik: true,
            ..settings(None)
        }
        .values();
        assert_eq!(with["ingress"]["hosts"][0]["host"], "git.example.com");
        assert_eq!(with["ingress"]["tls"][0]["hosts"][0], "git.example.com");
        assert_eq!(
            v["gitea"]["config"]["server"]["ROOT_URL"],
            "https://git.example.com/"
        );
    }

    #[test]
    fn no_client_wears_it_down() {
        let v = settings(None).values();
        let extra = v["extraDeploy"].as_array().unwrap();
        let named = |kind: &str, name: &str| {
            extra
                .iter()
                .find(|o| o["kind"] == kind && o["metadata"]["name"] == name)
                .cloned()
        };
        // Everything but the long-running paths has a minute.
        let web = named("HTTPRoute", RELEASE).unwrap();
        assert_eq!(web["spec"]["rules"][0]["timeouts"]["request"], "60s");
        assert!(web["spec"]["rules"][0].get("matches").is_none());
        let git = named("HTTPRoute", LONG_ROUTE).unwrap();
        let rule = &git["spec"]["rules"][0];
        assert_eq!(rule["timeouts"]["request"], "1h");
        assert_eq!(rule["backendRefs"], web["spec"]["rules"][0]["backendRefs"]);
        assert_eq!(git["spec"]["parentRefs"], web["spec"]["parentRefs"]);
        let regex = |path: &str| {
            rule["matches"].as_array().unwrap().iter().any(|m| {
                m["path"]["type"] == "RegularExpression"
                    && regex::Regex::new(&format!("^{}$", m["path"]["value"].as_str().unwrap()))
                        .unwrap()
                        .is_match(path)
            })
        };
        assert!(regex("/uzcode/uzcode.git/info/refs"));
        assert!(regex("/uzcode/uzcode/git-receive-pack"));
        assert!(regex("/uzcode/uzcode.git/info/lfs/objects/batch"));
        assert!(regex("/uzcode/uzcode/releases/download/v1/uz.deb"));
        assert!(regex("/uzcode/uzcode/releases/attachments"));
        assert!(regex("/api/v1/repos/uzcode/uzcode/releases/7/assets"));
        assert!(regex("/uzcode/uzcode/pulls/303/merge"));
        assert!(regex("/api/v1/repos/uzcode/uzcode/pulls/303/merge"));
        assert!(regex("/api/v1/repos/uzcode/uzcode/pulls"));
        assert!(!regex("/uzcode/uzcode/pulls"));
        // By the button, it's a post to the page that compares the branches;
        // looking at that page stays on the web's own route.
        let button = rule["matches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["path"]["value"] == OPEN_PULL)
            .unwrap();
        assert_eq!(button["method"], "POST");
        assert!(
            regex::Regex::new(&format!("^{OPEN_PULL}$"))
                .unwrap()
                .is_match("/uzcode/uzcode/compare/main...wp-148")
        );
        assert!(!regex("/uzcode/uzcode/pulls/303"));
        assert!(!regex("/uzcode/uzcode/issues/70"));
        assert!(!regex("/uzcode/uzcode/issues/attachments"));
        assert!(!regex("/api/v1/repos/uzcode/uzcode/issues/70/assets"));
        // Attachments to issues and comments have a minute and a small
        // body, held whole, and few uploads a minute.
        let files = named("HTTPRoute", ATTACHMENT_ROUTE).unwrap();
        let rule = &files["spec"]["rules"][0];
        assert_eq!(rule["timeouts"]["request"], "60s");
        assert_eq!(rule["backendRefs"], web["spec"]["rules"][0]["backendRefs"]);
        let upload = |path: &str| {
            rule["matches"].as_array().unwrap().iter().any(|m| {
                regex::Regex::new(&format!("^{}$", m["path"]["value"].as_str().unwrap()))
                    .unwrap()
                    .is_match(path)
            })
        };
        assert!(upload("/uzcode/uzcode/issues/attachments"));
        assert!(upload("/api/v1/repos/uzcode/uzcode/issues/70/assets"));
        assert!(upload(
            "/api/v1/repos/uzcode/uzcode/issues/comments/9/assets"
        ));
        assert!(!upload("/uzcode/uzcode/issues/attachments/remove"));
        assert!(!upload("/uzcode/uzcode/releases/attachments"));
        let policy = named("BackendTrafficPolicy", ATTACHMENT_ROUTE).unwrap();
        assert_eq!(
            policy["spec"]["requestBuffer"],
            json!({"limit": "5Mi", "mode": "BufferAndLimit"})
        );
        let rules = policy["spec"]["rateLimit"]["local"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["limit"], json!({"requests": 10, "unit": "Minute"}));
        // Each address has its limits, the expensive pages a tighter one.
        let web = named("BackendTrafficPolicy", RELEASE).unwrap();
        assert_eq!(web["spec"]["targetRefs"][0]["kind"], "HTTPRoute");
        let rules = web["spec"]["rateLimit"]["local"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 5);
        assert!(
            rules[..4]
                .iter()
                .all(|r| r["clientSelectors"][0]["sourceCIDR"]["type"] == "Distinct")
        );
        let tight = &rules[2];
        assert_eq!(tight["limit"], json!({"requests": 30, "unit": "Minute"}));
        let expensive = regex::Regex::new(&format!(
            "^{}$",
            tight["clientSelectors"][0]["path"]["value"]
                .as_str()
                .unwrap()
        ))
        .unwrap();
        for page in [
            "/uzcode/uzcode/archive/main.tar.gz",
            "/uzcode/uzcode/blame/branch/main/README.md",
            "/uzcode/uzcode/compare/main...dev",
            "/uzcode/uzcode/src/branch/main/README.md",
            "/uzcode/uzcode/src/commit/7dfc227547e7/lib?display=source",
            "/uzcode/uzcode/commit/7dfc227547e7",
            "/uzcode/uzcode/commits/branch/main",
            "/uzcode/uzcode/search?q=x",
            "/explore/repos",
            "/explore",
            "/api/v1/repos/search?q=x",
        ] {
            assert!(expensive.is_match(page), "{page}");
        }
        for page in [
            "/uzcode/uzcode",
            "/uzcode/uzcode/issues",
            "/uzcode/uzcode/pulls/7/files",
            "/api/v1/repos/uzcode/uzcode/commits/main/status",
            "/explorers/repo",
            "/user/login",
        ] {
            assert!(!expensive.is_match(page), "{page}");
        }
        // The WAF still gets its buffer.
        assert_eq!(web["spec"]["requestBuffer"]["mode"], "LimitOnly");
        let git = named("BackendTrafficPolicy", LONG_ROUTE).unwrap();
        assert_eq!(
            git["spec"]["rateLimit"]["local"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        // Slow clients are cut off; the Gateway takes one client policy.
        let client = named("ClientTrafficPolicy", CLIENT_POLICY).unwrap();
        assert_eq!(
            client["spec"]["timeout"]["http"]["requestHeadersReceivedTimeout"],
            "10s"
        );
        assert!(
            extra
                .iter()
                .filter(|o| o["kind"] == "ClientTrafficPolicy")
                .count()
                == 1
        );
        assert_eq!(v["resources"]["limits"]["cpu"], "1");
        // And it is sure of that much on a busy node (#305).
        assert_eq!(v["resources"]["requests"]["cpu"], "1");
        assert_eq!(
            v["gitea"]["config"]["repository"]["DISABLE_DOWNLOAD_SOURCE_ARCHIVES"],
            true
        );
        // 0 is no limit.
        let off = Settings {
            rate_limit: 0,
            rate_limit_expensive: 0,
            rate_limit_anonymous: 0,
            ..settings(None)
        }
        .values();
        let web = off["extraDeploy"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "BackendTrafficPolicy" && o["metadata"]["name"] == RELEASE)
            .unwrap()
            .clone();
        assert!(web["spec"].get("rateLimit").is_none());
        let files = off["extraDeploy"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| {
                o["kind"] == "BackendTrafficPolicy" && o["metadata"]["name"] == ATTACHMENT_ROUTE
            })
            .unwrap()
            .clone();
        assert!(files["spec"].get("rateLimit").is_none());
    }

    #[test]
    fn who_is_not_signed_in_shares_one_limit_on_history() {
        let policy = |s: Settings| {
            s.edge()
                .into_iter()
                .find(|o| o["kind"] == "BackendTrafficPolicy" && o["metadata"]["name"] == RELEASE)
                .unwrap()
        };
        let web = policy(settings(None));
        let rules = web["spec"]["rateLimit"]["local"]["rules"]
            .as_array()
            .unwrap();
        let shared: Vec<&Value> = rules
            .iter()
            .filter(|r| r["clientSelectors"][0].get("sourceCIDR").is_none())
            .collect();
        // One bucket, whatever the address.
        assert_eq!(shared.len(), 1);
        assert_eq!(
            shared[0]["limit"],
            json!({"requests": RATE_LIMIT_ANONYMOUS, "unit": "Minute"})
        );
        let select = &shared[0]["clientSelectors"][0];
        let full = |v: &Value| regex::Regex::new(&format!("^{}$", v.as_str().unwrap())).unwrap();
        let history = full(&select["path"]["value"]);
        for page in [
            "/uzcode/uzcode/src/commit/7dfc227547e7/lib?display=source",
            "/uzcode/uzcode/commits/branch/main",
            "/uzcode/uzcode/commit/7dfc227547e7",
            "/uzcode/uzcode/blame/branch/main/README.md",
            "/uzcode/uzcode/compare/main...dev",
            "/uzcode/uzcode/graph?page=9",
        ] {
            assert!(history.is_match(page), "{page}");
        }
        for page in [
            "/uzcode/uzcode",
            "/uzcode/uzcode/issues/305",
            "/uzcode/uzcode/pulls",
            "/uzcode/uzcode/releases/download/v1/uz.deb",
            "/uzcode/uzcode.git/info/refs",
            "/api/v1/repos/uzcode/uzcode/pulls",
            "/api/v1/repos/uzcode/uzcode/commits/main/status",
            "/user/login",
        ] {
            assert!(!history.is_match(page), "{page}");
        }
        // Anyone without a cookie that signs them in, or any cookie at all.
        let cookie = &select["headers"][0];
        assert_eq!(cookie["name"], "Cookie");
        assert_eq!(cookie["invert"], true);
        let signed_in = full(&cookie["value"]);
        for c in [
            "session=4621038b4ba51a68",
            "lang=en-US; session=4621038b4ba51a68; theme=dark",
            "persistent=12%3Aabcdef",
        ] {
            assert!(signed_in.is_match(c), "{c}");
        }
        for c in [
            "lang=en-US",
            "persistent=; lang=en-US",
            "session=",
            "mysession=1",
        ] {
            assert!(!signed_in.is_match(c), "{c}");
        }
        // 0 turns this one off, and leaves the others.
        let off = policy(Settings {
            rate_limit_anonymous: 0,
            ..settings(None)
        });
        assert_eq!(
            off["spec"]["rateLimit"]["local"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn ai_crawlers_are_turned_away_on_every_route() {
        let v = settings(None).values();
        let extra = v["extraDeploy"].as_array().unwrap();
        let filter = extra
            .iter()
            .find(|o| o["kind"] == "HTTPRouteFilter")
            .unwrap();
        assert_eq!(filter["metadata"]["name"], CRAWLER_FILTER);
        assert_eq!(filter["spec"]["directResponse"]["statusCode"], 403);
        for name in [RELEASE, LONG_ROUTE, ATTACHMENT_ROUTE] {
            let route = extra
                .iter()
                .find(|o| o["kind"] == "HTTPRoute" && o["metadata"]["name"] == name)
                .unwrap();
            let rules = route["spec"]["rules"].as_array().unwrap();
            assert_eq!(rules.len(), 2, "{name}");
            let refused = &rules[1];
            assert!(refused.get("backendRefs").is_none(), "{name}");
            assert_eq!(
                refused["filters"][0]["extensionRef"]["name"],
                CRAWLER_FILTER
            );
            // The same paths as the route's own rule, and the user agent.
            let refused = refused["matches"].as_array().unwrap();
            match rules[0]["matches"].as_array() {
                Some(own) => {
                    let paths = |m: &[Value]| m.iter().map(|m| m["path"].clone()).collect();
                    let (own, refused): (Vec<Value>, Vec<Value>) = (paths(own), paths(refused));
                    assert_eq!(own, refused, "{name}");
                }
                None => assert_eq!(refused[0]["path"]["value"], "/"),
            }
            for m in refused {
                let header = &m["headers"][0];
                assert_eq!(header["name"], "User-Agent");
                let agent = format!("^{}$", header["value"].as_str().unwrap());
                let agent = regex::Regex::new(&agent).unwrap();
                for crawler in [
                    "Mozilla/5.0 (Macintosh) Chrome/159.0.0.0 Safari/537.36 (compatible; \
                     meta-externalagent/1.1 (+https://developers.facebook.com/docs/x))",
                    "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2; +https://openai.com)",
                    "claudebot/1.0",
                ] {
                    assert!(agent.is_match(crawler), "{crawler}");
                }
                for client in [
                    "Mozilla/5.0 (X11; Linux x86_64; rv:156.0) Gecko/20100101 Firefox/156.0",
                    "Mozilla/5.0 (Windows NT 10.0) Chrome/159.0.0.0 Safari/537.36",
                    "git/2.47.3",
                    "git-lfs/3.6.1 (GitHub; linux amd64; go 1.23)",
                    "forgejo-runner/v13.2.1",
                    "forgejo-cli/0.7.0",
                    "facebookexternalhit/1.1",
                    "curl/8.14.1",
                ] {
                    assert!(!agent.is_match(client), "{client}");
                }
            }
        }
    }

    #[test]
    fn the_edge_leaves_the_route_limits_alone() {
        // Every Forgejo route has a policy of its own, which takes the
        // place of the Gateway's default limit, and the edge's clean-up
        // only takes policies with its labels, under other names.
        let v = settings(None).values();
        let extra = v["extraDeploy"].as_array().unwrap();
        let policies: Vec<&Value> = extra
            .iter()
            .filter(|o| o["kind"] == "BackendTrafficPolicy")
            .collect();
        // The ones on Forgejo's HTTPS Gateway; the redirect is on the edge's
        // port 80, which has no limit.
        let routes: Vec<&Value> = extra
            .iter()
            .filter(|o| o["kind"] == "HTTPRoute" && o["spec"]["parentRefs"][0]["name"] == RELEASE)
            .collect();
        assert!(routes.len() >= 3);
        for route in &routes {
            let name = &route["metadata"]["name"];
            assert!(
                policies
                    .iter()
                    .any(|p| p["spec"]["targetRefs"]
                        == json!([{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": name}])),
                "{name} has no policy of its own"
            );
        }
        for p in &policies {
            let labels = &p["metadata"]["labels"];
            assert!(labels.get(envoy_gateway::TRAFFIC_LABEL).is_none());
            assert!(labels.get(envoy_gateway::WAF_LABEL).is_none());
            assert_ne!(
                p["metadata"]["name"],
                envoy_gateway::traffic_policy_name(RELEASE)
            );
        }
    }

    #[test]
    fn ssh_only_when_asked() {
        let off = settings(None).values();
        assert_eq!(off["gitea"]["config"]["server"]["DISABLE_SSH"], true);
        assert!(off["service"].get("ssh").is_none());
        // On the edge, once Traefik is off.
        let on = settings(Some(2222)).values();
        assert_eq!(on["gitea"]["config"]["server"]["SSH_PORT"], 2222);
        assert_eq!(on["service"]["ssh"]["type"], "ClusterIP");
        assert_eq!(on["service"]["ssh"]["port"], 2222);
        let extra = on["extraDeploy"].as_array().unwrap();
        let route = extra.iter().find(|o| o["kind"] == "TCPRoute").unwrap();
        assert_eq!(
            route["spec"]["rules"][0]["backendRefs"][0],
            json!({"name": HTTP_SERVICE, "port": SSH_DOOR})
        );
        assert!(extra.iter().any(|o| o["kind"] == "NetworkPolicy"));
        // Its own LoadBalancer while Traefik runs.
        let before = Settings {
            traefik: true,
            ..settings(Some(2222))
        }
        .values();
        assert_eq!(before["service"]["ssh"]["type"], "LoadBalancer");
        let extra = before["extraDeploy"].as_array().unwrap();
        assert!(
            extra
                .iter()
                .all(|o| o["kind"] != "TCPRoute" && o["kind"] != "NetworkPolicy")
        );
    }

    #[test]
    fn nothing_but_the_edge_comes_in() {
        use crate::kube::roles::netpol;
        for ssh in [None, Some(2222)] {
            let extra = json!({"items": settings(ssh).values()["extraDeploy"]});
            assert_eq!(netpol::problems(&extra, &[NAMESPACE]), Vec::<String>::new());
            let edge = netpol::find(&extra, NAMESPACE, envoy_gateway::EDGE_ONLY).unwrap();
            // The Envoys on the gate's doors only, SSH's too (#193).
            let mut ports = vec![json!({"port": mesh::PORT, "protocol": "TCP"})];
            if ssh.is_some() {
                ports.push(json!({"port": SSH_DOOR, "protocol": "TCP"}));
            }
            assert_eq!(edge["spec"]["ingress"][0]["ports"], json!(ports));
        }
    }

    #[test]
    fn the_edge_reaches_the_web_ui_through_its_gate() {
        let v = settings(Some(2222)).values();
        let extra = v["extraDeploy"].as_array().unwrap();
        // Every route of the site goes to the gate's port (#10).
        let routes: Vec<&Value> = extra.iter().filter(|o| o["kind"] == "HTTPRoute").collect();
        assert!(routes.len() >= 3);
        for route in routes {
            for rule in route["spec"]["rules"].as_array().unwrap() {
                for b in rule["backendRefs"].as_array().into_iter().flatten() {
                    assert_eq!(b["name"], HTTP_SERVICE);
                    assert_eq!(b["port"], mesh::PORT, "{}", route["metadata"]["name"]);
                }
            }
        }
        let policy = extra
            .iter()
            .find(|o| o["kind"] == "BackendTLSPolicy")
            .unwrap();
        assert_eq!(policy["spec"]["targetRefs"][0]["name"], HTTP_SERVICE);
        // SSH's door is the Envoys' too: they check the gate there as well.
        assert_eq!(
            policy["spec"]["targetRefs"][1]["sectionName"],
            SSH_DOOR_NAME
        );
        assert!(extra.iter().any(|o| o["kind"] == "Certificate"));
        // The chart's Service gets the gate's doors beside its own port,
        // and keeps the SSH settings.
        assert_eq!(
            v["service"]["http"]["extraPorts"],
            json!([
                {"name": mesh::PORT_NAME, "port": mesh::PORT, "targetPort": mesh::PORT_NAME},
                {"name": SSH_DOOR_NAME, "port": SSH_DOOR, "targetPort": SSH_DOOR_NAME},
            ])
        );
        assert_eq!(v["service"]["ssh"]["port"], 2222);
        // The gate runs beside Forgejo, a plain container, with its files.
        let gate = &v["extraContainers"][0];
        assert_eq!(gate["name"], "mesh-gate");
        assert!(gate.get("restartPolicy").is_none());
        assert_eq!(gate["ports"][0]["containerPort"], mesh::PORT);
        assert_eq!(gate["securityContext"]["allowPrivilegeEscalation"], false);
        let volumes: Vec<&str> = v["extraVolumes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["name"].as_str())
            .collect();
        for volume in gate["volumeMounts"].as_array().unwrap() {
            assert!(volumes.contains(&volume["name"].as_str().unwrap()));
        }
        assert!(v["gitea"]["podAnnotations"]["uzcode.ai/mesh-config"].is_string());
    }

    #[test]
    fn holds_no_kubernetes_api_token() {
        // The chart sets nothing on the pod: its own account mounts none.
        let v = settings(None).values();
        assert_eq!(v["serviceAccount"]["create"], true);
        assert_eq!(v["serviceAccount"]["automountServiceAccountToken"], false);
    }
}
