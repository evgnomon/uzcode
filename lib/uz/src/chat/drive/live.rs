// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `drive live`: "it's live" is something uz saw, not something the model
//! says. uz asks a server at `/version`, where ours say which version they
//! run (`{"version": "0.4.15-63-gc03ec057"}`, as `git describe` has it),
//! looks up whether that commit has the package's merged work in it, and
//! puts what it saw in the turn's summary itself. A server that runs a
//! version without that work isn't live, and the summary doesn't get it.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use super::trace::git;

/// What uz saw live in this turn, by the package and the server's address.
static SEEN: Mutex<BTreeMap<(String, String), String>> = Mutex::new(BTreeMap::new());

/// Another turn: it has seen nothing yet.
pub(super) fn forget() {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// What the summary of the turn on `key` gets of it; empty when it saw
/// nothing live.
pub(super) fn seen(key: &str) -> String {
    let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let lines: Vec<String> = seen
        .iter()
        .filter(|((of, _), _)| of == key)
        .map(|((_, at), what)| format!("- {at} {what}"))
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    format!("\n\nSeen live by uz:\n{}", lines.join("\n"))
}

/// Looks at the server at `url` for the work on `key`, which is in one of
/// the checkouts `tops`, and keeps what it saw for the summary.
pub(super) async fn look(url: &str, key: &str, tops: &[String]) -> Result<String> {
    let (at, ask) = address(url)?;
    // What it said before counts no more, whatever it says now.
    let keep = |what: Option<&str>| {
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        let of = (key.to_string(), at.clone());
        match what {
            Some(what) => seen.insert(of, what.to_string()),
            None => seen.remove(&of),
        };
    };
    keep(None);
    let version = ask_version(&ask).await?;
    let has = has_work(&version, key, tops);
    let with = match &has {
        Has::Yes(sha) => format!("with {key}'s work in it (up to {sha})"),
        Has::No(sha) => bail!(
            "{at} runs {version}, which doesn't have {key}'s work up to {sha}: it isn't live \
             there. Deploy what's on the primary branch now, then look again"
        ),
        Has::Unknown(why) => format!("though uz can't tell if {key}'s work is in it: {why}"),
    };
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC");
    let what = format!("runs {version}, {with}; seen {now}");
    keep(Some(&what));
    Ok(format!("{at} {what}"))
}

/// The server's address as the summary names it, and where its version is:
/// `/version`, unless `url` names another path.
fn address(url: &str) -> Result<(String, reqwest::Url)> {
    let mut ask: reqwest::Url = url
        .trim()
        .parse()
        .with_context(|| format!("'{url}' is no address; give it as https://example.com"))?;
    if !matches!(ask.scheme(), "http" | "https") || !ask.username().is_empty() {
        bail!("'{url}' is no address uz can look at; give it as https://example.com");
    }
    if ask.path() == "/" {
        ask.set_path("/version");
    }
    ask.set_query(None);
    ask.set_fragment(None);
    let at = ask.as_str().trim_end_matches("/version").to_string();
    Ok((at, ask))
}

async fn ask_version(ask: &reqwest::Url) -> Result<String> {
    // See `Runner::new`.
    let _ = rustls_graviola::default_provider().install_default();
    let answer = reqwest::Client::new()
        .get(ask.clone())
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .with_context(|| format!("asking {ask}"))?;
    let status = answer.status();
    if !status.is_success() {
        bail!("{ask} answered {status}, so uz saw no version there");
    }
    let said: Value = answer.json().await.unwrap_or_default();
    let version = said["version"].as_str().unwrap_or_default();
    // It goes on the board as it is, so it's a version and nothing else.
    let plain = |c: char| c.is_ascii_alphanumeric() || ".-+_".contains(c);
    if version.is_empty() || version.len() > 80 || !version.chars().all(plain) {
        bail!("{ask} doesn't say a version: it should answer {{\"version\": \"1.2.3\"}}");
    }
    Ok(version.to_string())
}

/// Whether a version has the package's work in it.
#[derive(Debug, PartialEq)]
enum Has {
    /// It has all that's merged, up to this commit.
    Yes(String),
    /// It lacks this commit, the newest that's merged.
    No(String),
    Unknown(&'static str),
}

/// Whether the commit `version` was built at has the newest commit of `key`
/// on the primary branch in it, by the checkout that knows both.
fn has_work(version: &str, key: &str, tops: &[String]) -> Has {
    let mut why = "no checkout here has the commit it was built at";
    for dir in tops {
        let Some(built) = commit(version, dir) else {
            continue;
        };
        let grep = format!("--grep=^Work-Package: {key}$");
        let newest = ["log", "-1", "--format=%h", &grep, "origin/HEAD"];
        let Some(newest) = git(dir, &newest).filter(|sha| !sha.is_empty()) else {
            why = "none of it is on the primary branch here";
            continue;
        };
        return match git(dir, &["merge-base", "--is-ancestor", &newest, &built]) {
            Some(_) => Has::Yes(newest),
            None => Has::No(newest),
        };
    }
    Has::Unknown(why)
}

/// The commit `version` names in the repository at `dir`: the one after its
/// `-g`, the version itself when it's a commit, or its tag's.
fn commit(version: &str, dir: &str) -> Option<String> {
    let hex = |s: &str| s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit());
    let revs = match version.rsplit_once("-g") {
        Some((_, sha)) if hex(sha) => vec![sha.to_string()],
        _ if hex(version) => vec![version.to_string()],
        _ => vec![
            format!("refs/tags/v{version}"),
            format!("refs/tags/{version}"),
        ],
    };
    revs.iter().find_map(|rev| {
        let rev = format!("{rev}^{{commit}}");
        git(dir, &["rev-parse", "--verify", "--quiet", &rev])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// A server that says it runs what `version` is set to.
    async fn server(version: &'static Mutex<String>) -> String {
        let app = axum::Router::new()
            .route(
                "/version",
                axum::routing::get(move || async move { version.lock().unwrap().clone() }),
            )
            .route("/old", axum::routing::get(|| async { "<html>hi</html>" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        at
    }

    #[test]
    fn a_server_is_asked_at_version() {
        let of = |url| address(url).map(|(at, ask)| (at, ask.to_string()));
        let site = ("https://a.test".into(), "https://a.test/version".into());
        for url in [
            "https://a.test",
            "https://a.test/",
            "https://a.test/version?x=1",
        ] {
            assert_eq!(of(url).unwrap(), site, "{url}");
        }
        let deep = ("https://a.test/b".into(), "https://a.test/b/version".into());
        assert_eq!(of("https://a.test/b/version").unwrap(), deep);
        for no in ["a.test", "file:///etc/passwd", "https://ada:pw@a.test"] {
            assert!(of(no).is_err(), "{no}");
        }
    }

    #[tokio::test]
    async fn live_is_what_uz_saw_with_the_work_in_it() {
        static RUNS: Mutex<String> = Mutex::new(String::new());
        let runs = |v: &str| *RUNS.lock().unwrap() = format!("{{\"version\":\"{v}\"}}");
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_string_lossy().into_owned();
        let run = |args: &[&str]| {
            // Without the hooks drive gives git in its turns, whose trailers
            // would be the package's that runs the tests.
            let out = Command::new("git")
                .env_remove("GIT_CONFIG_COUNT")
                .args(["-C", &dir, "-c", "user.name=a", "-c", "user.email=a@b"])
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let commit = |message: &str| {
            run(&["commit", "-q", "--allow-empty", "-m", message]);
            run(&["rev-parse", "--short", "HEAD"])
        };
        run(&["init", "-q", "-b", "main"]);
        let before = commit("one");
        run(&["tag", "v1.0.0"]);
        run(&["update-ref", "refs/remotes/origin/HEAD", "HEAD"]);
        let tops = [dir.clone()];
        let at = server(&RUNS).await;

        // Nothing merged yet, so uz says what it saw, and that it can't tell.
        runs(&format!("1.0.0-0-g{before}"));
        let said = look(&at, "WP-8", &tops).await.unwrap();
        assert!(
            said.contains("can't tell") && seen("WP-8").contains(&said),
            "{said}"
        );

        // Merged, but what's live is from before it, by commit and by tag.
        let work = commit("it\n\nWork-Package: WP-8");
        run(&["update-ref", "refs/remotes/origin/HEAD", "HEAD"]);
        for old in [format!("1.0.0-0-g{before}"), "1.0.0".into(), before] {
            runs(&old);
            let err = look(&at, "WP-8", &tops).await.unwrap_err().to_string();
            assert!(
                err.contains(&format!("runs {old}, which doesn't have")),
                "{err}"
            );
            assert_eq!(seen("WP-8"), "", "what it saw before counts no more");
        }

        // Deployed, with somebody else's commit on top.
        let live = format!("1.0.0-2-g{}", commit("two"));
        runs(&live);
        look(&at, "WP-8", &tops).await.unwrap();
        let summary = seen("WP-8");
        let line = format!("\n- {at} runs {live}, with WP-8's work in it (up to {work}); seen 2");
        assert!(summary.starts_with("\n\nSeen live by uz:"), "{summary}");
        assert!(summary.contains(&line), "{summary}");

        // Another repository's: uz names the version, and doesn't claim more.
        runs("0.1-3-gabcdef0");
        let said = look(&at, "WP-8", &tops).await.unwrap();
        assert!(
            said.contains("0.1-3-gabcdef0, though uz can't tell"),
            "{said}"
        );

        // What isn't a version is nothing seen.
        runs("1 <b>all is well</b>");
        assert!(look(&at, "WP-8", &tops).await.is_err());
        assert!(look(&format!("{at}/old"), "WP-8", &tops).await.is_err());
        assert!(look(&format!("{at}/gone"), "WP-8", &tops).await.is_err());
        assert_eq!(seen("WP-8"), "");
    }
}
