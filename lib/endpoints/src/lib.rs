// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Where uzcode itself is on the net: the one place its addresses are
//! written down, and the settings that point uz at your own instead.
//!
//! | setting          | what it is                                          |
//! |------------------|-----------------------------------------------------|
//! | `uzcode_site`    | the console, where people sign in                   |
//! | `uzcode_api`     | the API hosts call home to (`api.` on the site)     |
//! | `uzcode_repo`    | the Forgejo repository: releases, builds, source    |
//! | `uzcode_mirror`  | the GitHub repository builds are mirrored on        |
//! | `uzcode_image`   | the image a workspace runs                          |
//! | `uzcode_archive` | the apt repository uz's packages come from          |
//!
//! Each is given as every flag of uz is: `--uzcode-repo` on the command
//! line, `UZ_UZCODE_REPO` in the environment, or `uzcode_repo` under `uz:`
//! in `config.yaml`. This crate only knows the names and what they mean;
//! [`Endpoints::from`] is told where to look one up, so uz reads them with
//! its config (`uz::endpoints`) and the daemon's tools from the environment
//! uz hands them ([`Endpoints::from_env`]).

use std::fmt;

/// The console and its API unless told otherwise.
pub const SITE: &str = "https://uzcode.ai";
/// The repository unless told otherwise.
pub const REPO: &str = "https://git.clusterlean.com/uzcode/uzcode";
/// The mirror of the builds, on GitHub, unless told otherwise.
pub const MIRROR: &str = "evgnomon/uzcode";
/// The image a workspace runs unless told otherwise: lib/base, as released
/// (`make -C lib/base release`), where anyone can pull it without a login,
/// so a host with no registry of its own starts its first workspace.
pub const IMAGE: &str = "git.clusterlean.com/uzcode/uzcode-base:latest";
/// The apt repository unless told otherwise.
pub const ARCHIVE: &str = "https://archive.uzcode.ai/debian";

/// The flags that set an endpoint; [`env_name`] is each one's variable.
pub const FLAGS: [&str; 6] = [
    "--uzcode-site",
    "--uzcode-api",
    "--uzcode-repo",
    "--uzcode-mirror",
    "--uzcode-image",
    "--uzcode-archive",
];

/// The variable a flag is also given in: `UZ_UZCODE_REPO` for
/// `--uzcode-repo`.
pub fn env_name(flag: &str) -> String {
    let name = flag.trim_start_matches('-').replace('-', "_");
    format!("UZ_{}", name.to_uppercase())
}

/// An endpoint that can't be one, and which setting gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Every address of uzcode's own that uz uses. The URLs have no `/` at the
/// end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// The console: `https://uzcode.ai`.
    pub site: String,
    /// The API: `https://api.uzcode.ai`.
    pub api: String,
    pub repo: Repo,
    /// `owner/name` on GitHub.
    pub mirror: String,
    /// The workspaces' image.
    pub image: String,
    /// The apt repository: `https://archive.uzcode.ai/debian`.
    pub archive: String,
}

impl Default for Endpoints {
    fn default() -> Endpoints {
        Endpoints::from(|_| None).expect("the built-in endpoints are fine")
    }
}

impl Endpoints {
    /// The endpoints `lookup` gives for each of [`FLAGS`], and the built-in
    /// one for each it has nothing for.
    pub fn from(lookup: impl Fn(&str) -> Option<String>) -> Result<Endpoints> {
        let given = |flag: &str| {
            lookup(flag)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let link = |flag: &str| given(flag).map(|v| url(flag, &v)).transpose();
        let site = link("--uzcode-site")?.unwrap_or_else(|| SITE.into());
        let api = match link("--uzcode-api")? {
            Some(api) => api,
            None => api_of(&site),
        };
        let mirror = given("--uzcode-mirror").unwrap_or_else(|| MIRROR.into());
        if !is_repo_path(&mirror) {
            return Err(Error(format!(
                "--uzcode-mirror {mirror:?} should be a GitHub repository, like {MIRROR}"
            )));
        }
        let image = given("--uzcode-image").unwrap_or_else(|| IMAGE.into());
        let fits = |c: char| c.is_ascii_alphanumeric() || "._-/:@".contains(c);
        if image.starts_with('-') || !image.chars().all(fits) {
            return Err(Error(format!(
                "--uzcode-image {image:?} should be a container image, like {IMAGE}"
            )));
        }
        Ok(Endpoints {
            site,
            api,
            repo: Repo::parse(&given("--uzcode-repo").unwrap_or_else(|| REPO.into()))?,
            mirror,
            image,
            archive: link("--uzcode-archive")?.unwrap_or_else(|| ARCHIVE.into()),
        })
    }

    /// The endpoints the environment gives (`UZ_UZCODE_REPO`, ...).
    pub fn from_env() -> Result<Endpoints> {
        Endpoints::from(|flag| std::env::var(env_name(flag)).ok())
    }
}

/// The repository on its forge, a Forgejo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repo {
    /// The forge: `https://git.clusterlean.com`.
    pub forge: String,
    /// `uzcode/uzcode`.
    pub path: String,
}

impl Default for Repo {
    fn default() -> Repo {
        Endpoints::default().repo
    }
}

impl Repo {
    /// The repository at `text`, `https://FORGE/OWNER/NAME`, with or
    /// without `.git`.
    pub fn parse(text: &str) -> Result<Repo> {
        let flag = "--uzcode-repo";
        let whole = url(flag, text)?;
        let whole = whole.strip_suffix(".git").unwrap_or(&whole);
        let (scheme, rest) = whole.split_once("://").expect("url() has a scheme");
        // The last two are the repository's; a forge may be under a path.
        let mut parts = rest.rsplitn(3, '/');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(name), Some(owner), Some(forge))
                if !forge.is_empty() && is_repo_path(&format!("{owner}/{name}")) =>
            {
                Ok(Repo {
                    forge: format!("{scheme}://{forge}"),
                    path: format!("{owner}/{name}"),
                })
            }
            _ => Err(Error(format!(
                "{flag} {text:?} should be a repository's address, like {REPO}"
            ))),
        }
    }

    /// Its page.
    pub fn url(&self) -> String {
        format!("{}/{}", self.forge, self.path)
    }

    /// What git clones.
    pub fn clone_url(&self) -> String {
        format!("{}.git", self.url())
    }

    /// Where its releases are: a file is at `<releases>/download/TAG/FILE`.
    pub fn releases(&self) -> String {
        format!("{}/releases", self.url())
    }

    /// Where Forgejo names the latest release (it has no
    /// `latest/download/FILE`).
    pub fn latest(&self) -> String {
        format!("{}/api/v1/repos/{}/releases/latest", self.forge, self.path)
    }

    /// Where the owner's builds of `package` are in the package registry.
    pub fn packages(&self, package: &str) -> String {
        let owner = self.path.split('/').next().unwrap_or_default();
        format!("{}/api/packages/{owner}/generic/{package}", self.forge)
    }

    /// The forge's name, as forgejo-cli and `~/src` know it:
    /// `git.clusterlean.com`.
    pub fn host(&self) -> &str {
        let rest = self.forge.split_once("://").map_or("", |(_, rest)| rest);
        rest.split('/').next().unwrap_or_default()
    }
}

/// The API of the console at `site`: `api.` in front of its name.
fn api_of(site: &str) -> String {
    site.replacen("://", "://api.", 1)
}

/// The console the API at `api` belongs to, when its name says so.
pub fn site_of(api: &str) -> Option<String> {
    api.contains("://api.")
        .then(|| api.trim_end_matches('/').replacen("://api.", "://", 1))
}

/// `text` as a URL with no `/` at the end, `https://` unless it says; the
/// setting `flag` gave it. Some of these end up in scripts new hosts run, so
/// it takes nothing a shell would read as more than a word.
fn url(flag: &str, text: &str) -> Result<String> {
    let text = text.trim();
    let (scheme, rest) = text.split_once("://").unwrap_or(("https", text));
    let rest = rest.trim_end_matches('/');
    let fits = |c: char| c.is_ascii_alphanumeric() || "-._~:/[]%+".contains(c);
    if !matches!(scheme, "http" | "https")
        || rest.is_empty()
        || rest.starts_with('/')
        || !rest.chars().all(fits)
    {
        return Err(Error(format!(
            "{flag} {text:?} should be an http(s):// URL"
        )));
    }
    Ok(format!("{scheme}://{rest}"))
}

/// Whether `text` is an `owner/name`.
fn is_repo_path(text: &str) -> bool {
    let word = |w: &str| {
        !w.is_empty()
            && !w.starts_with(['-', '.'])
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    };
    text.split_once('/')
        .is_some_and(|(owner, name)| word(owner) && word(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(settings: &[(&str, &str)]) -> Result<Endpoints> {
        Endpoints::from(|flag| {
            settings
                .iter()
                .find(|(f, _)| *f == flag)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn uzcodes_own_by_default() {
        let e = Endpoints::default();
        assert_eq!(e.site, "https://uzcode.ai");
        assert_eq!(e.api, "https://api.uzcode.ai");
        assert_eq!(e.repo.url(), "https://git.clusterlean.com/uzcode/uzcode");
        assert_eq!(
            e.repo.clone_url(),
            "https://git.clusterlean.com/uzcode/uzcode.git"
        );
        assert_eq!(
            e.repo.releases(),
            "https://git.clusterlean.com/uzcode/uzcode/releases"
        );
        assert_eq!(
            e.repo.latest(),
            "https://git.clusterlean.com/api/v1/repos/uzcode/uzcode/releases/latest"
        );
        assert_eq!(
            e.repo.packages("uzcoded"),
            "https://git.clusterlean.com/api/packages/uzcode/generic/uzcoded"
        );
        assert_eq!(e.repo.host(), "git.clusterlean.com");
        assert_eq!(e.mirror, "evgnomon/uzcode");
        assert_eq!(e.image, "git.clusterlean.com/uzcode/uzcode-base:latest");
        assert_eq!(e.archive, "https://archive.uzcode.ai/debian");
        // Set to nothing is not set.
        assert_eq!(with(&[("--uzcode-site", " ")]).unwrap(), e);
    }

    #[test]
    fn every_one_can_be_your_own() {
        let e = with(&[
            ("--uzcode-site", "console.example.com/"),
            ("--uzcode-repo", "http://forge.example:3000/git/ada/uz.git"),
            ("--uzcode-mirror", "ada/uz"),
            ("--uzcode-image", "registry.example.com/base:1"),
            ("--uzcode-archive", "https://apt.example.com/debian/"),
        ])
        .unwrap();
        assert_eq!(e.site, "https://console.example.com");
        // The API goes with the site, until it's named.
        assert_eq!(e.api, "https://api.console.example.com");
        assert_eq!(e.repo.forge, "http://forge.example:3000/git");
        assert_eq!(e.repo.path, "ada/uz");
        assert_eq!(e.repo.host(), "forge.example:3000");
        assert_eq!(
            e.repo.latest(),
            "http://forge.example:3000/git/api/v1/repos/ada/uz/releases/latest"
        );
        assert_eq!(e.mirror, "ada/uz");
        assert_eq!(e.image, "registry.example.com/base:1");
        assert_eq!(e.archive, "https://apt.example.com/debian");
        let e = with(&[("--uzcode-api", "http://localhost:8000/")]).unwrap();
        assert_eq!(e.api, "http://localhost:8000");
        assert_eq!(e.site, SITE);
    }

    #[test]
    fn what_cant_be_one_is_turned_down_by_name() {
        for (flag, bad) in [
            ("--uzcode-site", "ftp://example.com"),
            ("--uzcode-api", "https://"),
            ("--uzcode-api", "https://a.example/$(reboot)"),
            ("--uzcode-repo", "https://git.example.com"),
            ("--uzcode-repo", "https://git.example.com/uz"),
            ("--uzcode-repo", "https://git.example.com/a/b; reboot"),
            ("--uzcode-mirror", "https://github.com/ada/uz"),
            ("--uzcode-image", "--privileged"),
            ("--uzcode-archive", "https://a.example/debian\nTrusted: yes"),
        ] {
            let e = with(&[(flag, bad)]).unwrap_err().to_string();
            assert!(e.starts_with(flag), "{flag} {bad}: {e}");
        }
    }

    #[test]
    fn each_flag_has_its_variable() {
        assert_eq!(env_name("--uzcode-repo"), "UZ_UZCODE_REPO");
        for flag in FLAGS {
            // Each is read: a value that can't be one is an error.
            assert!(with(&[(flag, "no good")]).is_err(), "{flag}");
        }
    }

    #[test]
    fn a_console_is_next_to_its_api() {
        assert_eq!(site_of("https://api.uzcode.ai").as_deref(), Some(SITE));
        assert_eq!(site_of("http://localhost:8000"), None);
    }
}
