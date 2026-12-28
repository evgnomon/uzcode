// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The variables of a run: the port of `group_vars/all.yaml` and the `charts`
//! role. They are computed once, before any task starts, and are read-only
//! afterwards, which is what lets tasks run in parallel without coordination.

use crate::configure::assets::Assets;
use crate::configure::ctx::template_env;
use crate::configure::facts::Facts;
use crate::configure::roles::pkg;
use crate::endpoints::{Endpoints, Repo};
use anyhow::{Context, Result, bail};
use minijinja::Value;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The installation profile, which switches whole roles on and off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Profile {
    /// Physical Linux desktop.
    Workstation,
    /// Explicit VM installation: headless, no desktop or host-only hardware.
    Vm,
    /// WSL2.
    Wsl,
    /// VS Code dev container or a generic container.
    #[value(name = "dev_container", alias = "dev-container")]
    DevContainer,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Profile::Workstation => "workstation",
            Profile::Vm => "vm",
            Profile::Wsl => "wsl",
            Profile::DevContainer => "dev_container",
        }
    }

    fn parse(name: &str) -> Option<Profile> {
        [
            Profile::Workstation,
            Profile::Vm,
            Profile::Wsl,
            Profile::DevContainer,
        ]
        .into_iter()
        .find(|p| p.name() == name || p.name().replace('_', "-") == name)
    }

    /// Only workstations have a display.
    pub fn desktop(self) -> bool {
        self == Profile::Workstation
    }
}

/// `theme` in the user config: dark or light colors for the terminal, vim
/// and the desktop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    /// Gruvbox Light Hard.
    Light,
}

impl Theme {
    pub fn name(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
        }
    }
}

/// The tools whose theme `theme_set` and `themes` in the user config pick.
/// Alacritty's is a theme built into uz (`roles/alacritty/files/themes`) or
/// the path of a TOML file of colors.
pub const THEMES: [&str; 6] = ["alacritty", "vim", "vscode", "opencode", "herdr", "jcode"];

/// The set a tool's theme comes from when neither `themes` nor the
/// `theme_set` names one.
const DEFAULT_SET: &str = "gruvbox";

/// The theme sets built into uz, by name: each tool's theme in either mode.
type ThemeSets = BTreeMap<String, BTreeMap<String, Pair>>;

fn theme_sets() -> &'static ThemeSets {
    static SETS: std::sync::OnceLock<ThemeSets> = std::sync::OnceLock::new();
    SETS.get_or_init(|| {
        serde_yaml::from_str(include_str!("theme_sets.yaml")).expect("theme_sets.yaml")
    })
}

/// A tool's entry in `themes`: one name for both modes (`vim: desert`), or
/// one for each (`vim: {dark: desert, light: morning}`); a mode left out
/// keeps its default.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(from = "PairYaml")]
pub struct Pair {
    pub dark: Option<String>,
    pub light: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PairYaml {
    One(String),
    Two {
        #[serde(default)]
        dark: Option<String>,
        #[serde(default)]
        light: Option<String>,
    },
}

impl From<PairYaml> for Pair {
    fn from(p: PairYaml) -> Self {
        match p {
            PairYaml::One(name) => Pair {
                dark: Some(name.clone()),
                light: Some(name),
            },
            PairYaml::Two { dark, light } => Pair { dark, light },
        }
    }
}

/// A git identity from the `profiles` map of the user config.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct GitProfile {
    pub username: Option<String>,
    pub useremail: Option<String>,
    pub fullname: Option<String>,
    pub gpg_key: Option<String>,
    pub git_sign_format: Option<String>,
    /// Sign commits and tags; anything but an explicit `true` turns it off.
    pub git_sign: Option<bool>,
    pub allowed_signers_file: Option<String>,
}

/// An entry of `git_repos`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct GitRepo {
    pub url: String,
    pub prefix: Option<String>,
    pub rewrite: Option<String>,
    pub dest: Option<String>,
    pub profile: Option<String>,
}

/// The parts of `~/src/github.com/<user>/config/config.yaml` the roles read
/// directly; templates see the whole file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    pub profiles: BTreeMap<String, GitProfile>,
    pub default_user_profile: Option<String>,
    pub git_repos: Vec<GitRepo>,
    pub user_apt_packages: Option<BTreeMap<String, Option<Vec<String>>>>,
    pub theme: Theme,
    /// The set of themes built into uz (`theme_sets.yaml`) the tools take
    /// theirs from: Gruvbox when left out.
    pub theme_set: Option<String>,
    /// The theme of each tool in [`THEMES`], in dark and light mode, over
    /// the one its `theme_set` has.
    pub themes: BTreeMap<String, Pair>,
    /// What `uz sync` sets up besides what uz itself needs: roles, task ids
    /// or globs of them, or `all`. Nothing by default.
    pub sync: Vec<String>,
}

impl UserConfig {
    /// `tool`'s theme in dark and in light mode: the one `themes` names,
    /// else the one of the `theme_set`, else Gruvbox's.
    pub fn themes_of(&self, tool: &str) -> (String, String) {
        let sets = theme_sets();
        let set = self.theme_set.as_deref().unwrap_or(DEFAULT_SET);
        let layers = [
            self.themes.get(tool),
            sets.get(set).and_then(|s| s.get(tool)),
            sets.get(DEFAULT_SET).and_then(|s| s.get(tool)),
        ];
        let pick = |mode: fn(&Pair) -> &Option<String>| {
            layers
                .iter()
                .flatten()
                .find_map(|p| mode(p).clone())
                .unwrap_or_else(|| DEFAULT_SET.to_string())
        };
        (pick(|p| &p.dark), pick(|p| &p.light))
    }

    /// `tool`'s theme in the mode `theme` is in.
    pub fn theme_of(&self, tool: &str) -> String {
        let (dark, light) = self.themes_of(tool);
        match self.theme {
            Theme::Dark => dark,
            Theme::Light => light,
        }
    }

    /// Fails on a `theme_set` uz doesn't have, or a tool in `themes` that uz
    /// doesn't set the theme of.
    fn check_themes(&self) -> Result<()> {
        if let Some(set) = &self.theme_set
            && !theme_sets().contains_key(set)
        {
            let known: Vec<&str> = theme_sets().keys().map(String::as_str).collect();
            bail!(
                "theme_set: uz has no set {set}; it has {}",
                known.join(", ")
            );
        }
        for tool in self.themes.keys() {
            if !THEMES.contains(&tool.as_str()) {
                bail!(
                    "themes: uz doesn't set the theme of {tool}; it does for {}",
                    THEMES.join(", ")
                );
            }
        }
        Ok(())
    }
}

pub struct Vars {
    pub facts: Facts,
    pub profile: Profile,
    pub home: PathBuf,
    pub local_bin: PathBuf,
    /// `blueprint_user`.
    pub user: String,
    /// `blueprint_home`: where downloaded packages are cached.
    pub cache_dir: PathBuf,
    /// `blueprint_config_dir`: the user's private config repository.
    pub config_dir: PathBuf,
    /// The user config file: `~/.config/uzcode/config.yaml`, or the one in
    /// `config_dir` while `~/.config/uzcode` is not there yet.
    pub config_file: PathBuf,
    /// Whether the user config file exists.
    pub has_config: bool,
    pub config: UserConfig,
    /// The roles' files and templates.
    pub assets: Assets,
    /// Where uzcode itself is: its repository, its apt archive, ...
    pub endpoints: Endpoints,
    /// The uzcode checkout, for the `uzcode` role.
    pub uzcode_dir: PathBuf,
    /// `PATH` for every command: the tool directories first.
    pub path: String,
    /// The caller's proxy settings, re-exported through sudo.
    pub proxy: Vec<(String, String)>,
    /// Everything above, plus the user config and `-e` overrides, as the
    /// template context.
    pub template: Value,
}

pub struct LoadOptions {
    pub profile: Option<Profile>,
    pub extra: Vec<String>,
    /// Read the roles' files from this directory instead of the ones built
    /// into uz.
    pub roles_dir: Option<PathBuf>,
    pub config_file: Option<PathBuf>,
    /// A section of the user config laid over its top level before `-e`,
    /// e.g. `["kube", "cp-1"]` for what only that cluster gets.
    pub overlay: Vec<String>,
}

/// The user config file: `~/.config/uzcode/config.yaml`, which is the
/// config repository once it is linked there, or else the one in the config
/// repository `config_dir`, before the first sync links it.
pub fn user_config_file(home: &Path, config_dir: &Path) -> PathBuf {
    let file = home.join(".config/uzcode/config.yaml");
    if file.is_file() {
        file
    } else {
        config_dir.join("config.yaml")
    }
}

/// The checkout of `repo` the opt-in `uzcode` role builds, where every
/// checkout goes: `~/src/git.clusterlean.com/uzcode/uzcode`.
fn checkout(home: &Path, repo: &Repo) -> PathBuf {
    home.join("src").join(repo.host()).join(&repo.path)
}

impl Vars {
    pub fn load(opts: LoadOptions) -> Result<Vars> {
        let facts = Facts::gather();
        let home = PathBuf::from(std::env::var("HOME").context("HOME is not set")?);
        let extra = parse_extra(&opts.extra)?;
        let extra_str = |k: &str| extra.get(k).and_then(|v| v.as_str().map(str::to_string));

        let user = extra_str("blueprint_user").unwrap_or_else(|| facts.user_id.clone());
        let config_dir = crate::secret::src_home(&user).join("config");
        let config_file = opts
            .config_file
            .unwrap_or_else(|| user_config_file(&home, &config_dir));
        let has_config = config_file.is_file();

        let profile = match opts.profile {
            Some(p) => p,
            None => match extra_str("install_profile") {
                Some(name) => Profile::parse(&name)
                    .with_context(|| format!("unknown install_profile '{name}'"))?,
                None => detect_profile(&facts),
            },
        };

        let assets = match opts.roles_dir {
            Some(dir) if dir.is_dir() => Assets::Dir(dir),
            Some(dir) => bail!("roles directory {} does not exist", dir.display()),
            None => Assets::Embedded,
        };
        let endpoints = crate::endpoints::get()?;
        let uzcode_dir = checkout(&home, &endpoints.repo);

        let local_bin = home.join(".local/bin");
        let cache_dir = home.join(".cache/blueprint");
        let path = std::env::join_paths(
            [
                home.join(".local/share/mise/shims"),
                home.join("go/bin"),
                home.join(".cargo/bin"),
                local_bin.clone(),
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/usr/bin"),
            ]
            .into_iter()
            .chain(
                std::env::var_os("PATH")
                    .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
                    .unwrap_or_default(),
            ),
        )?
        .to_string_lossy()
        .into_owned();

        let proxy = ["http_proxy", "https_proxy", "no_proxy"]
            .iter()
            .filter_map(|k| {
                let v = std::env::var(k).ok().filter(|v| !v.is_empty())?;
                Some([(k.to_string(), v.clone()), (k.to_uppercase(), v)])
            })
            .flatten()
            .collect::<Vec<_>>();

        let mut vars = Vars {
            facts,
            profile,
            home,
            local_bin,
            user,
            cache_dir,
            config_dir,
            config_file: config_file.clone(),
            has_config,
            config: UserConfig::default(),
            assets,
            endpoints,
            uzcode_dir,
            path,
            proxy,
            template: Value::UNDEFINED,
        };

        let mut context = vars.base_context();
        if has_config {
            let mut yaml = read_user_config(&config_file)?;
            apply_overlay(&mut yaml, &opts.overlay)
                .with_context(|| format!("reading {}", config_file.display()))?;
            let rendered = render_strings(yaml, &Value::from(context.clone()))
                .with_context(|| format!("rendering {}", config_file.display()))?;
            vars.config = serde_yaml::from_value(rendered.clone())
                .with_context(|| format!("reading {}", config_file.display()))?;
            if let serde_yaml::Value::Mapping(map) = rendered {
                for (k, v) in map {
                    if let Some(k) = k.as_str() {
                        context.insert(k.to_string(), Value::from_serialize(&v));
                    }
                }
            }
        }
        // `-e theme=…` switches the roles as well as the templates.
        if let Some(theme) = extra.get("theme") {
            vars.config.theme = serde_yaml::from_value(theme.clone()).context("-e theme")?;
        }
        vars.config
            .check_themes()
            .with_context(|| format!("reading {}", config_file.display()))?;
        // Each tool's theme in the mode the config is in, for the templates.
        let tool_themes: BTreeMap<&str, String> = THEMES
            .iter()
            .map(|tool| (*tool, vars.config.theme_of(tool)))
            .collect();
        context.insert("tool_themes".into(), Value::from_serialize(&tool_themes));
        for (k, v) in extra {
            context.insert(k, Value::from_serialize(&v));
        }
        vars.template = Value::from(context);
        Ok(vars)
    }

    /// The variables Ansible had before the user config was read, under
    /// their Ansible names.
    fn base_context(&self) -> BTreeMap<String, Value> {
        let f = &self.facts;
        let home = self.home.display().to_string();
        let facts = BTreeMap::from([
            ("distribution", Value::from(f.distribution.clone())),
            (
                "distribution_release",
                Value::from(f.distribution_release.clone()),
            ),
            (
                "distribution_version",
                Value::from(f.distribution_version.clone()),
            ),
            (
                "distribution_major_version",
                Value::from(f.distribution_major_version.clone()),
            ),
            ("os_family", Value::from(f.os_family.clone())),
            ("architecture", Value::from(f.architecture.clone())),
            ("kernel", Value::from(f.kernel.clone())),
            ("user_id", Value::from(f.user_id.clone())),
            ("memtotal_mb", Value::from(f.memtotal_mb)),
            ("env", Value::from_serialize(&f.env)),
        ]);
        let path = |p: &Path| Value::from(p.display().to_string());
        let proxy: BTreeMap<&str, &str> = self
            .proxy
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let entries: Vec<(&str, Value)> = vec![
            ("ansible_facts", Value::from(facts)),
            ("ansible_memtotal_mb", Value::from(f.memtotal_mb)),
            ("blueprint_user", Value::from(self.user.clone())),
            ("home", Value::from(home.clone())),
            ("target_home", Value::from(home.clone())),
            ("blueprint_user_home", Value::from(home)),
            ("local_bin_path", path(&self.local_bin)),
            ("blueprint_home", path(&self.cache_dir)),
            ("blueprint_config_dir", path(&self.config_dir)),
            ("blueprint_config_file_exists", Value::from(self.has_config)),
            ("installation_profile", Value::from(self.profile.name())),
            (
                "dev_container",
                Value::from(self.profile == Profile::DevContainer),
            ),
            ("wsl2_kernel", Value::from(f.wsl2())),
            ("python_version", Value::from("3.14.3")),
            ("go_latest_version", Value::from("1.21.6")),
            ("pinentry_bin", Value::from("/usr/bin/pinentry")),
            ("pkg_versions", pkg::versions()),
            (
                "extrepo_debian_release",
                Value::from(self.extrepo_release()),
            ),
            ("proxy_env", Value::from_serialize(&proxy)),
            (
                "uzcode_archive",
                Value::from(self.endpoints.archive.clone()),
            ),
            // The user config's own `theme` replaces it.
            ("theme", Value::from(Theme::default().name())),
        ];
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect()
    }

    /// extrepo-data only publishes Debian suites; Ubuntu reads trixie's.
    pub fn extrepo_release(&self) -> String {
        if self.facts.distribution == "Ubuntu" {
            "trixie".to_string()
        } else {
            self.facts.distribution_release.clone()
        }
    }

    /// A role's directory among the [`assets`](Vars::assets).
    pub fn role(&self, name: &str) -> PathBuf {
        PathBuf::from(name)
    }

    /// The value of `proxy_env.http_proxy`.
    pub fn http_proxy(&self) -> Option<&str> {
        self.env_proxy("http_proxy")
    }

    pub fn env_proxy(&self, key: &str) -> Option<&str> {
        self.proxy
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    #[cfg(test)]
    pub fn for_tests() -> Vars {
        let home = std::env::temp_dir();
        let mut vars = Vars {
            facts: Facts {
                distribution: "Debian".into(),
                distribution_release: "trixie".into(),
                os_family: "Debian".into(),
                architecture: "x86_64".into(),
                ..Facts::default()
            },
            profile: Profile::Workstation,
            local_bin: home.join(".local/bin"),
            cache_dir: home.join(".cache/blueprint"),
            config_dir: home.join("config"),
            config_file: home.join(".config/uzcode/config.yaml"),
            home,
            user: "tester".into(),
            has_config: false,
            config: UserConfig::default(),
            // Tests read the files they write by their absolute paths.
            assets: Assets::Dir(PathBuf::from("/")),
            endpoints: Endpoints::default(),
            uzcode_dir: PathBuf::from("/nonexistent"),
            path: std::env::var("PATH").unwrap_or_default(),
            proxy: Vec::new(),
            template: Value::UNDEFINED,
        };
        vars.template = Value::from(vars.base_context());
        vars
    }
}

/// `install_profile` unset: the environment decides, from `DEV_CONTAINER` or WSL.
fn detect_profile(facts: &Facts) -> Profile {
    let dev_container = std::env::var("DEV_CONTAINER").is_ok_and(|v| !v.is_empty());
    if dev_container {
        Profile::DevContainer
    } else if facts.wsl2() {
        Profile::Wsl
    } else {
        Profile::Workstation
    }
}

/// `-e key=value`, with the value read as YAML so `-e flag=true` is a bool.
fn parse_extra(items: &[String]) -> Result<BTreeMap<String, serde_yaml::Value>> {
    let mut extra = BTreeMap::new();
    for item in items {
        let Some((k, v)) = item.split_once('=') else {
            bail!("-e expects KEY=VALUE, got '{item}'");
        };
        let value = serde_yaml::from_str(v).unwrap_or(serde_yaml::Value::String(v.to_string()));
        extra.insert(k.trim().to_string(), value);
    }
    Ok(extra)
}

/// The key listing the files a config file pulls in.
const INCLUDE: &str = "include";

/// The active profile next to a config file: `profile.yaml`, a link to one
/// of `profiles/`, a file or a directory of them. A directory profile has the
/// same shape: `config.yaml`, then `profile.yaml` over it, then `profiles/`.
pub fn active_profile(config_file: &Path) -> PathBuf {
    config_file
        .parent()
        .unwrap_or(Path::new("."))
        .join("profile.yaml")
}

/// The user config file with everything it includes, before any rendering,
/// and the active profile laid over it - as in a directory profile, where
/// `profile.yaml` comes after `config.yaml`.
pub fn read_user_config(path: &Path) -> Result<serde_yaml::Value> {
    let mut seen = Vec::new();
    let mut config = read_config(path, &mut seen)?;
    let profile = active_profile(path);
    if profile.exists() {
        for file in include_files(&profile, &mut seen)? {
            merge(&mut config, read_config(&file, &mut seen)?);
        }
    }
    Ok(config)
}

/// Reads a config file with everything it includes: `include:` names files
/// or directories (their `*.yaml` and `*.yml`, in name order), relative to
/// the including file - where it really is, so a linked-in file brings its
/// includes along. Included files are merged in order, and the file's own
/// keys win over all of them. `seen`
/// holds the files and directories being read, to catch an include loop.
fn read_config(path: &Path, seen: &mut Vec<PathBuf>) -> Result<serde_yaml::Value> {
    use serde_yaml::Value as Y;
    let canonical =
        std::fs::canonicalize(path).with_context(|| format!("reading {}", path.display()))?;
    if seen.contains(&canonical) {
        bail!("{} includes itself", path.display());
    }
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut own: Y =
        serde_yaml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    if own.is_null() {
        own = Y::Mapping(Default::default());
    }
    let Y::Mapping(map) = &mut own else {
        bail!("{} is not a mapping of keys", path.display());
    };
    let includes = match map.remove(INCLUDE) {
        None | Some(Y::Null) => Vec::new(),
        Some(Y::String(one)) => vec![one],
        Some(many) => serde_yaml::from_value(many)
            .with_context(|| format!("{}: include is not a list of paths", path.display()))?,
    };
    let base = canonical.parent().unwrap_or(Path::new(".")).to_path_buf();
    seen.push(canonical);
    let mut merged = Y::Mapping(Default::default());
    for include in includes {
        for file in include_files(&base.join(&include), seen)
            .with_context(|| format!("{}: include {include}", path.display()))?
        {
            merge(&mut merged, read_config(&file, seen)?);
        }
    }
    seen.pop();
    merge(&mut merged, own);
    Ok(merged)
}

/// A file as itself, a directory as its YAML files in name order. An entry
/// named like a YAML file that is a directory - `profile.yaml` linked to a
/// directory profile - stands for that directory's files.
fn include_files(path: &Path, seen: &mut Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    if !path.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let canonical = std::fs::canonicalize(path)?;
    if seen.contains(&canonical) {
        bail!("{} includes itself", path.display());
    }
    let mut entries = std::fs::read_dir(path)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.retain(|f| f.extension().is_some_and(|e| e == "yaml" || e == "yml"));
    entries.sort();
    seen.push(canonical);
    let mut files = Vec::new();
    for entry in entries {
        if entry.is_dir() {
            files.extend(include_files(&entry, seen)?);
        } else if entry.is_file() {
            files.push(entry);
        }
    }
    seen.pop();
    Ok(files)
}

/// Lays `over` onto `base`: mappings merge key by key, anything else is
/// replaced.
fn merge(base: &mut serde_yaml::Value, over: serde_yaml::Value) {
    use serde_yaml::Value as Y;
    match (base, over) {
        (Y::Mapping(base), Y::Mapping(over)) => {
            for (k, v) in over {
                match base.get_mut(&k) {
                    Some(slot) => merge(slot, v),
                    None => {
                        base.insert(k, v);
                    }
                }
            }
        }
        (base, over) => *base = over,
    }
}

/// Merges the section at `path` (e.g. `kube.cp-1`) over the top level, if
/// the config has it.
fn apply_overlay(config: &mut serde_yaml::Value, path: &[String]) -> Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    let mut section = &*config;
    for key in path {
        match section.get(key.as_str()) {
            Some(next) => section = next,
            None => return Ok(()),
        }
    }
    if section.is_null() {
        return Ok(());
    }
    if !section.is_mapping() {
        bail!("{} is not a mapping of keys", path.join("."));
    }
    let section = section.clone();
    merge(config, section);
    Ok(())
}

/// Renders every Jinja string in the user config, as Ansible does lazily.
fn render_strings(value: serde_yaml::Value, ctx: &Value) -> Result<serde_yaml::Value> {
    use serde_yaml::Value as Y;
    Ok(match value {
        Y::String(s) if s.contains("{{") || s.contains("{%") => {
            Y::String(template_env().render_str(&s, ctx)?)
        }
        Y::Sequence(items) => Y::Sequence(
            items
                .into_iter()
                .map(|v| render_strings(v, ctx))
                .collect::<Result<_>>()?,
        ),
        Y::Mapping(map) => Y::Mapping(
            map.into_iter()
                .map(|(k, v)| Ok((k, render_strings(v, ctx)?)))
                .collect::<Result<_>>()?,
        ),
        other => other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_config_strings_against_facts() {
        let vars = Vars::for_tests();
        let yaml: serde_yaml::Value =
            serde_yaml::from_str("prefix: \"{{ ansible_facts['distribution'] }}/src\"\nn: 3\n")
                .unwrap();
        let out = render_strings(yaml, &vars.template).unwrap();
        assert_eq!(out["prefix"].as_str(), Some("Debian/src"));
        assert_eq!(out["n"].as_i64(), Some(3));
    }

    #[test]
    fn each_tool_has_its_theme_and_gruvbox_when_left_out() {
        let config: UserConfig = serde_yaml::from_str(
            "theme: light\nthemes:\n  vim: desert\n  alacritty: {dark: ~/my.toml}\n",
        )
        .unwrap();
        assert_eq!(config.theme_of("vim"), "desert");
        assert_eq!(config.theme_of("alacritty"), "gruvbox-light-hard");
        assert_eq!(
            config.themes_of("alacritty"),
            ("~/my.toml".into(), "gruvbox-light-hard".into())
        );
        assert_eq!(config.theme_of("herdr"), "gruvbox-light");
        assert!(config.check_themes().is_ok());

        let none = UserConfig::default();
        assert_eq!(none.theme_of("vscode"), "Gruvbox Dark Medium");

        let typo: UserConfig = serde_yaml::from_str("themes: {alacrity: x}\n").unwrap();
        let err = typo.check_themes().unwrap_err().to_string();
        assert!(
            err.contains("alacrity") && err.contains("alacritty"),
            "{err}"
        );
    }

    #[test]
    fn a_theme_set_picks_every_tool_and_themes_go_over_it() {
        let config: UserConfig =
            serde_yaml::from_str("theme_set: kanagawa\nthemes:\n  vim: desert\n").unwrap();
        assert!(config.check_themes().is_ok());
        assert_eq!(config.theme_of("alacritty"), "kanagawa-wave");
        assert_eq!(config.theme_of("vim"), "desert");
        // A tool the set leaves out keeps Gruvbox's.
        assert_eq!(config.themes_of("jcode"), ("dark".into(), "light".into()));

        let typo: UserConfig = serde_yaml::from_str("theme_set: kanagwa\n").unwrap();
        let err = typo.check_themes().unwrap_err().to_string();
        assert!(err.contains("kanagwa") && err.contains("kanagawa"), "{err}");
    }

    #[test]
    fn every_set_names_only_known_tools_and_built_in_alacritty_themes() {
        let assets = crate::configure::assets::Assets::Embedded;
        for (name, set) in theme_sets() {
            for (tool, pair) in set {
                assert!(THEMES.contains(&tool.as_str()), "{name}: {tool}");
                if tool == "alacritty" {
                    for theme in [&pair.dark, &pair.light].into_iter().flatten() {
                        let file =
                            Path::new("alacritty/files/themes").join(format!("{theme}.toml"));
                        assert!(assets.is_file(&file), "{name}: {theme}");
                    }
                }
            }
        }
    }

    #[test]
    fn config_includes_merge_under_the_including_file() {
        let dir = std::env::temp_dir().join(format!("uz-vars-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("conf.d")).unwrap();
        let write = |name: &str, body: &str| std::fs::write(dir.join(name), body).unwrap();
        write(
            "config.yaml",
            "include: [base.yaml, conf.d]\na: main\nkube:\n  cp-1:\n    host: main\n",
        );
        write("base.yaml", "a: base\nb: base\n");
        write(
            "conf.d/10-kube.yaml",
            "kube:\n  cp-1:\n    host: inc\n    size: 5Gi\n",
        );
        write("conf.d/notes.txt", "not: read\n");
        let mut out = read_config(&dir.join("config.yaml"), &mut Vec::new()).unwrap();
        assert_eq!(out["a"].as_str(), Some("main"));
        assert_eq!(out["b"].as_str(), Some("base"));
        assert_eq!(out["kube"]["cp-1"]["host"].as_str(), Some("main"));
        assert_eq!(out["kube"]["cp-1"]["size"].as_str(), Some("5Gi"));
        assert!(out.get("include").is_none() && out.get("not").is_none());

        apply_overlay(&mut out, &["kube".into(), "cp-1".into()]).unwrap();
        assert_eq!(out["host"].as_str(), Some("main"));
        apply_overlay(&mut out, &["kube".into(), "other".into()]).unwrap();

        write("base.yaml", "include: config.yaml\n");
        let err = read_config(&dir.join("config.yaml"), &mut Vec::new()).unwrap_err();
        assert!(format!("{err:#}").contains("includes itself"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_active_profile_is_laid_over_the_config() {
        let dir = std::env::temp_dir().join(format!("uz-profile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mkdir = |name: &str| std::fs::create_dir_all(dir.join(name)).unwrap();
        let write = |name: &str, body: &str| std::fs::write(dir.join(name), body).unwrap();
        let link = |target: &str, name: &str| {
            let name = dir.join(name);
            let _ = std::fs::remove_file(&name);
            std::os::unix::fs::symlink(target, name).unwrap();
        };
        mkdir("profiles/box");
        mkdir("profiles/lab/profiles");
        write("config.yaml", "gpg:\n  key: SHARED\na: main\n");
        write(
            "profiles/box.yaml",
            "include: box/\nprofile: box\ngpg:\n  key: BOX\n",
        );
        write("profiles/box/extra.yaml", "b: box-extra\n");
        write(
            "profiles/lab/config.yaml",
            "profile: lab\ngpg:\n  key: LAB\n",
        );
        write("profiles/lab/profiles/gpu.yaml", "gpg:\n  key: GPU\n");

        let config = dir.join("config.yaml");
        let out = read_user_config(&config).unwrap();
        assert_eq!(out["gpg"]["key"].as_str(), Some("SHARED"));
        assert!(out.get("profile").is_none());

        // A file profile, its includes next to it, over config.yaml's keys.
        link("profiles/box.yaml", "profile.yaml");
        let out = read_user_config(&config).unwrap();
        assert_eq!(out["gpg"]["key"].as_str(), Some("BOX"));
        assert_eq!(out["profile"].as_str(), Some("box"));
        assert_eq!(out["b"].as_str(), Some("box-extra"));
        assert_eq!(out["a"].as_str(), Some("main"));

        // A directory profile, the same shape, with a profile of its own.
        link("profiles/lab", "profile.yaml");
        let out = read_user_config(&config).unwrap();
        assert_eq!(out["gpg"]["key"].as_str(), Some("LAB"));
        link("profiles/gpu.yaml", "profiles/lab/profile.yaml");
        let out = read_user_config(&config).unwrap();
        assert_eq!(out["profile"].as_str(), Some("lab"));
        assert_eq!(out["gpg"]["key"].as_str(), Some("GPU"));

        link(".", "profiles/lab/profile.yaml");
        let err = read_user_config(&config).unwrap_err();
        assert!(format!("{err:#}").contains("includes itself"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn extra_vars_are_typed() {
        let extra = parse_extra(&["a=true".into(), "b=x y".into()]).unwrap();
        assert_eq!(extra["a"].as_bool(), Some(true));
        assert_eq!(extra["b"].as_str(), Some("x y"));
        assert!(parse_extra(&["nope".into()]).is_err());
    }

    #[test]
    fn profile_names_match_ansible() {
        assert_eq!(Profile::parse("dev_container"), Some(Profile::DevContainer));
        assert_eq!(Profile::parse("vm"), Some(Profile::Vm));
        assert_eq!(Profile::parse("nope"), None);
    }
}
