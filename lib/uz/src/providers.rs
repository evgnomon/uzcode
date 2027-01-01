// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The coding agent's model providers and their keys, read from `agent.yaml`
//! in the user config (`~/.config/uzcode/agent.yaml`), not from the
//! environment:
//!
//! ```yaml
//! providers:
//!   openrouter:
//!     api_key: sk-or-...
//!   claude:                       # uz agent login claude writes this one
//!     api_key: sk-ant-oat01-...
//!   copilot:                      # and uz agent login copilot this one
//!     api_key: gho_...
//!   groq:                         # any server that speaks OpenAI's API
//!     base_url: https://api.groq.com/openai/v1
//!     api_key: gsk_...
//!     models: [llama-3.3-70b-versatile]
//!   local:
//!     base_url: http://localhost:11434/v1   # no key needed
//! ```
//!
//! Each entry under `providers:` is one provider, named by its key; the
//! session starts on the first with a key, unless `UZ_PROVIDER` names
//! another. `kind` says how it is spoken to:
//!
//! - `openai`: OpenAI's chat completions at `base_url` (`/chat/completions`,
//!   and `/models` for the list), the key as a bearer token. Any provider
//!   that speaks it is one entry away. A provider without a key is still on
//!   when it has a `base_url`, for servers on the machine.
//! - `openrouter`: the same, with OpenRouter's own fields (reasoning effort,
//!   usage with cost) and its model list with windows and prices.
//! - `claude`: a Claude subscription token, see [`crate::claude`].
//! - `copilot`: a GitHub token with Copilot, see [`crate::copilot`].
//!
//! The kind can be left out when the name says it: `openrouter`, `claude`,
//! `copilot`, and `openai` (OpenAI's own API); anything else is `openai`.
//! The other fields, all optional:
//!
//! - `api_key` (or `key`, `token`): the key.
//! - `base_url`: where the API is; OpenRouter's and OpenAI's are known.
//! - `models`: the models offered first in `uz agent model`.
//! - `default_model`: the one a session on it starts on, else the first of
//!   `models`, else the first listed.
//! - `list_models`: `false` offers only `models`, without asking `/models`.
//! - `headers`: more HTTP headers sent with every request.
//!
//! The rest of the agent's settings sit beside `providers:` in the same
//! file, all optional:
//!
//! ```yaml
//! provider: claude                # the one a session starts on
//! model: anthropic/claude-opus-5.5 # and its model; uz agent model sets both
//! effort: high                    # minimal, low, medium, high, xhigh or max; uz agent effort sets it
//! subagent_model: fast            # fast, balanced, strong, same or a model; uz agent model --sub sets it
//! subagent_models:                # one kind's own, over subagent_model:; uz agent model --sub edit=opus sets it
//!   explore: haiku
//!   edit: opus
//! provider_order: [claude, copilot, openrouter]  # take a model from the first of these that serves it
//! model_providers:                # exceptions: this model only from this provider
//!   claude-opus-5.5: copilot
//!   glm-5.3: openrouter
//! model_aliases:                  # what a name means, wherever a model is named
//!   opus: claude-opus
//!   claude-opus: claude-opus-5.5
//! search:                         # web_search: Parallel, else Exa, else DuckDuckGo
//!   parallel: {api_key: ...}
//!   exa: {api_key: ...}
//! fetch:                          # fetch_url renders pages in Cloudflare's browser
//!   cloudflare: {account_id: ..., api_token: ...}
//! voice:                          # Space-to-talk, through OpenRouter
//!   model: microsoft/mai-transcribe-2
//!   language: en                  # else the locale's
//!   terms: [uzcode, kubectl]     # words to expect; false for none
//! ```
//!
//! `UZ_PROVIDER`, `UZ_MODEL` and `UZ_EFFORT` still override the first three
//! for one run; keys are only ever read from the file.
//!
//! When more than one provider serves a model (Opus on the Claude
//! subscription, Copilot and OpenRouter), it is taken from the one
//! `model_providers:` names for it, else the first in `provider_order:`
//! that serves it, else the session's provider, else the first in the file.
//! Models are matched by the name they go by anywhere, so
//! `anthropic/claude-opus-5.5` and Copilot's `claude-opus-5-5` are both
//! `claude-opus-5.5`. The providers left out of `provider_order:` come after
//! the ones in it, in the file's order, and a session with no `provider:`
//! starts on the first. `UZ_PROVIDER_ORDER=claude,openrouter` (or
//! `--provider-order`, or `provider_order:` under `uz:` in `config.yaml`)
//! overrides the order for one run.
//!
//! `model_aliases:` says what a name means: `opus` is `claude-opus`, and
//! `claude-opus` the latest, `claude-opus-5.5`. An alias may name another,
//! and is followed until a name isn't one, wherever a model is named:
//! `uz agent model opus`, `model:`, `UZ_MODEL`, the subagents' models and
//! the keys of `model_providers:`. A name with no version, after them, is
//! the newest of its family any provider lists: `opus` and `claude-opus`
//! are the newest `claude-opus-X.Y`. The lists are fetched again once
//! they are a day old.

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The file in the user config the providers are in.
pub const FILE: &str = "agent.yaml";

const OPENROUTER_URL: &str = "https://openrouter.ai/api/v1";
const OPENAI_URL: &str = "https://api.openai.com/v1";

/// How a provider is spoken to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// OpenAI's chat completions, as OpenRouter serves it, with its extras.
    OpenRouter,
    /// OpenAI's chat completions, plain.
    OpenAi,
    /// A Claude subscription through Anthropic's Messages API.
    Claude,
    /// GitHub Copilot.
    Copilot,
}

impl Kind {
    const ALL: [Kind; 4] = [Kind::OpenRouter, Kind::OpenAi, Kind::Claude, Kind::Copilot];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::OpenRouter => "openrouter",
            Kind::OpenAi => "openai",
            Kind::Claude => "claude",
            Kind::Copilot => "copilot",
        }
    }

    fn parse(name: &str) -> Option<Kind> {
        Kind::ALL
            .into_iter()
            .find(|k| k.as_str().eq_ignore_ascii_case(name.trim()))
    }

    /// The kind a provider named `name` is when the file doesn't say.
    fn of_name(name: &str) -> Kind {
        Kind::parse(name).unwrap_or(Kind::OpenAi)
    }
}

/// One provider from the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    /// Its key under `providers:`, what `uz agent model` and `UZ_PROVIDER`
    /// name it by.
    pub name: String,
    pub kind: Kind,
    /// Where an OpenAI-style API is, without the trailing `/`.
    pub base_url: String,
    /// The key, token or nothing.
    pub key: String,
    /// The models offered first.
    pub models: Vec<String>,
    pub default_model: Option<String>,
    /// Ask the provider for the rest of its models.
    pub list_models: bool,
    pub headers: Vec<(String, String)>,
}

impl Provider {
    /// A provider named `name` of `kind`, with the defaults and no key.
    pub fn new(name: &str, kind: Kind) -> Provider {
        let base_url = match kind {
            Kind::OpenRouter => OPENROUTER_URL,
            Kind::OpenAi if name.eq_ignore_ascii_case("openai") => OPENAI_URL,
            _ => "",
        };
        let headers = match kind {
            Kind::OpenRouter => vec![("X-Title".to_string(), "uzcode".to_string())],
            _ => Vec::new(),
        };
        Provider {
            name: name.to_string(),
            kind,
            base_url: base_url.to_string(),
            key: String::new(),
            models: Vec::new(),
            default_model: None,
            list_models: true,
            headers,
        }
    }

    /// How the provider is shown: `OpenRouter`, `Claude`, or its name.
    pub fn label(&self) -> String {
        label(&self.name)
    }

    /// It can be talked to: it has a key, or, speaking OpenAI's API, a
    /// `base_url` (a server on the machine takes no key).
    pub fn usable(&self) -> bool {
        !self.key.is_empty() || (self.kind == Kind::OpenAi && !self.base_url.is_empty())
    }
}

/// How a provider named `name` is shown: the known ones the way their makers
/// write them, the rest as they are named in the file.
pub fn label(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "openrouter" => "OpenRouter".into(),
        "claude" => "Claude".into(),
        "copilot" => "Copilot".into(),
        "openai" => "OpenAI".into(),
        _ => name.to_string(),
    }
}

/// The agent's settings beside `providers:`; see the module's docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    /// The model the subagents run on, `subagent_model:`: a tier or a name.
    pub subagent_model: Option<String>,
    /// A kind of subagent and the model it runs on, `subagent_models:`.
    pub subagent_models: Vec<(String, String)>,
    /// The providers to take a model from, first first, `provider_order:`.
    pub provider_order: Vec<String>,
    /// A model and the one provider it is taken from, `model_providers:`.
    pub model_providers: Vec<(String, String)>,
    /// A name and the model it means, `model_aliases:`.
    pub model_aliases: Vec<(String, String)>,
    /// The skills new sessions start with on, `skills:`.
    pub skills: Vec<String>,
    pub parallel_key: Option<String>,
    pub exa_key: Option<String>,
    pub cloudflare_account: Option<String>,
    pub cloudflare_token: Option<String>,
    pub voice_model: Option<String>,
    pub voice_language: Option<String>,
    /// The words to expect; `None` turns the guessing of them off.
    pub voice_terms: Option<Vec<String>>,
    /// uz-drive's API key, `drive_api_key:`, as `uz work drive-key` saved
    /// it (uzcode/uzcode#230).
    pub drive_api_key: Option<String>,
}

impl Default for Settings {
    /// Nothing set, and the words to expect guessed.
    fn default() -> Settings {
        Settings {
            provider: None,
            model: None,
            effort: None,
            subagent_model: None,
            subagent_models: Vec::new(),
            provider_order: Vec::new(),
            model_providers: Vec::new(),
            model_aliases: Vec::new(),
            skills: Vec::new(),
            parallel_key: None,
            exa_key: None,
            cloudflare_account: None,
            cloudflare_token: None,
            voice_model: None,
            voice_language: None,
            voice_terms: Some(Vec::new()),
            drive_api_key: None,
        }
    }
}

/// The settings as they are written.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct File {
    /// Read by [`parse`]; here so the file's check knows it.
    #[serde(default)]
    #[allow(dead_code)]
    providers: Option<serde_yaml::Value>,
    provider: Option<String>,
    model: Option<String>,
    effort: Option<String>,
    subagent_model: Option<String>,
    #[serde(default)]
    subagent_models: BTreeMap<String, String>,
    #[serde(default)]
    provider_order: Vec<String>,
    #[serde(default)]
    model_providers: BTreeMap<String, String>,
    #[serde(default)]
    model_aliases: BTreeMap<String, String>,
    #[serde(default)]
    skills: Vec<String>,
    #[serde(default)]
    search: Search,
    #[serde(default)]
    fetch: Fetch,
    #[serde(default)]
    voice: Voice,
    drive_api_key: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Search {
    parallel: Option<Keyed>,
    exa: Option<Keyed>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Keyed {
    #[serde(alias = "key", alias = "token")]
    api_key: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Fetch {
    cloudflare: Option<Cloudflare>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Cloudflare {
    account_id: Option<String>,
    #[serde(alias = "token", alias = "browser_token")]
    api_token: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Voice {
    model: Option<String>,
    language: Option<String>,
    terms: Option<Terms>,
}

/// `terms: [a, b]`, `terms: "a, b"` or `terms: false`.
#[derive(Deserialize)]
#[serde(untagged)]
enum Terms {
    On(bool),
    List(Vec<String>),
    Words(String),
}

/// A value that is something.
fn some(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// The settings written in `text`.
pub fn parse_settings(text: &str) -> Result<Settings> {
    let file: File = match serde_yaml::from_str::<Option<File>>(text)? {
        Some(file) => file,
        None => return Ok(Settings::default()),
    };
    let key = |k: Option<Keyed>| some(k.and_then(|k| k.api_key));
    let cloudflare = file.fetch.cloudflare.unwrap_or_default();
    let pairs = |map: BTreeMap<String, String>| -> Vec<(String, String)> {
        map.into_iter()
            .filter_map(|(k, v)| Some((some(Some(k))?, some(Some(v))?)))
            .collect()
    };
    let voice_terms = match file.voice.terms {
        None | Some(Terms::On(true)) => Some(Vec::new()),
        Some(Terms::On(false)) => None,
        Some(Terms::List(list)) => Some(list),
        Some(Terms::Words(words)) => Some(
            words
                .split([',', ' ', '\n'])
                .filter(|w| !w.is_empty())
                .map(String::from)
                .collect(),
        ),
    };
    Ok(Settings {
        provider: some(file.provider),
        model: some(file.model),
        effort: some(file.effort),
        subagent_model: some(file.subagent_model),
        subagent_models: pairs(file.subagent_models)
            .into_iter()
            .map(|(kind, model)| (kind.to_ascii_lowercase(), model))
            .collect(),
        provider_order: file
            .provider_order
            .into_iter()
            .filter_map(|p| some(Some(p)))
            .collect(),
        model_providers: pairs(file.model_providers),
        model_aliases: pairs(file.model_aliases),
        skills: file
            .skills
            .into_iter()
            .filter_map(|s| some(Some(s)))
            .collect(),
        parallel_key: key(file.search.parallel),
        exa_key: key(file.search.exa),
        cloudflare_account: some(cloudflare.account_id),
        cloudflare_token: some(cloudflare.api_token),
        voice_model: some(file.voice.model),
        voice_language: some(file.voice.language),
        voice_terms,
        drive_api_key: some(file.drive_api_key),
    })
}

/// The settings in the file, read once; the defaults when there is no file
/// or it can't be read, which is said.
pub fn settings() -> &'static Settings {
    static SETTINGS: std::sync::OnceLock<Settings> = std::sync::OnceLock::new();
    SETTINGS.get_or_init(|| {
        let path = path();
        let read = match std::fs::read_to_string(&path) {
            Ok(text) => parse_settings(&text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(err) => Err(err.into()),
        };
        read.unwrap_or_else(|err| {
            eprintln!("uz: reading {}: {err:#}", path.display());
            Settings::default()
        })
    })
}

/// One entry under `providers:` as it is written.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Entry {
    kind: Option<String>,
    #[serde(alias = "key", alias = "token")]
    api_key: Option<String>,
    base_url: Option<String>,
    #[serde(default)]
    models: Vec<String>,
    default_model: Option<String>,
    list_models: Option<bool>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

/// The file: `~/.config/uzcode/agent.yaml`, or the config repository's
/// while that isn't linked there yet (see [`crate::secret::user_config`]).
/// With neither there yet it is the first, where a login creates it.
pub fn path() -> PathBuf {
    let found = crate::secret::user_config(FILE);
    if found.exists() {
        return found;
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    let config = home.join(".config/uzcode");
    if !config.exists() && found.parent().is_some_and(Path::exists) {
        return found;
    }
    config.join(FILE)
}

/// The providers written in `text`, in the order written.
pub fn parse(text: &str) -> Result<Vec<Provider>> {
    let file: Value = serde_yaml::from_str(text)?;
    let providers = match &file {
        Value::Null => return Ok(Vec::new()),
        Value::Mapping(top) => match top.get("providers") {
            None | Some(Value::Null) => return Ok(Vec::new()),
            Some(Value::Mapping(providers)) => providers,
            Some(_) => bail!("providers is not a mapping of names to providers"),
        },
        _ => bail!("the file is not a mapping"),
    };
    let mut parsed = Vec::new();
    for (name, entry) in providers {
        let name = name
            .as_str()
            .ok_or_else(|| anyhow!("a provider's name is not a string: {name:?}"))?;
        let entry: Entry = match entry {
            Value::Null => Entry::default(),
            entry => {
                serde_yaml::from_value(entry.clone()).with_context(|| format!("provider {name}"))?
            }
        };
        let kind = match entry.kind.as_deref() {
            Some(kind) => Kind::parse(kind).ok_or_else(|| {
                anyhow!("provider {name}: kind {kind} is openai, openrouter, claude or copilot")
            })?,
            None => Kind::of_name(name),
        };
        let mut provider = Provider::new(name, kind);
        if let Some(url) = entry.base_url.filter(|u| !u.trim().is_empty()) {
            provider.base_url = url.trim().trim_end_matches('/').to_string();
        }
        if kind == Kind::OpenAi && provider.base_url.is_empty() {
            bail!("provider {name}: an OpenAI-style provider needs a base_url");
        }
        provider.key = entry.api_key.unwrap_or_default().trim().to_string();
        provider.models = entry.models;
        provider.default_model = entry.default_model.filter(|m| !m.trim().is_empty());
        provider.list_models = entry.list_models.unwrap_or(true);
        provider.headers.extend(entry.headers);
        parsed.push(provider);
    }
    Ok(parsed)
}

/// Every provider in the file; none when there is no file.
pub fn load() -> Result<Vec<Provider>> {
    let path = path();
    match std::fs::read_to_string(&path) {
        Ok(text) => parse(&text).with_context(|| format!("reading {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err).with_context(|| format!("reading {}", path.display())),
    }
}

/// The providers to take a model from first: `--provider-order`
/// (`UZ_PROVIDER_ORDER`, comma separated), else `provider_order:`.
pub fn provider_order() -> Vec<String> {
    match crate::flag::value(None, "--provider-order") {
        Some(list) => list
            .split([',', ' '])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect(),
        None => settings().provider_order.clone(),
    }
}

/// `providers` with the ones `order` names first, in its order, and the
/// rest after them in theirs.
pub fn ordered(mut providers: Vec<Provider>, order: &[String]) -> Vec<Provider> {
    providers.sort_by_key(|p| {
        order
            .iter()
            .position(|o| o.eq_ignore_ascii_case(&p.name))
            .unwrap_or(order.len())
    });
    providers
}

/// The providers that can be talked to, in `provider_order:`'s order; a
/// file that can't be read is said and taken as none.
pub fn usable() -> Vec<Provider> {
    match load() {
        Ok(providers) => ordered(
            providers.into_iter().filter(Provider::usable).collect(),
            &provider_order(),
        ),
        Err(err) => {
            eprintln!("uz: {err:#}");
            Vec::new()
        }
    }
}

/// The first usable provider of `kind`.
pub fn first(kind: Kind) -> Option<Provider> {
    usable().into_iter().find(|p| p.kind == kind)
}

/// Changes the file with `change`, keeping the rest of it; returns the
/// file's path. The file is the user's only.
fn update(change: impl FnOnce(&mut Mapping) -> Result<()>) -> Result<PathBuf> {
    let path = path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err).with_context(|| format!("reading {}", path.display())),
    };
    let text = changed(&text, change).with_context(|| format!("updating {}", path.display()))?;
    write_private(&path, &text)?;
    Ok(path)
}

/// `text` with `change` made to its top level.
fn changed(text: &str, change: impl FnOnce(&mut Mapping) -> Result<()>) -> Result<String> {
    let mut file: Value = serde_yaml::from_str(text)?;
    if file.is_null() {
        file = Value::Mapping(Mapping::new());
    }
    change(
        file.as_mapping_mut()
            .ok_or_else(|| anyhow!("the file is not a mapping"))?,
    )?;
    Ok(serde_yaml::to_string(&file)?)
}

/// The mapping under `key` in `map`, made if it isn't there.
fn mapping<'a>(map: &'a mut Mapping, key: &str) -> Result<&'a mut Mapping> {
    let value = map
        .entry(key.into())
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if value.is_null() {
        *value = Value::Mapping(Mapping::new());
    }
    value
        .as_mapping_mut()
        .ok_or_else(|| anyhow!("{key} is not a mapping"))
}

/// Writes `key` as the key of the provider named `name`, of `kind`, into
/// the file; returns the file's path.
pub fn save_key(name: &str, kind: Kind, key: &str) -> Result<PathBuf> {
    update(|top| set_key(top, name, kind, key))
}

/// Makes `model` on the provider `provider` the one new sessions start on.
pub fn save_choice(provider: &str, model: &str) -> Result<PathBuf> {
    update(|top| {
        set_choice(top, provider, model);
        Ok(())
    })
}

/// uz-drive's API key as the file has it now, read again each time, so a
/// key `uz work drive-key` issued reaches a drive that is already running.
pub fn drive_key() -> Option<String> {
    let text = std::fs::read_to_string(path()).ok()?;
    parse_settings(&text).ok()?.drive_api_key
}

/// uz-drive's API key: `UZ_DRIVE_API_KEY` (`drive_api_key:` under `uz:`),
/// else [`drive_key`].
pub fn drive_api_key() -> Option<String> {
    crate::flag::value(None, "--drive-api-key")
        .or_else(drive_key)
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
}

/// Keeps `key` as uz-drive's API key, `drive_api_key:`.
pub fn save_drive_key(key: &str) -> Result<PathBuf> {
    update(|top| {
        top.insert("drive_api_key".into(), key.into());
        Ok(())
    })
}

/// Makes `effort` the reasoning effort new sessions start on.
pub fn save_effort(effort: &str) -> Result<PathBuf> {
    update(|top| {
        top.insert("effort".into(), effort.into());
        Ok(())
    })
}

/// Makes `model` (a tier or a model's name) the one the subagents of new
/// sessions run on; `None` takes `subagent_model:` out, for the defaults.
pub fn save_subagent_model(model: Option<&str>) -> Result<PathBuf> {
    update(|top| {
        match model {
            Some(model) => top.insert("subagent_model".into(), model.into()),
            None => top.remove("subagent_model"),
        };
        Ok(())
    })
}

/// Makes `model` the one subagents of `kind` run on in new sessions, under
/// `subagent_models:`; `None` takes the kind out, and the last one the map.
pub fn save_subagent_model_for(kind: &str, model: Option<&str>) -> Result<PathBuf> {
    update(|top| set_subagent_model_for(top, kind, model))
}

fn set_subagent_model_for(top: &mut Mapping, kind: &str, model: Option<&str>) -> Result<()> {
    let empty = {
        let kinds = mapping(top, "subagent_models")?;
        match model {
            Some(model) => kinds.insert(kind.into(), model.into()),
            None => kinds.remove(kind),
        };
        kinds.is_empty()
    };
    if empty {
        top.remove("subagent_models");
    }
    Ok(())
}

/// Makes `skills` the skills new sessions start with on; none takes
/// `skills:` out.
pub fn save_skills(skills: &[String]) -> Result<PathBuf> {
    update(|top| {
        if skills.is_empty() {
            top.remove("skills");
        } else {
            let list = skills.iter().map(|s| Value::from(s.as_str())).collect();
            top.insert("skills".into(), Value::Sequence(list));
        }
        Ok(())
    })
}

fn set_choice(top: &mut Mapping, provider: &str, model: &str) {
    top.insert("provider".into(), provider.into());
    top.insert("model".into(), model.into());
}

fn set_key(top: &mut Mapping, name: &str, kind: Kind, key: &str) -> Result<()> {
    let entry =
        mapping(mapping(top, "providers")?, name).with_context(|| format!("provider {name}"))?;
    if Kind::of_name(name) != kind {
        entry.insert("kind".into(), kind.as_str().into());
    }
    for alias in ["key", "token"] {
        entry.remove(alias);
    }
    entry.insert("api_key".into(), key.into());
    Ok(())
}

/// `text` with `key` set as the key of the provider `name`.
#[cfg(test)]
fn with_key(text: &str, name: &str, kind: Kind, key: &str) -> Result<String> {
    changed(text, |top| set_key(top, name, kind, key))
}

/// Writes `text` to `path`, readable by the user only, through a file next
/// to it so a reader never sees half of it. When `path` is a link, as the
/// user config often is, that's next to the file it points at: a rename
/// can't cross filesystems, and the link's own may be one the keys must stay
/// off (a drive workspace's `/home`).
fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no directory", path.display()))?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let tmp = target.with_extension("yaml.tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, &target).with_context(|| format!("writing {}", target.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn providers_are_read_in_order_with_their_kinds() {
        let providers = parse(
            "providers:\n\
             \x20 openrouter:\n    api_key: sk-or\n\
             \x20 claude:\n    token: oat\n\
             \x20 copilot:\n\
             \x20 groq:\n    base_url: https://api.groq.com/openai/v1/\n    key: gsk\n\
             \x20   models: [llama]\n    list_models: false\n\
             \x20 openai:\n    api_key: sk\n\
             \x20 router2:\n    kind: openrouter\n    api_key: sk-or-2\n    headers: {A: b}\n",
        )
        .unwrap();
        let names: Vec<&str> = providers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "openrouter",
                "claude",
                "copilot",
                "groq",
                "openai",
                "router2"
            ]
        );
        let kinds: Vec<Kind> = providers.iter().map(|p| p.kind).collect();
        assert_eq!(
            kinds,
            [
                Kind::OpenRouter,
                Kind::Claude,
                Kind::Copilot,
                Kind::OpenAi,
                Kind::OpenAi,
                Kind::OpenRouter
            ]
        );
        assert_eq!(providers[0].base_url, OPENROUTER_URL);
        assert_eq!(providers[1].key, "oat");
        assert!(!providers[2].usable(), "copilot has no token");
        let groq = &providers[3];
        assert_eq!(groq.base_url, "https://api.groq.com/openai/v1");
        assert_eq!(
            (groq.key.as_str(), groq.models.as_slice()),
            ("gsk", &["llama".to_string()][..])
        );
        assert!(!groq.list_models);
        assert_eq!(providers[4].base_url, OPENAI_URL);
        assert!(providers[5].headers.contains(&("A".into(), "b".into())));
        assert_eq!(providers[5].label(), "router2");
        assert_eq!(providers[0].label(), "OpenRouter");
    }

    #[test]
    fn a_server_on_the_machine_needs_no_key_but_a_url() {
        let local =
            parse("providers:\n  local:\n    base_url: http://localhost:11434/v1\n").unwrap();
        assert!(local[0].usable());
        assert!(parse("providers:\n  nowhere: {api_key: x}\n").is_err());
        assert!(parse("providers:\n  x: {kind: nope}\n").is_err());
        assert!(parse("providers:\n  x: {base_url: u, typo: 1}\n").is_err());
        assert!(parse("").unwrap().is_empty());
        assert!(parse("other: 1\n").unwrap().is_empty());
    }

    #[test]
    fn a_login_sets_the_key_and_keeps_the_rest() {
        let text = "uz: 1\nproviders:\n  groq:\n    base_url: https://x/v1\n    key: old\n";
        let text = with_key(text, "groq", Kind::OpenAi, "new").unwrap();
        let text = with_key(&text, "claude", Kind::Claude, "oat").unwrap();
        let text = with_key(&text, "work", Kind::Copilot, "gho").unwrap();
        let providers = parse(&text).unwrap();
        assert_eq!(providers[0].key, "new");
        assert_eq!(providers[0].base_url, "https://x/v1");
        assert_eq!(
            (providers[1].kind, providers[1].key.as_str()),
            (Kind::Claude, "oat")
        );
        assert_eq!(
            (providers[2].kind, providers[2].key.as_str()),
            (Kind::Copilot, "gho")
        );
        assert!(text.starts_with("uz: 1\n"), "{text}");
        assert!(
            with_key("", "claude", Kind::Claude, "t")
                .unwrap()
                .contains("api_key: t")
        );
    }

    #[test]
    fn the_other_settings_sit_beside_the_providers() {
        let settings = parse_settings(
            "provider: claude\nmodel: opus\neffort: low\n\
             search:\n  parallel: {api_key: p}\n  exa: {key: e}\n\
             fetch:\n  cloudflare: {account_id: a, api_token: t}\n\
             voice:\n  model: m\n  language: nl\n  terms: [uzcode, uz]\n\
             providers:\n  openrouter: {api_key: x}\n",
        )
        .unwrap();
        assert_eq!(settings.provider.as_deref(), Some("claude"));
        assert_eq!(settings.model.as_deref(), Some("opus"));
        assert_eq!(settings.effort.as_deref(), Some("low"));
        assert_eq!(settings.parallel_key.as_deref(), Some("p"));
        assert_eq!(settings.exa_key.as_deref(), Some("e"));
        assert_eq!(settings.cloudflare_account.as_deref(), Some("a"));
        assert_eq!(settings.cloudflare_token.as_deref(), Some("t"));
        assert_eq!(settings.voice_model.as_deref(), Some("m"));
        assert_eq!(settings.voice_language.as_deref(), Some("nl"));
        assert_eq!(
            settings.voice_terms,
            Some(vec!["uzcode".into(), "uz".into()])
        );
        let off = parse_settings("voice: {terms: false}\n").unwrap();
        assert_eq!(off.voice_terms, None);
        let words = parse_settings("voice: {terms: \"a, b\"}\n").unwrap();
        assert_eq!(words.voice_terms, Some(vec!["a".into(), "b".into()]));
        assert_eq!(parse_settings("").unwrap(), Settings::default());
        assert!(parse_settings("typo: 1\n").is_err());
    }

    #[test]
    fn a_kinds_own_subagent_model_is_saved_and_taken_out() {
        let set = |text: &str, kind: &str, model: Option<&str>| {
            changed(text, |top| set_subagent_model_for(top, kind, model)).unwrap()
        };
        let text = set("subagent_model: fast\n", "edit", Some("opus"));
        let text = set(&text, "explore", Some("haiku"));
        let settings = parse_settings(&text).unwrap();
        assert_eq!(settings.subagent_model.as_deref(), Some("fast"));
        assert_eq!(
            settings.subagent_models,
            [
                ("edit".to_string(), "opus".to_string()),
                ("explore".to_string(), "haiku".to_string())
            ]
        );
        let text = set(&text, "edit", None);
        let text = set(&text, "explore", None);
        assert!(!text.contains("subagent_models"), "{text}");
        let read = parse_settings("subagent_models: {Run: flash}\n").unwrap();
        assert_eq!(read.subagent_models, [("run".into(), "flash".into())]);
    }

    #[test]
    fn the_provider_order_and_the_models_pinned_to_one_are_read() {
        let settings = parse_settings(
            "provider_order: [claude, ' copilot', '']\n\
             model_providers:\n  claude-opus-5.5: copilot\n  glm-5.3: openrouter\n\
             model_aliases: {opus: claude-opus, '': x}\n",
        )
        .unwrap();
        assert_eq!(
            settings.model_aliases,
            [("opus".to_string(), "claude-opus".to_string())]
        );
        assert_eq!(settings.provider_order, ["claude", "copilot"]);
        assert_eq!(
            settings.model_providers,
            [
                ("claude-opus-5.5".to_string(), "copilot".to_string()),
                ("glm-5.3".to_string(), "openrouter".to_string())
            ]
        );
    }

    #[test]
    fn the_providers_in_the_order_come_first_the_rest_after_in_theirs() {
        let all = parse(
            "providers:\n  openrouter: {api_key: a}\n  claude: {api_key: b}\n\
             \x20 groq: {base_url: u}\n  copilot: {api_key: c}\n",
        )
        .unwrap();
        let names = |order: &[&str]| -> Vec<String> {
            let order: Vec<String> = order.iter().map(|o| o.to_string()).collect();
            ordered(all.clone(), &order)
                .into_iter()
                .map(|p| p.name)
                .collect()
        };
        assert_eq!(
            names(&["Copilot", "claude", "nowhere"]),
            ["copilot", "claude", "openrouter", "groq"]
        );
        assert_eq!(names(&[]), ["openrouter", "claude", "groq", "copilot"]);
    }

    #[test]
    fn a_choice_is_saved_beside_the_providers() {
        let text = "providers:\n  claude: {api_key: t}\nmodel: old\n";
        let text = changed(text, |top| {
            set_choice(top, "claude", "anthropic/claude-opus-5.5");
            Ok(())
        })
        .unwrap();
        let settings = parse_settings(&text).unwrap();
        assert_eq!(settings.provider.as_deref(), Some("claude"));
        assert_eq!(settings.model.as_deref(), Some("anthropic/claude-opus-5.5"));
        assert_eq!(parse(&text).unwrap()[0].key, "t");
    }

    #[test]
    fn the_saved_file_is_the_users_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.yaml");
        write_private(&path, "providers: {}\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "providers: {}\n");
    }

    #[test]
    fn a_linked_file_is_written_where_it_is() {
        use std::os::unix::fs::PermissionsExt;
        let (home, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (link, file) = (home.path().join("agent.yaml"), run.path().join("real.yaml"));
        std::fs::write(&file, "model: old\n").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        // Nothing can be made next to the link, so nothing is tried there.
        let mode = |m| std::fs::Permissions::from_mode(m);
        std::fs::set_permissions(home.path(), mode(0o500)).unwrap();
        let written = write_private(&link, "model: new\n");
        std::fs::set_permissions(home.path(), mode(0o700)).unwrap();
        written.unwrap();
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "model: new\n");
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(run.path()).unwrap().count(), 1);
    }
}
