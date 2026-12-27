// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz --tui`: a chat with the sessions of one or more `uz --remote`.
//!
//! It does nothing itself: every line goes to a session on a remote, and
//! what comes back is shown as uz would show it. The sessions are tabs down
//! the left, of every remote it knows, the ones other TUIs opened too;
//! Ctrl-T opens one on the remote of the one on screen, Ctrl-N on the remote
//! picked for it, and Ctrl-Shift-T opens the one closed last again, as in a
//! web browser. `uz --tui URL` pairs with a
//! remote first (see [`super`]); the remotes paired are kept in
//! `remotes.yaml` in the user config, and connected to again by themselves.
//!
//! Keys: Enter sends, Alt-Enter or Ctrl-J starts a new line, Esc stops the
//! model, Ctrl-L clears the session's screen and context as in uz, Ctrl-T
//! opens a session, Ctrl-N one on another remote, Ctrl-D closes one
//! (Ctrl-W too, after asking), Ctrl-Shift-T (or Alt-Shift-T) reopens it, Ctrl-Tab and Ctrl-Shift-Tab
//! (or Alt-Up/Down, Ctrl-Up/Down, Alt-1..9) switch, PgUp/PgDn scroll, Up/Down go through what
//! was sent, Ctrl-C clears the line or quits, Ctrl-Q quits. The sessions go
//! on on their remotes. A click on a session switches to it, the wheel
//! scrolls; Shift-drag selects text, as the mouse is the TUI's.

use super::{Identity, MAX_LINE, PairUrl, recv, send};
use anyhow::{Context, Result, bail};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
    EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, KeyboardEnhancementFlags,
    MouseButton, MouseEvent, MouseEventKind, PopKeyboardEnhancementFlags,
    PushKeyboardEnhancementFlags,
};
use futures_util::StreamExt;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{BufReader, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio_rustls::client::TlsStream;
use unicode_width::UnicodeWidthChar;

const USAGE: &str = "usage: uz --tui [--drive [--drive-repo REPO]] [URL]";
const SIDEBAR: u16 = 28;
const SPINNER: [char; 8] = ['⣾', '⣽', '⣻', '⢿', '⡿', '⣟', '⣯', '⣷'];

/// A remote in `remotes.yaml`.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
struct RemoteCfg {
    name: String,
    address: String,
    fp: String,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct RemotesFile {
    #[serde(default)]
    remotes: Vec<RemoteCfg>,
}

fn remotes_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    PathBuf::from(home).join(".config/uzcode/remotes.yaml")
}

fn read_remotes() -> Vec<RemoteCfg> {
    let path = crate::secret::user_config("remotes.yaml");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_yaml::from_str::<RemotesFile>(&t).ok())
        .map(|f| f.remotes)
        .unwrap_or_default()
}

fn write_remotes(remotes: &[RemoteCfg]) -> Result<()> {
    let path = remotes_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let file = RemotesFile {
        remotes: remotes.to_vec(),
    };
    let text = format!(
        "# The remotes `uz --tui` is paired with: `uz --tui URL` adds one.\n{}",
        serde_yaml::to_string(&file)?
    );
    std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))
}

/// `new` among `remotes`: the one with its certificate is updated, else it
/// is added under a name of its own. Its index.
fn add_remote(remotes: &mut Vec<RemoteCfg>, mut new: RemoteCfg) -> usize {
    if let Some(i) = remotes.iter().position(|r| r.fp == new.fp) {
        remotes[i].address = new.address;
        return i;
    }
    let base = new.name.clone();
    let mut n = 2;
    while remotes.iter().any(|r| r.name == new.name) {
        new.name = format!("{base}-{n}");
        n += 1;
    }
    remotes.push(new);
    remotes.len() - 1
}

fn identity() -> Result<Identity> {
    let dir = super::state_dir("tui")?;
    Identity::load_or_create(&dir, &format!("uz tui {}", super::whoami()))
}

type Reader = BufReader<ReadHalf<TlsStream<TcpStream>>>;
type Writer = WriteHalf<TlsStream<TcpStream>>;

async fn connect(identity: &Identity, address: &str, fp: &str) -> Result<(Reader, Writer)> {
    let config = super::client_tls(identity, fp)?;
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(address))
        .await
        .with_context(|| format!("{address}: timed out"))?
        .with_context(|| format!("connecting to {address}"))?;
    let _ = tcp.set_nodelay(true);
    let name = rustls::pki_types::ServerName::try_from(super::TLS_NAME)?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .with_context(|| format!("TLS with {address}"))?;
    let (read, write) = tokio::io::split(tls);
    Ok((BufReader::new(read), write))
}

/// Pairs with the remote `url` names; the remote, to keep.
async fn pair(identity: &Identity, url: &PairUrl) -> Result<RemoteCfg> {
    let (mut read, mut write) = connect(identity, &url.address, &url.fp).await?;
    let hello = json!({"op": "pair", "token": url.token, "name": super::whoami()});
    send(&mut write, &hello).await?;
    let reply = tokio::time::timeout(Duration::from_secs(15), recv(&mut read, MAX_LINE))
        .await
        .context("the remote didn't answer")??
        .context("the remote closed the connection")?;
    match reply["ev"].as_str() {
        // Known already, it says hello straight away.
        Some("paired" | "hello") => Ok(RemoteCfg {
            name: reply["host"].as_str().unwrap_or(url.host()).to_string(),
            address: url.address.clone(),
            fp: url.fp.clone(),
        }),
        Some("error") => bail!("{}", reply["message"].as_str().unwrap_or("refused")),
        _ => bail!("the remote said something unexpected"),
    }
}

/// What the connections tell the screen.
enum Net {
    Up(usize, UnboundedSender<Value>),
    Down(usize, String),
    Msg(usize, Value),
    Paired(Result<RemoteCfg>),
}

/// Keeps remote `r` connected, and says what it sends.
async fn keep_connected(
    r: usize,
    identity: Arc<Identity>,
    cfg: RemoteCfg,
    ui: UnboundedSender<Net>,
) {
    let mut wait = 1;
    while !ui.is_closed() {
        match connect(&identity, &cfg.address, &cfg.fp).await {
            Ok((mut read, mut write)) => {
                wait = 1;
                let (tx, mut rx) = unbounded_channel::<Value>();
                let _ = ui.send(Net::Up(r, tx));
                let writer = tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if send(&mut write, &msg).await.is_err() {
                            break;
                        }
                    }
                });
                let why = loop {
                    match recv(&mut read, MAX_LINE).await {
                        Ok(Some(msg)) => {
                            if ui.send(Net::Msg(r, msg)).is_err() {
                                return;
                            }
                        }
                        Ok(None) => break "disconnected".to_string(),
                        Err(err) => break format!("{err:#}"),
                    }
                };
                writer.abort();
                let _ = ui.send(Net::Down(r, why));
            }
            Err(err) => {
                let _ = ui.send(Net::Down(r, format!("{err:#}")));
            }
        }
        tokio::time::sleep(Duration::from_secs(wait)).await;
        wait = (wait * 2).min(10);
    }
}

/// One thing in a session's transcript.
#[derive(Debug)]
enum Entry {
    User {
        by: String,
        text: String,
    },
    Reply {
        text: String,
        done: bool,
    },
    Note(String),
    Raw(String),
    Output(String),
    Diff {
        path: String,
        text: String,
    },
    Question {
        question: String,
        options: Vec<String>,
    },
    Ask(String),
    Error(String),
    Done(String),
    Exited(Option<i64>),
}

struct Tab {
    remote: usize,
    id: u64,
    title: String,
    cwd: String,
    state: String,
    /// The file its uz saves it in, to reopen it by once closed.
    file: String,
    entries: Vec<Entry>,
    /// Lines up from the bottom.
    scroll: usize,
    unread: bool,
    version: u64,
    cache: Option<(u16, u64, Vec<Line<'static>>)>,
}

impl Tab {
    fn new(remote: usize, meta: &Value) -> Self {
        let mut tab = Self {
            remote,
            id: meta["id"].as_u64().unwrap_or_default(),
            title: String::new(),
            cwd: String::new(),
            state: String::new(),
            file: String::new(),
            entries: Vec::new(),
            scroll: 0,
            unread: false,
            version: 0,
            cache: None,
        };
        tab.update(meta);
        tab
    }

    fn update(&mut self, meta: &Value) {
        self.title = meta["title"].as_str().unwrap_or_default().to_string();
        self.cwd = meta["cwd"].as_str().unwrap_or_default().to_string();
        self.state = meta["state"].as_str().unwrap_or_default().to_string();
        self.file = meta["file"].as_str().unwrap_or_default().to_string();
    }

    fn apply(&mut self, event: &Value) {
        self.version += 1;
        let text = event["text"].as_str().unwrap_or_default().to_string();
        let kind = event["type"].as_str().unwrap_or_default();
        match kind {
            "text" => {
                if let Some(Entry::Reply {
                    text: t,
                    done: false,
                }) = self.entries.last_mut()
                {
                    t.push_str(&text);
                } else {
                    self.entries.push(Entry::Reply { text, done: false });
                }
            }
            "reply_end" => {
                if let Some(Entry::Reply { done, .. }) = self.entries.last_mut() {
                    *done = true;
                }
            }
            "raw" | "output" => {
                let text = text.replace('\r', "");
                match (kind, self.entries.last_mut()) {
                    ("raw", Some(Entry::Raw(t))) | ("output", Some(Entry::Output(t))) => {
                        t.push_str(&text)
                    }
                    ("raw", _) => self.entries.push(Entry::Raw(text)),
                    _ => self.entries.push(Entry::Output(text)),
                }
            }
            "note" => self.entries.push(Entry::Note(text)),
            // A command's outcome, put on its `· title` line when that is
            // still the last one.
            "note_end" => {
                let title = event["title"].as_str().unwrap_or_default();
                match self.entries.last_mut() {
                    Some(Entry::Note(t)) if t == title => *t = format!("{title}  {text}"),
                    _ => self.entries.push(Entry::Note(format!("{title}  {text}"))),
                }
            }
            "diff" => self.entries.push(Entry::Diff {
                path: event["path"].as_str().unwrap_or_default().to_string(),
                text,
            }),
            "question" => self.entries.push(Entry::Question {
                question: event["question"].as_str().unwrap_or_default().to_string(),
                options: event["options"]
                    .as_array()
                    .map(|o| {
                        o.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
            }),
            "ask" => self.entries.push(Entry::Ask(
                event["prompt"].as_str().unwrap_or_default().to_string(),
            )),
            "error" => self.entries.push(Entry::Error(text)),
            "done" => self.entries.push(Entry::Done(text)),
            "user" => self.entries.push(Entry::User {
                by: event["by"].as_str().unwrap_or_default().to_string(),
                text,
            }),
            "exited" => self.entries.push(Entry::Exited(event["code"].as_i64())),
            "clear" => self.entries.clear(),
            _ => {}
        }
    }

    /// The transcript as lines `width` wide.
    fn lines(&mut self, width: u16, me: &str) -> &[Line<'static>] {
        let fresh = matches!(&self.cache, Some((w, v, _)) if *w == width && *v == self.version);
        if !fresh {
            let lines = render(&self.entries, width as usize, me);
            self.cache = Some((width, self.version, lines));
        }
        &self.cache.as_ref().expect("just made").2
    }

    fn marker(&self, tick: usize) -> (String, Color) {
        match self.state.as_str() {
            "busy" | "starting" => (SPINNER[tick % SPINNER.len()].to_string(), Color::Yellow),
            "waiting" => ("?".into(), Color::Magenta),
            "exited" => ("✗".into(), Color::Red),
            _ => ("○".into(), Color::Green),
        }
    }
}

/// Styled characters, wrapped at `width`, at a space when there is one.
fn wrap(chars: Vec<(char, Style)>, width: usize, indent: usize) -> Vec<Line<'static>> {
    let width = width.max(indent + 8);
    let mut lines = Vec::new();
    let mut line: Vec<(char, Style)> = Vec::new();
    let mut used = 0;
    for (c, style) in chars {
        let w = c.width().unwrap_or(0);
        if used + w > width && !line.is_empty() {
            // Back to the last space, if it isn't too far back.
            let cut = line
                .iter()
                .rposition(|(c, _)| *c == ' ')
                .filter(|&i| i > indent && line.len() - i < width / 2);
            let rest: Vec<(char, Style)> = match cut {
                Some(i) => {
                    let rest = line.split_off(i + 1);
                    line.pop();
                    rest
                }
                None => Vec::new(),
            };
            lines.push(spans(std::mem::take(&mut line)));
            line = std::iter::repeat_n((' ', Style::default()), indent).collect();
            line.extend(rest);
            used = line.iter().map(|(c, _)| c.width().unwrap_or(0)).sum();
        }
        line.push((c, style));
        used += w;
    }
    lines.push(spans(line));
    lines
}

fn spans(chars: Vec<(char, Style)>) -> Line<'static> {
    let mut out: Vec<Span<'static>> = Vec::new();
    let mut run = String::new();
    let mut style = None;
    for (c, s) in chars {
        if style != Some(s) {
            if let Some(st) = style
                && !run.is_empty()
            {
                out.push(Span::styled(std::mem::take(&mut run), st));
            }
            style = Some(s);
        }
        run.push(c);
    }
    if let Some(st) = style
        && !run.is_empty()
    {
        out.push(Span::styled(run, st));
    }
    Line::from(out)
}

fn plain_line(prefix: &str, text: &str, style: Style, width: usize) -> Vec<Line<'static>> {
    let indent = prefix.chars().count();
    let chars = prefix
        .chars()
        .chain(text.chars())
        .map(|c| (c, style))
        .collect();
    wrap(chars, width, indent)
}

/// A line of a reply, with `code` in color and **bold** bold.
fn markdown_line(text: &str, base: Style, width: usize) -> Vec<Line<'static>> {
    let code = Style::default().fg(Color::Yellow);
    let mut chars = Vec::new();
    let (mut in_code, mut bold) = (false, false);
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '`' => in_code = !in_code,
            '*' if !in_code && it.peek() == Some(&'*') => {
                it.next();
                bold = !bold;
            }
            c => {
                let style = if in_code {
                    code
                } else if bold {
                    base.add_modifier(Modifier::BOLD)
                } else {
                    base
                };
                chars.push((c, style));
            }
        }
    }
    let indent = text.chars().take_while(|c| *c == ' ').count()
        + if text.trim_start().starts_with("- ") {
            2
        } else {
            0
        };
    wrap(chars, width, indent.min(width / 2))
}

fn render(entries: &[Entry], width: usize, me: &str) -> Vec<Line<'static>> {
    let dim = Style::default().fg(Color::DarkGray);
    let mut out: Vec<Line<'static>> = Vec::new();
    let gap = |out: &mut Vec<Line<'static>>| {
        if out.last().is_some_and(|l| l.width() > 0) {
            out.push(Line::default());
        }
    };
    for entry in entries {
        match entry {
            Entry::User { by, text } => {
                gap(&mut out);
                let style = Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD);
                let who = if by == me || by.is_empty() {
                    String::new()
                } else {
                    format!("{by}: ")
                };
                for (i, line) in text.lines().enumerate() {
                    let prefix = if i == 0 {
                        format!("› {who}")
                    } else {
                        "  ".into()
                    };
                    out.extend(plain_line(&prefix, line, style, width));
                }
                out.push(Line::default());
            }
            Entry::Reply { text, .. } => {
                let mut fenced = false;
                for line in text.split('\n') {
                    if line.trim_start().starts_with("```") {
                        fenced = !fenced;
                        out.push(Line::from(Span::styled(line.to_string(), dim)));
                        continue;
                    }
                    if fenced {
                        out.extend(plain_line(
                            "",
                            line,
                            Style::default().fg(Color::Yellow),
                            width,
                        ));
                    } else if let Some(h) = line.strip_prefix('#') {
                        let h = h.trim_start_matches('#').trim();
                        out.extend(plain_line(
                            "",
                            h,
                            Style::default().add_modifier(Modifier::BOLD),
                            width,
                        ));
                    } else {
                        out.extend(markdown_line(line, Style::default(), width));
                    }
                }
            }
            Entry::Note(text) => {
                for line in text.lines() {
                    out.extend(plain_line("· ", line, dim, width));
                }
            }
            Entry::Raw(text) | Entry::Output(text) => {
                for line in text.trim_end_matches('\n').split('\n') {
                    out.extend(plain_line("", line, dim, width));
                }
            }
            Entry::Diff { path, text } => {
                out.extend(plain_line(
                    "✎ ",
                    path,
                    Style::default().add_modifier(Modifier::BOLD),
                    width,
                ));
                for line in text.lines() {
                    let mark = line.split_once('│').and_then(|(_, r)| r.chars().next());
                    let style = match mark {
                        Some('+') => Style::default().fg(Color::Green),
                        Some('-') => Style::default().fg(Color::Red),
                        _ => dim,
                    };
                    out.extend(plain_line("", line, style, width));
                }
            }
            Entry::Question { question, options } => {
                gap(&mut out);
                let bold = Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD);
                out.extend(plain_line("? ", question, bold, width));
                for (i, option) in options.iter().enumerate() {
                    out.extend(plain_line(
                        &format!("  {}. ", i + 1),
                        option,
                        Style::default(),
                        width,
                    ));
                }
                if !options.is_empty() {
                    let own = format!("  {}. ", options.len() + 1);
                    out.extend(plain_line(&own, "something else (type it)", dim, width));
                }
            }
            Entry::Ask(prompt) => {
                let bold = Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD);
                out.extend(plain_line("? ", prompt, bold, width));
            }
            Entry::Error(text) => {
                out.extend(plain_line(
                    "✗ ",
                    text,
                    Style::default().fg(Color::Red),
                    width,
                ));
            }
            Entry::Done(text) => {
                out.extend(plain_line(
                    "· ",
                    text,
                    dim.add_modifier(Modifier::ITALIC),
                    width,
                ));
                out.push(Line::default());
            }
            Entry::Exited(code) => {
                let text = match code {
                    Some(0) | None => "the session ended (Ctrl-D closes it)".to_string(),
                    Some(c) => format!("the session ended with {c} (Ctrl-D closes it)"),
                };
                out.extend(plain_line(
                    "· ",
                    &text,
                    Style::default().fg(Color::Red),
                    width,
                ));
            }
        }
    }
    while out.last().is_some_and(|l| l.width() == 0) {
        out.pop();
    }
    out
}

struct Remote {
    cfg: RemoteCfg,
    tx: Option<UnboundedSender<Value>>,
    status: String,
}

enum Overlay {
    /// Picking the remote for a new tab: the remotes, then "add one".
    Pick(usize),
    Add(String),
    Close,
}

struct App {
    identity: Arc<Identity>,
    me: String,
    remotes: Vec<Remote>,
    tabs: Vec<Tab>,
    current: usize,
    input: Vec<char>,
    cursor: usize,
    history: Vec<String>,
    browsing: Option<usize>,
    overlay: Option<Overlay>,
    /// The tag of the tab this TUI asked for, to switch to when it opens.
    pending: Option<String>,
    /// Enter was pressed with no tab: the line typed goes to the tab that
    /// opens for it, once it does.
    send_on_open: bool,
    /// A remote to open a tab on once it says hello.
    open_on_hello: Option<usize>,
    /// The remote a session was last opened on, for Ctrl-T with no tab.
    last_remote: Option<usize>,
    /// The sessions closed, the last last, for Ctrl-Shift-T to reopen:
    /// their remote, saved file and directory.
    closed: Vec<(usize, String, String)>,
    message: Option<String>,
    tick: usize,
    quit: bool,
    ui: UnboundedSender<Net>,
    /// Where the list of sessions was last drawn, and the first item shown,
    /// to tell which one a click is on.
    sidebar: Rect,
    sidebar_offset: usize,
    /// The sessions it opens run as `uz --drive`.
    drive: Drive,
}

impl App {
    fn tab(&mut self) -> Option<&mut Tab> {
        self.tabs.get_mut(self.current)
    }

    fn connect(&mut self, r: usize) {
        let cfg = self.remotes[r].cfg.clone();
        tokio::spawn(keep_connected(
            r,
            self.identity.clone(),
            cfg,
            self.ui.clone(),
        ));
    }

    fn select(&mut self, i: usize) {
        if i < self.tabs.len() {
            self.current = i;
            self.tabs[i].unread = false;
        }
    }

    /// Keeps the tabs in order, by remote then id, the current one current.
    fn sort(&mut self) {
        let key = self.tabs.get(self.current).map(|t| (t.remote, t.id));
        self.tabs.sort_by_key(|t| (t.remote, t.id));
        if let Some(key) = key
            && let Some(i) = self.tabs.iter().position(|t| (t.remote, t.id) == key)
        {
            self.current = i;
        }
        self.current = self.current.min(self.tabs.len().saturating_sub(1));
    }

    fn on_net(&mut self, net: Net) {
        match net {
            Net::Up(r, tx) => {
                self.remotes[r].tx = Some(tx);
                self.remotes[r].status = "connected".into();
            }
            Net::Down(r, why) => {
                self.remotes[r].tx = None;
                self.remotes[r].status = why;
            }
            Net::Paired(Ok(cfg)) => {
                let mut cfgs: Vec<RemoteCfg> = self.remotes.iter().map(|r| r.cfg.clone()).collect();
                let known = cfgs.len();
                let r = add_remote(&mut cfgs, cfg);
                if let Err(err) = write_remotes(&cfgs) {
                    self.message = Some(format!("{err:#}"));
                }
                if r == known {
                    self.remotes.push(Remote {
                        cfg: cfgs[r].clone(),
                        tx: None,
                        status: "connecting".into(),
                    });
                    self.connect(r);
                    self.open_on_hello = Some(r);
                } else {
                    self.remotes[r].cfg = cfgs[r].clone();
                    self.open(r);
                }
                self.message = Some(format!("paired with {}", cfgs[r].name));
            }
            Net::Paired(Err(err)) => self.message = Some(format!("pairing: {err:#}")),
            Net::Msg(r, msg) => self.on_msg(r, msg),
        }
    }

    fn on_msg(&mut self, r: usize, msg: Value) {
        match msg["ev"].as_str() {
            Some("hello") => {
                let current = self.tabs.get(self.current).map(|t| (t.remote, t.id));
                self.tabs.retain(|t| t.remote != r);
                for meta in msg["sessions"].as_array().into_iter().flatten() {
                    let mut tab = Tab::new(r, meta);
                    for event in meta["log"].as_array().into_iter().flatten() {
                        tab.apply(event);
                    }
                    self.tabs.push(tab);
                }
                self.sort();
                if let Some(key) = current
                    && let Some(i) = self.tabs.iter().position(|t| (t.remote, t.id) == key)
                {
                    self.current = i;
                }
                if self.open_on_hello == Some(r) {
                    self.open_on_hello = None;
                    if !self.tabs.iter().any(|t| t.remote == r) {
                        self.open(r);
                    } else if let Some(i) = self.tabs.iter().position(|t| t.remote == r) {
                        self.select(i);
                    }
                }
            }
            Some("session") => {
                let meta = &msg["session"];
                let id = meta["id"].as_u64().unwrap_or_default();
                match self.tabs.iter_mut().find(|t| t.remote == r && t.id == id) {
                    Some(tab) => tab.update(meta),
                    None => {
                        self.tabs.push(Tab::new(r, meta));
                        self.sort();
                    }
                }
                if let Some(tag) = meta["tag"].as_str()
                    && self.pending.as_deref() == Some(tag)
                {
                    self.pending = None;
                    if let Some(i) = self.tabs.iter().position(|t| t.remote == r && t.id == id) {
                        self.select(i);
                        if std::mem::take(&mut self.send_on_open) {
                            self.submit();
                        }
                    }
                }
            }
            Some("event") => {
                let id = msg["session"].as_u64().unwrap_or_default();
                let current = self.current;
                if let Some((i, tab)) = self
                    .tabs
                    .iter_mut()
                    .enumerate()
                    .find(|(_, t)| t.remote == r && t.id == id)
                {
                    tab.apply(&msg["event"]);
                    if i != current {
                        tab.unread = true;
                    }
                }
            }
            Some("gone") => {
                let id = msg["session"].as_u64().unwrap_or_default();
                if let Some(i) = self.tabs.iter().position(|t| t.remote == r && t.id == id) {
                    let tab = self.tabs.remove(i);
                    if !tab.file.is_empty() {
                        self.closed.retain(|(_, file, _)| *file != tab.file);
                        self.closed.push((r, tab.file, tab.cwd));
                    }
                    if self.current > i || self.current >= self.tabs.len() {
                        self.current = self.current.saturating_sub(1);
                    }
                }
            }
            Some("error") => {
                // The tab asked for may not come: Enter asks again.
                self.pending = None;
                self.send_on_open = false;
                let name = &self.remotes[r].cfg.name;
                self.message = Some(format!(
                    "{name}: {}",
                    msg["message"].as_str().unwrap_or("error")
                ));
            }
            _ => {}
        }
    }

    /// Asks remote `r` for a new session, to switch to when it comes.
    fn open(&mut self, r: usize) {
        self.open_with(r, json!({"op": "open"}));
    }

    /// Sends `msg`, an `open`, to remote `r`, tagged to switch to the
    /// session when it comes; whether it went.
    fn open_with(&mut self, r: usize, mut msg: Value) -> bool {
        let Some(tx) = &self.remotes[r].tx else {
            self.message = Some(format!(
                "{} is not connected: {}",
                self.remotes[r].cfg.name, self.remotes[r].status
            ));
            return false;
        };
        let tag = super::random_token(9).unwrap_or_default();
        msg["tag"] = json!(tag);
        if self.drive.on {
            msg["drive"] = json!(true);
            if let Some(repo) = &self.drive.repo {
                msg["drive_repo"] = json!(repo);
            }
        }
        let _ = tx.send(msg);
        self.pending = Some(tag);
        self.last_remote = Some(r);
        true
    }

    /// Ctrl-T: a new session on the remote of the one on screen, or the one
    /// last opened on, or the only one; the picker only when that's no help.
    fn open_here(&mut self) {
        let r = self
            .tabs
            .get(self.current)
            .map(|t| t.remote)
            .or(self.last_remote)
            .or((self.remotes.len() == 1).then_some(0));
        match r {
            Some(r) => self.open(r),
            None => self.overlay = Some(Overlay::Pick(0)),
        }
    }

    /// Ctrl-Shift-T: the session closed last opened again, as it was, on its
    /// remote and in its directory.
    fn reopen(&mut self) {
        let Some((r, file, cwd)) = self.closed.pop() else {
            self.message = Some("no closed session to reopen".into());
            return;
        };
        if !self.open_with(r, json!({"op": "open", "dir": cwd, "checkout": file})) {
            self.closed.push((r, file, cwd));
        }
    }

    /// Ctrl-Tab and Ctrl-Shift-Tab: the next or the previous session, round.
    fn cycle(&mut self, forward: bool) {
        let n = self.tabs.len();
        if n > 0 {
            let next = if forward {
                (self.current + 1) % n
            } else {
                (self.current + n - 1) % n
            };
            self.select(next);
        }
    }

    fn send_to_current(&mut self, msg: Value) -> bool {
        let Some(tab) = self.tabs.get(self.current) else {
            return false;
        };
        let mut msg = msg;
        msg["session"] = json!(tab.id);
        match &self.remotes[tab.remote].tx {
            Some(tx) => tx.send(msg).is_ok(),
            None => {
                self.message = Some(format!(
                    "{} is not connected",
                    self.remotes[tab.remote].cfg.name
                ));
                false
            }
        }
    }

    fn submit(&mut self) {
        let text: String = self.input.iter().collect();
        if self.tabs.is_empty() {
            // A tab opens for the line, and it goes there once it has.
            if self.pending.is_none() {
                self.open_here();
            }
            let asked = self.pending.is_some() || self.overlay.is_some();
            self.send_on_open = asked && !text.trim().is_empty();
            return;
        }
        if self.tabs[self.current].state == "exited" {
            self.message = Some("the session ended: Ctrl-T opens another".into());
            return;
        }
        if self.send_to_current(json!({"op": "line", "text": text})) {
            if !text.trim().is_empty() && self.history.last() != Some(&text) {
                self.history.push(text);
            }
            self.input.clear();
            self.cursor = 0;
            self.browsing = None;
            if let Some(tab) = self.tab() {
                tab.scroll = 0;
            }
        }
    }

    fn set_input(&mut self, text: &str) {
        self.input = text.chars().collect();
        self.cursor = self.input.len();
    }

    fn on_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        self.message = None;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        if let Some(overlay) = self.overlay.take() {
            self.on_overlay_key(overlay, key);
            return;
        }
        let page = 10;
        match key.code {
            KeyCode::Char('q') if ctrl => self.quit = true,
            KeyCode::Char('c') if ctrl => {
                if self.input.is_empty() {
                    self.quit = true;
                } else {
                    self.input.clear();
                    self.cursor = 0;
                }
            }
            // As in a web browser: Ctrl-Shift-T brings back the session
            // closed last (Alt-Shift-T where the terminal can't tell it from
            // Ctrl-T), Ctrl-T opens one where you are, Ctrl-Tab goes round.
            KeyCode::Char('t' | 'T') if (ctrl || alt) && shift => self.reopen(),
            KeyCode::Char('T') if alt => self.reopen(),
            KeyCode::Char('t') if ctrl => self.open_here(),
            KeyCode::Char('n') if ctrl => self.overlay = Some(Overlay::Pick(0)),
            KeyCode::Tab if ctrl => self.cycle(!shift),
            KeyCode::BackTab if ctrl => self.cycle(false),
            // Ctrl-D closes the session straight away, as it ends a shell
            // (Ctrl-Shift-T brings it back); Ctrl-W asks first.
            KeyCode::Char('d') if ctrl => {
                if !self.tabs.is_empty() {
                    self.send_to_current(json!({"op": "close"}));
                }
            }
            KeyCode::Char('w') if ctrl => {
                if !self.tabs.is_empty() {
                    self.overlay = Some(Overlay::Close);
                }
            }
            // Like Ctrl-L in uz: the screen and the context go, the line
            // being typed stays. The remote's `clear` clears every TUI's tab.
            KeyCode::Char('l') if ctrl => {
                if self
                    .tabs
                    .get(self.current)
                    .is_some_and(|t| t.state != "exited")
                    && self.send_to_current(json!({"op": "clear"}))
                    && let Some(tab) = self.tab()
                {
                    tab.scroll = 0;
                }
            }
            KeyCode::Char('j') if ctrl => self.insert('\n'),
            KeyCode::Enter if alt || key.modifiers.contains(KeyModifiers::SHIFT) => {
                self.insert('\n')
            }
            KeyCode::Enter => self.submit(),
            KeyCode::Esc => {
                if self
                    .tabs
                    .get(self.current)
                    .is_some_and(|t| t.state == "busy" || t.state == "waiting")
                {
                    self.send_to_current(json!({"op": "stop"}));
                }
            }
            KeyCode::Up | KeyCode::Down if alt || ctrl => self.cycle(key.code == KeyCode::Down),
            KeyCode::Char(c @ '1'..='9') if alt => {
                self.select(c as usize - '1' as usize);
            }
            KeyCode::PageUp => {
                if let Some(tab) = self.tab() {
                    tab.scroll += page;
                }
            }
            KeyCode::PageDown => {
                if let Some(tab) = self.tab() {
                    tab.scroll = tab.scroll.saturating_sub(page);
                }
            }
            KeyCode::Up if key.modifiers.contains(KeyModifiers::SHIFT) => {
                if let Some(tab) = self.tab() {
                    tab.scroll += 1;
                }
            }
            KeyCode::Down if key.modifiers.contains(KeyModifiers::SHIFT) => {
                if let Some(tab) = self.tab() {
                    tab.scroll = tab.scroll.saturating_sub(1);
                }
            }
            KeyCode::Up => {
                if self.history.is_empty() {
                    return;
                }
                let i = match self.browsing {
                    Some(i) => i.saturating_sub(1),
                    None => self.history.len() - 1,
                };
                self.browsing = Some(i);
                let line = self.history[i].clone();
                self.set_input(&line);
            }
            KeyCode::Down => match self.browsing {
                Some(i) if i + 1 < self.history.len() => {
                    self.browsing = Some(i + 1);
                    let line = self.history[i + 1].clone();
                    self.set_input(&line);
                }
                Some(_) => {
                    self.browsing = None;
                    self.set_input("");
                }
                None => {}
            },
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.input.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.input.len(),
            KeyCode::Char('a') if ctrl => self.cursor = 0,
            KeyCode::Char('e') if ctrl => self.cursor = self.input.len(),
            KeyCode::Char('u') if ctrl => {
                self.input.drain(..self.cursor);
                self.cursor = 0;
            }
            KeyCode::Char('k') if ctrl => self.input.truncate(self.cursor),
            KeyCode::Backspace if alt || ctrl => {
                let mut start = self.cursor;
                while start > 0 && self.input[start - 1] == ' ' {
                    start -= 1;
                }
                while start > 0 && self.input[start - 1] != ' ' {
                    start -= 1;
                }
                self.input.drain(start..self.cursor);
                self.cursor = start;
            }
            KeyCode::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.input.remove(self.cursor);
                }
            }
            KeyCode::Delete => {
                if self.cursor < self.input.len() {
                    self.input.remove(self.cursor);
                }
            }
            KeyCode::Char(c) if !ctrl => self.insert(c),
            _ => {}
        }
    }

    fn insert(&mut self, c: char) {
        self.input.insert(self.cursor, c);
        self.cursor += 1;
    }

    fn on_overlay_key(&mut self, overlay: Overlay, key: KeyEvent) {
        if key.code == KeyCode::Esc {
            self.send_on_open = false;
        }
        match overlay {
            Overlay::Pick(sel) => {
                let n = self.remotes.len() + 1;
                match key.code {
                    KeyCode::Esc => {}
                    KeyCode::Up => self.overlay = Some(Overlay::Pick((sel + n - 1) % n)),
                    KeyCode::Down | KeyCode::Tab => {
                        self.overlay = Some(Overlay::Pick((sel + 1) % n))
                    }
                    KeyCode::Char(c @ '1'..='9') if (c as usize - '1' as usize) < n => {
                        self.pick(c as usize - '1' as usize)
                    }
                    KeyCode::Enter => self.pick(sel),
                    _ => self.overlay = Some(Overlay::Pick(sel)),
                }
            }
            Overlay::Add(mut text) => match key.code {
                KeyCode::Esc => {}
                KeyCode::Enter => match PairUrl::parse(&text) {
                    Ok(url) => {
                        let identity = self.identity.clone();
                        let ui = self.ui.clone();
                        self.message = Some(format!("pairing with {}", url.address));
                        tokio::spawn(async move {
                            let _ = ui.send(Net::Paired(pair(&identity, &url).await));
                        });
                    }
                    Err(err) => {
                        self.message = Some(format!("{err:#}"));
                        self.overlay = Some(Overlay::Add(text));
                    }
                },
                KeyCode::Backspace => {
                    text.pop();
                    self.overlay = Some(Overlay::Add(text));
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.overlay = Some(Overlay::Add(String::new()))
                }
                KeyCode::Char(c) => {
                    text.push(c);
                    self.overlay = Some(Overlay::Add(text));
                }
                _ => self.overlay = Some(Overlay::Add(text)),
            },
            Overlay::Close => {
                // Ctrl-D says yes, as Ctrl-D alone closes it.
                let ctrl_d =
                    key.code == KeyCode::Char('d') && key.modifiers.contains(KeyModifiers::CONTROL);
                if ctrl_d
                    || matches!(
                        key.code,
                        KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter
                    )
                {
                    self.send_to_current(json!({"op": "close"}));
                }
            }
        }
    }

    fn pick(&mut self, i: usize) {
        if i < self.remotes.len() {
            self.open(i);
        } else {
            self.overlay = Some(Overlay::Add(String::new()));
        }
    }

    fn on_paste(&mut self, text: String) {
        match &mut self.overlay {
            Some(Overlay::Add(t)) => t.push_str(text.trim()),
            Some(_) => {}
            None => {
                for c in text.replace("\r\n", "\n").replace('\r', "\n").chars() {
                    self.insert(c);
                }
            }
        }
    }

    fn draw(&mut self, frame: &mut Frame) {
        let [body, status] =
            Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(frame.area());
        let [side, main] =
            Layout::horizontal([Constraint::Length(SIDEBAR), Constraint::Min(20)]).areas(body);
        self.draw_tabs(frame, side);
        self.draw_main(frame, main);
        self.draw_status(frame, status);
        match &self.overlay {
            Some(Overlay::Pick(sel)) => self.draw_pick(frame, *sel),
            Some(Overlay::Add(text)) => draw_add(frame, text),
            Some(Overlay::Close) => {
                draw_confirm(frame, "Close this session on its remote? y/N (^D yes)")
            }
            None => {}
        }
    }

    fn draw_tabs(&mut self, frame: &mut Frame, area: Rect) {
        let dim = Style::default().fg(Color::DarkGray);
        let width = area.width.saturating_sub(4) as usize;
        let mut items: Vec<ListItem> = self
            .tabs
            .iter()
            .enumerate()
            .map(|(i, tab)| {
                let (mark, color) = tab.marker(self.tick);
                let title = if tab.title.is_empty() {
                    format!("session {}", tab.id)
                } else {
                    tab.title.clone()
                };
                let mut style = Style::default();
                if tab.unread {
                    style = style.add_modifier(Modifier::BOLD).fg(Color::White);
                }
                let num = if i < 9 {
                    format!("{} ", i + 1)
                } else {
                    "  ".into()
                };
                let dir = tab.cwd.rsplit('/').next().unwrap_or_default();
                let remote = &self.remotes[tab.remote].cfg.name;
                ListItem::new(vec![
                    Line::from(vec![
                        Span::styled(num, dim),
                        Span::styled(format!("{mark} "), Style::default().fg(color)),
                        Span::styled(fit(&title, width.saturating_sub(4)), style),
                    ]),
                    Line::from(Span::styled(
                        fit(&format!("    {remote} · {dir}"), width),
                        dim,
                    )),
                ])
            })
            .collect();
        items.push(ListItem::new(Line::from(Span::styled(
            "  + new session  ^N",
            dim,
        ))));
        let mut state = ListState::default();
        if !self.tabs.is_empty() {
            state.select(Some(self.current));
        }
        let block = Block::default().borders(Borders::RIGHT).border_style(dim);
        self.sidebar = block.inner(area);
        let list = List::new(items)
            .block(block)
            .highlight_style(Style::default().bg(Color::Rgb(40, 44, 52)));
        frame.render_stateful_widget(list, area, &mut state);
        self.sidebar_offset = state.offset();
    }

    /// The item of the sessions list at row `row` of the screen: a tab, or
    /// `tabs.len()` for "+ new session".
    fn sidebar_item(&self, column: u16, row: u16) -> Option<usize> {
        let area = self.sidebar;
        if column < area.x
            || column >= area.x + area.width
            || row < area.y
            || row >= area.y + area.height
        {
            return None;
        }
        let mut y = area.y;
        for i in self.sidebar_offset..=self.tabs.len() {
            y += if i < self.tabs.len() { 2 } else { 1 };
            if row < y {
                return Some(i);
            }
        }
        None
    }

    fn on_mouse(&mut self, mouse: MouseEvent) {
        if self.overlay.is_some() {
            return;
        }
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                match self.sidebar_item(mouse.column, mouse.row) {
                    Some(i) if i < self.tabs.len() => {
                        self.message = None;
                        self.select(i);
                    }
                    Some(_) => self.overlay = Some(Overlay::Pick(0)),
                    None => {}
                }
            }
            MouseEventKind::ScrollUp => {
                if let Some(tab) = self.tab() {
                    tab.scroll += 3;
                }
            }
            MouseEventKind::ScrollDown => {
                if let Some(tab) = self.tab() {
                    tab.scroll = tab.scroll.saturating_sub(3);
                }
            }
            _ => {}
        }
    }

    fn input_lines(&self, width: usize) -> (Vec<Line<'static>>, (u16, u16)) {
        let prompt = Style::default()
            .fg(Color::Rgb(220, 151, 35))
            .add_modifier(Modifier::BOLD);
        let mut lines = Vec::new();
        let mut line: Vec<Span<'static>> = vec![Span::styled("₿ ", prompt)];
        let (mut x, mut y) = (2usize, 0usize);
        let mut cursor = (2u16, 0u16);
        let mut run = String::new();
        for (i, &c) in self.input.iter().enumerate() {
            if i == self.cursor {
                cursor = (x as u16, y as u16);
            }
            let w = c.width().unwrap_or(0);
            if c == '\n' || x + w > width {
                line.push(Span::raw(std::mem::take(&mut run)));
                lines.push(Line::from(std::mem::take(&mut line)));
                line.push(Span::raw("  "));
                x = 2;
                y += 1;
                if c == '\n' {
                    continue;
                }
                if i == self.cursor {
                    cursor = (x as u16, y as u16);
                }
            }
            run.push(c);
            x += w;
        }
        if self.cursor >= self.input.len() {
            if x >= width {
                line.push(Span::raw(std::mem::take(&mut run)));
                lines.push(Line::from(std::mem::take(&mut line)));
                line.push(Span::raw("  "));
                x = 2;
                y += 1;
            }
            cursor = (x as u16, y as u16);
        }
        line.push(Span::raw(run));
        lines.push(Line::from(line));
        (lines, cursor)
    }

    fn draw_main(&mut self, frame: &mut Frame, area: Rect) {
        let inner = Rect {
            x: area.x + 1,
            width: area.width.saturating_sub(2),
            ..area
        };
        let (input, cursor) = self.input_lines(inner.width as usize);
        let input_height = (input.len() as u16).clamp(1, 8);
        let [chat, rule, input_area] = Layout::vertical([
            Constraint::Min(1),
            Constraint::Length(1),
            Constraint::Length(input_height),
        ])
        .areas(inner);
        let dim = Style::default().fg(Color::DarkGray);
        let me = self.me.clone();
        let waiting = match self.tabs.get(self.current) {
            Some(tab) if tab.state == "waiting" => " answer ",
            Some(tab) if tab.state == "busy" => " working · Esc stops ",
            _ => "",
        };
        match self.tabs.get_mut(self.current) {
            Some(tab) => {
                let height = chat.height as usize;
                let total = tab.lines(chat.width, &me).len();
                tab.scroll = tab.scroll.min(total.saturating_sub(height));
                let end = total - tab.scroll;
                let lines = tab.lines(chat.width, &me);
                let start = end.saturating_sub(height);
                let shown: Vec<Line> = lines[start..end].to_vec();
                // Short transcripts sit at the bottom, by the input.
                let pad = height.saturating_sub(shown.len()) as u16;
                let area = Rect {
                    y: chat.y + pad,
                    height: chat.height - pad,
                    ..chat
                };
                frame.render_widget(Paragraph::new(shown), area);
            }
            None => {
                let hint = if self.remotes.is_empty() {
                    "No remotes yet: run `uz --remote` somewhere, then Ctrl-T and paste its URL."
                } else {
                    "No sessions yet: Ctrl-T opens one."
                };
                let area = Rect {
                    y: chat.y + chat.height.saturating_sub(1),
                    height: 1,
                    ..chat
                };
                frame.render_widget(Paragraph::new(Span::styled(hint, dim)), area);
            }
        }
        let width = rule.width as usize;
        let label_width = waiting.chars().count();
        let rule_line = Line::from(vec![
            Span::styled("─".repeat(width.saturating_sub(label_width)), dim),
            Span::styled(waiting, Style::default().fg(Color::Yellow)),
        ]);
        frame.render_widget(Paragraph::new(rule_line), rule);
        let skip = (input.len() as u16).saturating_sub(input_height);
        let shown: Vec<Line> = input.into_iter().skip(skip as usize).collect();
        frame.render_widget(Paragraph::new(shown), input_area);
        if self.overlay.is_none() {
            frame.set_cursor_position((
                input_area.x + cursor.0,
                input_area.y + cursor.1.saturating_sub(skip),
            ));
        }
    }

    fn draw_status(&self, frame: &mut Frame, area: Rect) {
        let dim = Style::default().fg(Color::DarkGray);
        let mut spans = Vec::new();
        if let Some(message) = &self.message {
            spans.push(Span::styled(
                format!(" {message} "),
                Style::default().fg(Color::Yellow),
            ));
        } else if let Some(tab) = self.tabs.get(self.current) {
            let remote = &self.remotes[tab.remote];
            let (mark, color) = if remote.tx.is_some() {
                ("●", Color::Green)
            } else {
                ("●", Color::Red)
            };
            spans.push(Span::styled(
                format!(" {mark} "),
                Style::default().fg(color),
            ));
            spans.push(Span::raw(remote.cfg.name.clone()));
            if remote.tx.is_none() {
                spans.push(Span::styled(
                    format!(" ({})", remote.status),
                    Style::default().fg(Color::Red),
                ));
            }
            spans.push(Span::styled(format!("  {}", tilde(&tab.cwd)), dim));
        } else {
            let up = self.remotes.iter().filter(|r| r.tx.is_some()).count();
            spans.push(Span::styled(
                format!(" {up}/{} remotes connected", self.remotes.len()),
                dim,
            ));
        }
        let keys = "  Enter send · Esc stop · ^L clear · ^T new · ^D close · ^⇧T reopen · ^Tab switch · ^Q quit";
        spans.push(Span::styled(keys, dim));
        frame.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn draw_pick(&self, frame: &mut Frame, sel: usize) {
        let height = self.remotes.len() as u16 + 4;
        let area = centered(frame.area(), 56, height);
        frame.render_widget(Clear, area);
        let mut items: Vec<ListItem> = self
            .remotes
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let (mark, color) = if r.tx.is_some() {
                    ("●", Color::Green)
                } else {
                    ("●", Color::Red)
                };
                ListItem::new(Line::from(vec![
                    Span::raw(format!(" {} ", i + 1)),
                    Span::styled(format!("{mark} "), Style::default().fg(color)),
                    Span::raw(r.cfg.name.clone()),
                    Span::styled(
                        format!("  {}", r.cfg.address),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]))
            })
            .collect();
        items.push(ListItem::new(Line::from(format!(
            " {} + pair a new remote (paste its URL)",
            self.remotes.len() + 1
        ))));
        let mut state = ListState::default();
        state.select(Some(sel));
        let list = List::new(items)
            .block(Block::bordered().title(" new session on… "))
            .highlight_style(
                Style::default()
                    .bg(Color::Rgb(40, 44, 52))
                    .add_modifier(Modifier::BOLD),
            );
        frame.render_stateful_widget(list, area, &mut state);
    }
}

fn draw_add(frame: &mut Frame, text: &str) {
    let area = centered(frame.area(), 72, 5);
    frame.render_widget(Clear, area);
    let block = Block::bordered().title(" pair: paste the URL uz --remote printed ");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let width = inner.width as usize;
    let shown: String = {
        let chars: Vec<char> = text.chars().collect();
        let skip = chars.len().saturating_sub(width.saturating_sub(1));
        chars[skip..].iter().collect()
    };
    let x = shown.chars().count() as u16;
    frame.render_widget(Paragraph::new(shown), Rect { height: 1, ..inner });
    let hint = Span::styled(
        "Enter pairs · Esc cancels",
        Style::default().fg(Color::DarkGray),
    );
    frame.render_widget(
        Paragraph::new(hint),
        Rect {
            y: inner.y + 2,
            height: 1,
            ..inner
        },
    );
    frame.set_cursor_position((inner.x + x, inner.y));
}

fn draw_confirm(frame: &mut Frame, text: &str) {
    let area = centered(frame.area(), text.chars().count() as u16 + 4, 3);
    frame.render_widget(Clear, area);
    frame.render_widget(Paragraph::new(text).block(Block::bordered()), area);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 3,
        width,
        height,
    }
}

/// `text` cut to `width` columns, with … when cut.
fn fit(text: &str, width: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for c in text.chars() {
        let w = c.width().unwrap_or(0);
        if used + w > width.saturating_sub(1) && text.chars().count() > out.chars().count() + 1 {
            out.push('…');
            return out;
        }
        out.push(c);
        used += w;
    }
    out
}

fn tilde(path: &str) -> String {
    match std::env::var("HOME") {
        Ok(home) if !home.is_empty() && path.starts_with(&home) => {
            format!("~{}", &path[home.len()..])
        }
        _ => path.to_string(),
    }
}

pub fn main(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}\n");
        println!("A chat with the sessions of `uz --remote`, on this machine or others. With");
        println!("a URL, the one `uz --remote` printed, it pairs with that remote first and");
        println!("keeps it in remotes.yaml in the user config, so next time it connects by");
        println!("itself. Sessions are tabs on the left, of every remote. As in a web browser,");
        println!("Ctrl-T opens one where you are (Ctrl-N on another remote), Ctrl-D closes it,");
        println!("Ctrl-Shift-T opens the one closed last again and Ctrl-Tab goes through them.");
        println!("Enter sends, Esc stops the model, Ctrl-Q quits (the sessions go on on their");
        println!("remotes). With --drive (UZ_DRIVE, drive: true), the sessions it opens");
        println!("run as `uz --drive`: they suggest what's next and run the work packages");
        println!("approved on the board, and --drive-repo (a forge, host/owner or");
        println!("host/owner/name) says where `uz work draft` reads issues from.");
        return ExitCode::SUCCESS;
    }
    let mut urls = Vec::new();
    let mut drive_repo = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--tui" | "--drive" => {}
            "--drive-repo" => drive_repo = rest.next().cloned(),
            a if a.starts_with("--drive-repo=") => {
                drive_repo = Some(a["--drive-repo=".len()..].to_string())
            }
            a if !a.starts_with('-') => urls.push(a),
            other => {
                eprintln!("uz --tui: unknown argument '{other}'\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let drive = Drive {
        on: crate::flag::on(args, "--drive"),
        repo: crate::flag::value(drive_repo, "--drive-repo"),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    match runtime.block_on(run(urls.first().copied(), drive)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz --tui: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// `--drive` for the sessions this TUI opens, and its forge repo.
#[derive(Default)]
struct Drive {
    on: bool,
    repo: Option<String>,
}

async fn run(url: Option<&str>, drive: Drive) -> Result<()> {
    let identity = Arc::new(identity()?);
    let mut cfgs = read_remotes();
    let mut open_on_hello = None;
    if let Some(url) = url {
        let url = PairUrl::parse(url)?;
        eprintln!("· pairing with {}", url.address);
        let cfg = pair(&identity, &url).await?;
        let r = add_remote(&mut cfgs, cfg);
        write_remotes(&cfgs)?;
        eprintln!(
            "· paired with {}, kept in {}",
            cfgs[r].name,
            remotes_path().display()
        );
        open_on_hello = Some(r);
    }
    let (ui, mut net) = unbounded_channel();
    let mut app = App {
        identity,
        me: super::whoami(),
        remotes: cfgs
            .into_iter()
            .map(|cfg| Remote {
                cfg,
                tx: None,
                status: "connecting".into(),
            })
            .collect(),
        tabs: Vec::new(),
        current: 0,
        input: Vec::new(),
        cursor: 0,
        history: Vec::new(),
        browsing: None,
        overlay: None,
        pending: None,
        send_on_open: false,
        open_on_hello,
        last_remote: None,
        closed: Vec::new(),
        message: None,
        tick: 0,
        quit: false,
        ui,
        sidebar: Rect::default(),
        sidebar_offset: 0,
        drive,
    };
    for r in 0..app.remotes.len() {
        app.connect(r);
    }
    let mut terminal = ratatui::init();
    let _ = crossterm::execute!(std::io::stdout(), EnableBracketedPaste, EnableMouseCapture);
    // Where the terminal can, keys come with all their modifiers, so
    // Ctrl-Tab and Ctrl-Shift-T are told from Tab and Ctrl-T.
    let enhanced = crossterm::terminal::supports_keyboard_enhancement().unwrap_or(false);
    if enhanced {
        let _ = crossterm::execute!(
            std::io::stdout(),
            PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
        );
    }
    // tmux answers no to that but hands them on as CSI u to a program that
    // asks with xterm's modifyOtherKeys, when its extended-keys is on.
    let other_keys = !enhanced && std::env::var_os("TMUX").is_some();
    if other_keys {
        let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\x1b[>4;2m");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
    let mut events = EventStream::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(120));
    let result: Result<()> = async {
        loop {
            terminal.draw(|f| app.draw(f))?;
            tokio::select! {
                Some(event) = events.next() => match event? {
                    Event::Key(key) => app.on_key(key),
                    Event::Paste(text) => app.on_paste(text),
                    Event::Mouse(mouse) => app.on_mouse(mouse),
                    _ => {}
                },
                Some(msg) = net.recv() => {
                    app.on_net(msg);
                    // A burst comes at once: take it all before drawing.
                    while let Ok(msg) = net.try_recv() {
                        app.on_net(msg);
                    }
                }
                _ = ticker.tick() => {
                    if app.tabs.iter().any(|t| t.state == "busy" || t.state == "starting") {
                        app.tick += 1;
                    } else {
                        continue;
                    }
                }
            }
            if app.quit {
                return Ok(());
            }
        }
    }
    .await;
    if enhanced {
        let _ = crossterm::execute!(std::io::stdout(), PopKeyboardEnhancementFlags);
    }
    if other_keys {
        let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\x1b[>4m");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
    let _ = crossterm::execute!(
        std::io::stdout(),
        DisableBracketedPaste,
        DisableMouseCapture
    );
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(lines: &[Line]) -> Vec<String> {
        lines.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn wraps_at_spaces() {
        let chars = "hello brave new world"
            .chars()
            .map(|c| (c, Style::default()))
            .collect();
        assert_eq!(text(&wrap(chars, 12, 0)), ["hello brave", "new world"]);
    }

    #[test]
    fn replies_run_together() {
        let mut tab = Tab::new(0, &json!({"id": 1}));
        tab.apply(&json!({"type": "text", "text": "Hel"}));
        tab.apply(&json!({"type": "text", "text": "lo `x`"}));
        tab.apply(&json!({"type": "reply_end"}));
        tab.apply(&json!({"type": "text", "text": "again"}));
        assert_eq!(tab.entries.len(), 2);
        assert_eq!(text(tab.lines(40, "me")), ["Hello x", "again"]);
    }

    #[test]
    fn remotes_get_names_of_their_own() {
        let mut remotes = Vec::new();
        let cfg = |name: &str, fp: &str| RemoteCfg {
            name: name.into(),
            address: format!("{name}:4778"),
            fp: fp.into(),
        };
        assert_eq!(add_remote(&mut remotes, cfg("box", "a")), 0);
        assert_eq!(add_remote(&mut remotes, cfg("box", "b")), 1);
        assert_eq!(remotes[1].name, "box-2");
        assert_eq!(add_remote(&mut remotes, cfg("other", "a")), 0);
        assert_eq!(remotes[0].address, "other:4778");
    }
}
