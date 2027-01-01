// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `drive document`: a report or a plan handed in with the package, for
//! people to read on the board (`lib/api/src/work/documents.rs` keeps it).
//!
//! It's a Markdown file with its images and files beside it. uz reads the
//! text, finds what it names itself and sends the lot, so none of it is left
//! to the model: a name with no file, or one that isn't beside the document,
//! is an error before anything is sent. So is drive's token for the forge in
//! any of it.

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use pulldown_cmark::{Event, Options, Parser, Tag};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

use super::trace;

/// The most all of it weighs: the API takes 1 MB of text and 10 MB of files.
const MOST_BYTES: u64 = 11_000_000;

/// A document as the API takes it.
#[derive(Debug)]
pub(super) struct Document {
    text: String,
    /// By their path beside it.
    files: Vec<(String, Vec<u8>)>,
}

impl Document {
    pub(super) fn to_json(&self) -> Value {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|(name, content)| json!({"name": name, "content": BASE64.encode(content)}))
            .collect();
        json!({"body": self.text, "files": files})
    }

    /// What went with it, in a line.
    pub(super) fn with(&self) -> String {
        let names: Vec<&str> = self.files.iter().map(|(name, _)| name.as_str()).collect();
        match names.is_empty() {
            true => "no images or files".into(),
            false => names.join(", "),
        }
    }
}

/// The file a link or an image in the text names; `None` for a web address
/// or a place in the text. The board reads it the same way (`targetOf` in
/// `lib/console/src/lib/document.ts`).
fn named(target: &str) -> Option<String> {
    let scheme = target.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    let mut path = target.split(['?', '#']).next().unwrap_or_default();
    if scheme || path.is_empty() {
        return None;
    }
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    let plain = percent_encoding::percent_decode_str(path).decode_utf8();
    Some(plain.map_or_else(|_| path.to_string(), |p| p.into_owned()))
}

/// What the images and links of `text` name, each once.
fn names(text: &str) -> BTreeSet<String> {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS;
    Parser::new_ext(text, options)
        .filter_map(|event| match event {
            Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) => {
                named(&dest_url)
            }
            _ => None,
        })
        .collect()
}

/// The document in `path`, with the files its text names and the `more` that
/// go with it, by their path beside it.
pub(super) fn read(path: &Path, more: &[String]) -> Result<Document> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the document {}", path.display()))?;
    let real = path.canonicalize()?;
    let dir = real.parent().context("the document is in no directory")?;
    let mut names = names(&text);
    names.extend(more.iter().filter_map(|name| {
        let name = name.trim().trim_start_matches("./");
        (!name.is_empty()).then(|| name.to_string())
    }));
    let mut files = Vec::new();
    let mut wrong = Vec::new();
    let mut size = text.len() as u64;
    for name in names {
        // Resolved, so neither `..` nor a symlink leads out of it.
        let file = match dir.join(&name).canonicalize() {
            Ok(file) if !file.starts_with(dir) || name.split('/').any(|p| p == "..") => {
                wrong.push(format!("{name} (not beside it)"));
                continue;
            }
            Ok(file) if file.is_file() => file,
            _ => {
                wrong.push(format!("{name} (no such file)"));
                continue;
            }
        };
        size += file.metadata()?.len();
        if size > MOST_BYTES {
            bail!("the document and its files are over 11 MB: make the images smaller");
        }
        files.push((name, std::fs::read(&file)?));
    }
    if !wrong.is_empty() {
        bail!(
            "nothing is handed in: the document names what can't go with it: {}. Put each in \
             {} or below it, name it by its path from there, or take the link out",
            wrong.join(", "),
            dir.display()
        );
    }
    let parts = files.iter().map(|(_, content)| content.as_slice());
    if parts.chain([text.as_bytes()]).any(trace::gives_away) {
        bail!("nothing is handed in: drive's token for the forge is in it. Take it out first");
    }
    Ok(Document { text, files })
}

/// The page of document `version` of `key`, when the board's `api` is next
/// to a console as ours is (`https://api.<console>`).
pub(super) fn page(api: &str, key: &str, version: i64) -> Option<String> {
    let console = api.strip_prefix("https://api.")?;
    Some(format!("https://{console}/work?wp={key}&doc={version}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lay(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            let file = dir.path().join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, content).unwrap();
        }
        dir
    }

    #[test]
    fn a_document_takes_along_what_it_names() {
        let text = "# Report\n\n![c](images/a%20chart.png) ![c](./images/a%20chart.png)\n\n\
                    [runs](data/runs.csv#top), [site](https://example.com/x.png), \
                    [mail](mailto:a@example.com), [below](#numbers) and [ref][r]\n\n\
                    `![not](an-image.png)`\n\n```\n[nor](a-link.txt)\n```\n\n[r]: notes.txt\n";
        let dir = lay(&[
            ("out/report.md", text),
            ("out/images/a chart.png", "png"),
            ("out/data/runs.csv", "1,2"),
            ("out/notes.txt", "n"),
            ("out/raw.json", "{}"),
            ("out/unnamed.txt", "left here"),
        ]);
        let report = dir.path().join("out/report.md");
        let document = read(&report, &["./raw.json".into()]).unwrap();
        assert_eq!(
            document.with(),
            "data/runs.csv, images/a chart.png, notes.txt, raw.json"
        );
        let sent = document.to_json();
        assert_eq!(sent["body"], text);
        assert_eq!(
            sent["files"][0],
            json!({"name": "data/runs.csv", "content": "MSwy"})
        );
    }

    #[test]
    fn a_document_takes_nothing_from_elsewhere() {
        let dir = lay(&[
            (
                "out/report.md",
                "![a](gone.png) [b](../secret) [c](/etc/passwd) [d](link) [e](images)",
            ),
            ("out/images/x.png", ""),
            ("secret", "s"),
        ]);
        std::os::unix::fs::symlink(dir.path().join("secret"), dir.path().join("out/link")).unwrap();
        let err = read(&dir.path().join("out/report.md"), &[]).unwrap_err();
        let err = err.to_string();
        for (name, why) in [
            ("gone.png", "no such file"),
            ("../secret", "not beside it"),
            ("/etc/passwd", "not beside it"),
            ("link", "not beside it"),
            ("images", "no such file"),
        ] {
            assert!(err.contains(&format!("{name} ({why})")), "{name}: {err}");
        }
    }

    #[test]
    fn the_page_is_the_consoles() {
        assert_eq!(
            page("https://api.example.com", "WP-3", 2).as_deref(),
            Some("https://example.com/work?wp=WP-3&doc=2")
        );
        assert_eq!(page("http://localhost:8000", "WP-3", 2), None);
    }
}
