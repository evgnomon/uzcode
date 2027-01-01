// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The document a package hands in (ADR-0005): a report or a plan in
//! Markdown, with the images and files it names, for people to read on the
//! board.
//!
//! Each delivery is a version, counted from 1, and stays as it was handed
//! in: the database refuses to change one. The same one sent again, as by a
//! uz that never heard the answer, is the delivery that's there already.
//!
//! What's in a document is whatever a model wrote or found, so nothing here
//! trusts it: the text goes out as text, which the console shows without any
//! HTML of its own, and a file goes out as one to keep, never as a page
//! ([`media_type`], `routes::work`).

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{
    By, EventKind, NewEvent, State, WorkError, WorkResult, lock, log, title_from, with_worker,
};
use crate::store::Store;

/// The most a document's text weighs, in bytes.
pub const TEXT_BYTES: usize = 1_000_000;
/// The most its files weigh together.
pub const FILES_BYTES: usize = 10_000_000;
/// The most files it has.
pub const FILES: usize = 100;
/// The most a request with one weighs: its files are a third more in base64.
pub const REQUEST_BYTES: usize = 16_000_000;

/// An image or a file a document names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Its path beside the document: `chart.png`, `data/runs.csv`.
    pub name: String,
    pub content: Vec<u8>,
}

/// A delivery, as a package lists its own.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, Serialize)]
pub struct Delivery {
    pub version: i32,
    pub title: String,
    /// Which uz handed it in, when it said so.
    pub worker: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// A file of a document, without what's in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listed {
    pub name: String,
    pub media_type: &'static str,
    /// In bytes.
    pub size: i64,
}

/// One delivery, to read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Document {
    /// The package's.
    pub key: String,
    #[serde(flatten)]
    pub delivery: Delivery,
    /// Markdown.
    pub body: String,
    pub files: Vec<Listed>,
    /// Every delivery of the package, the first one first.
    pub versions: Vec<Delivery>,
}

/// What a file is sent as: an image by its name's ending, and anything else
/// as bytes nobody guesses at.
pub fn media_type(name: &str) -> &'static str {
    let ending = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ending.as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("svg") => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

/// Whether a file may go by `name`: a path below the document, written one
/// way only.
fn is_name(name: &str) -> bool {
    (1..=200).contains(&name.len())
        && !name.contains(|c: char| c.is_control() || c == '\\')
        && name.split('/').all(|p| !matches!(p, "" | "." | ".."))
}

/// `files` by name, or why they can't be a document's.
fn checked(body: &str, files: &[File]) -> WorkResult<Vec<File>> {
    let no = |why: String| Err(WorkError::Invalid(why));
    if body.len() > TEXT_BYTES || body.contains('\0') {
        return no(format!(
            "a document is text of {TEXT_BYTES} bytes at most, and this is {}{}",
            body.len(),
            if body.contains('\0') {
                ", with a NUL in it"
            } else {
                ""
            }
        ));
    }
    if files.len() > FILES {
        return no(format!(
            "a document has {FILES} files at most, not {}",
            files.len()
        ));
    }
    let size: usize = files.iter().map(|f| f.content.len()).sum();
    if size > FILES_BYTES {
        return no(format!(
            "a document's files are {FILES_BYTES} bytes together at most, and these are {size}"
        ));
    }
    let mut files = files.to_vec();
    files.sort_by(|a, b| a.name.cmp(&b.name));
    if let Some(bad) = files.iter().find(|f| !is_name(&f.name)) {
        return no(format!(
            "a document's file is named by its path beside it, like images/chart.png, not {:?}",
            bad.name
        ));
    }
    if let Some(twice) = files.windows(2).find(|w| w[0].name == w[1].name) {
        return no(format!(
            "the document has two files named {:?}",
            twice[0].name
        ));
    }
    Ok(files)
}

/// The sha256 of a text and its `files`, in their order, in hex.
fn sha(body: &str, files: &[File]) -> String {
    let mut sha = Sha256::new();
    let mut add = |part: &[u8]| {
        sha.update((part.len() as u64).to_be_bytes());
        sha.update(part);
    };
    add(body.as_bytes());
    for file in files {
        add(file.name.as_bytes());
        add(&file.content);
    }
    sha.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

impl Store {
    /// Drive, `by`, handing in a document of the package it's on; the
    /// delivery it is now.
    pub async fn deliver_document(
        &self,
        key: &str,
        by: By<'_>,
        body: &str,
        files: &[File],
    ) -> WorkResult<Delivery> {
        const ACTION: &str = "given a document";
        let files = checked(body, files)?;
        let Some(title) = title_from(body) else {
            return Err(WorkError::Invalid("the document says nothing".into()));
        };
        let sha = sha(body, &files);
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if package.state != State::InProgress {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: ACTION,
            });
        }
        with_worker(&package, by, ACTION)?;
        let same: Option<Delivery> = sqlx::query_as(
            "SELECT version, title, worker, created_at FROM work_package_documents
             WHERE package_id = $1 AND version = $2 AND sha = $3",
        )
        .bind(package.id)
        .bind(package.document)
        .bind(&sha)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(same) = same {
            return Ok(same);
        }
        let version = package.document.unwrap_or(0) + 1;
        let now = Utc::now();
        let delivery: Delivery = sqlx::query_as(
            "INSERT INTO work_package_documents
                 (package_id, version, title, body, sha, created_by, worker, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING version, title, worker, created_at",
        )
        .bind(package.id)
        .bind(version)
        .bind(&title)
        .bind(body)
        .bind(&sha)
        .bind(by.id)
        .bind(by.worker)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        for file in &files {
            sqlx::query(
                "INSERT INTO work_package_document_files (package_id, version, name, content)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(package.id)
            .bind(version)
            .bind(&file.name)
            .bind(&file.content)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE work_packages SET document = $2, updated_at = $3 WHERE id = $1")
            .bind(package.id)
            .bind(version)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let note = format!("handed in document {version}: {title}");
        let event = NewEvent::note(EventKind::Update, &note);
        log(&mut tx, package.id, by, event, now).await?;
        tx.commit().await?;
        Ok(delivery)
    }

    /// The deliveries of `key`, the first one first.
    pub async fn work_deliveries(&self, key: &str) -> WorkResult<Vec<Delivery>> {
        let package = self.work_package(key).await?;
        let pool = self.work_pool().await?;
        Ok(sqlx::query_as(
            "SELECT version, title, worker, created_at FROM work_package_documents
             WHERE package_id = $1 ORDER BY version",
        )
        .bind(package.id)
        .fetch_all(&pool)
        .await?)
    }

    /// Delivery `version` of `key`, its text and what files it has.
    pub async fn work_document(&self, key: &str, version: i32) -> WorkResult<Document> {
        let package = self.work_package(key).await?;
        let versions = self.work_deliveries(key).await?;
        let Some(delivery) = versions.iter().find(|d| d.version == version).cloned() else {
            return Err(WorkError::NotFound(format!(
                "{} document {version}",
                package.key
            )));
        };
        let pool = self.work_pool().await?;
        let body: String = sqlx::query_scalar(
            "SELECT body FROM work_package_documents WHERE package_id = $1 AND version = $2",
        )
        .bind(package.id)
        .bind(version)
        .fetch_one(&pool)
        .await?;
        let files: Vec<(String, i64)> = sqlx::query_as(
            "SELECT name, octet_length(content)::bigint FROM work_package_document_files
             WHERE package_id = $1 AND version = $2 ORDER BY name",
        )
        .bind(package.id)
        .bind(version)
        .fetch_all(&pool)
        .await?;
        let listed = |(name, size): (String, i64)| Listed {
            media_type: media_type(&name),
            name,
            size,
        };
        Ok(Document {
            key: package.key,
            delivery,
            body,
            files: files.into_iter().map(listed).collect(),
            versions,
        })
    }

    /// What's in the file `name` of delivery `version` of `key`.
    pub async fn work_document_file(
        &self,
        key: &str,
        version: i32,
        name: &str,
    ) -> WorkResult<Vec<u8>> {
        let package = self.work_package(key).await?;
        let pool = self.work_pool().await?;
        let content = sqlx::query_scalar(
            "SELECT content FROM work_package_document_files
             WHERE package_id = $1 AND version = $2 AND name = $3",
        )
        .bind(package.id)
        .bind(version)
        // No name has one, and the database takes none.
        .bind(name.replace('\0', "/"))
        .fetch_optional(&pool)
        .await?;
        content.ok_or_else(|| {
            WorkError::NotFound(format!("{} document {version}, file {name}", package.key))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, content: &[u8]) -> File {
        File {
            name: name.into(),
            content: content.into(),
        }
    }

    #[test]
    fn a_file_is_named_by_its_path_below_the_document() {
        for good in [
            "chart.png",
            "images/a b.png",
            "data/2027/größe.csv",
            ".hidden",
        ] {
            assert!(is_name(good), "{good}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "./a",
            "a/",
            "a\\b",
            "a\nb",
        ] {
            assert!(!is_name(bad), "{bad:?}");
        }
        assert!(!is_name(&"a".repeat(201)));
    }

    #[test]
    fn only_an_image_has_a_type_of_its_own() {
        assert_eq!(media_type("a/Chart.PNG"), "image/png");
        assert_eq!(media_type("chart.svg"), "image/svg+xml");
        for other in [
            "page.html",
            "run.js",
            "a.xhtml",
            "a.pdf",
            "png",
            "a.png.html",
        ] {
            assert_eq!(media_type(other), "application/octet-stream", "{other}");
        }
    }

    #[test]
    fn what_is_no_document_is_refused() {
        let image = file("a.png", b"x");
        assert!(checked("# Hi", std::slice::from_ref(&image)).is_ok());
        assert!(checked("nul \0", &[]).is_err());
        assert!(checked(&"a".repeat(TEXT_BYTES + 1), &[]).is_err());
        assert!(checked("# Hi", &[image.clone(), image]).is_err());
        assert!(checked("# Hi", &[file("big", &vec![0; FILES_BYTES + 1])]).is_err());
        let many: Vec<File> = (0..=FILES).map(|n| file(&n.to_string(), b"")).collect();
        assert!(checked("# Hi", &many).is_err());
    }

    #[test]
    fn the_sha_tells_each_part_from_the_next() {
        let one = sha("ab", &[file("c", b"d")]);
        assert_ne!(one, sha("a", &[file("bc", b"d")]));
        assert_ne!(one, sha("ab", &[file("c", b"e")]));
        assert_eq!(one, sha("ab", &[file("c", b"d")]));
    }
}
