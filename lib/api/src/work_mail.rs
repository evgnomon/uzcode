// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The board's one mail (ADR-0005): a package is parked, and the person who
//! approved it is asked for the answer it waits on. Nothing else a package
//! does is mailed, and nobody else gets this one.
//!
//! It goes out as a resumable task (`mail_parked`, see `tasks.rs`), one per
//! park, queued by the routes that park a package. A mail server that can't
//! be reached is tried again, less and less often, for as long as the
//! package waits on that question: once it's answered there is nothing left
//! to say.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use mail_send::SmtpClientBuilder;
use mail_send::mail_builder::MessageBuilder;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::App;
use crate::config::{Mail, Smtp};
use crate::environment::EnvironmentId;
use crate::tasks::{self, Next, TaskContext};
use crate::work::{Event, State, WorkPackage};

/// The task kind, and the one state it waits in.
pub const MAIL_PARKED: &str = "mail_parked";
pub const PENDING: &str = "pending";

/// How long after the first failure it's tried again; twice that after the
/// next, up to [`MOST`].
const FIRST: Duration = Duration::from_secs(30);
const MOST: Duration = Duration::from_secs(3600);

/// A mail, as it goes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub to: String,
    pub subject: String,
    pub text: String,
}

/// What the task carries: the park it's about, and how the sending went.
#[derive(Serialize, Deserialize)]
struct Payload {
    key: String,
    /// The event that parked the package.
    event: i64,
    #[serde(default)]
    failed: u32,
    /// Not before this.
    #[serde(default)]
    after: Option<DateTime<Utc>>,
}

/// The mail `to` gets for `event`, which parked `package`; `board` is where
/// the console shows it.
fn message(package: &WorkPackage, event: &Event, board: &str, to: &str) -> Message {
    let key = &package.key;
    let title = package.title.replace(['\r', '\n'], " ");
    let mut text = format!(
        "{key}: {title}\n\nIt's parked until you answer this:\n\n{}\n",
        event.body.trim()
    );
    let options = event.options.as_deref().unwrap_or_default();
    if !options.is_empty() {
        text.push('\n');
        for (n, option) in options.iter().enumerate() {
            text.push_str(&format!("  {}. {option}\n", n + 1));
        }
    }
    text.push_str(&format!(
        "\nAnswer it on the board: {board}/work?wp={key}\n\n\
         You get this mail because you approved {key}. Answers go on the board: a reply to \
         this mail doesn't reach it.\n"
    ));
    Message {
        to: to.to_string(),
        subject: format!("{key} waits for your answer: {title}"),
        text,
    }
}

/// The event that parked `package`, while it still waits on it.
async fn parked_by(app: &App, package: &WorkPackage) -> Result<Option<Event>> {
    if package.state != State::Parked {
        return Ok(None);
    }
    let events = app.store.work_package_events(&package.key).await?;
    Ok(events
        .into_iter()
        .rfind(|e| e.to_state.is_some())
        .filter(|e| e.to_state == Some(State::Parked)))
}

async fn send(mail: &Mail, message: &Message) -> Result<()> {
    match mail {
        Mail::Off => Ok(()),
        Mail::Smtp(smtp) => send_smtp(smtp, message).await,
        #[cfg(test)]
        Mail::Memory(outbox) => outbox.lock().unwrap().take(message),
    }
}

/// TLS from the first byte on 465, STARTTLS on other ports.
async fn send_smtp(smtp: &Smtp, message: &Message) -> Result<()> {
    let mail = MessageBuilder::new()
        .from(("uzcode", smtp.user.as_str()))
        .to(message.to.as_str())
        .subject(message.subject.as_str())
        .text_body(message.text.as_str());
    let mut client = SmtpClientBuilder::new(smtp.host.as_str(), smtp.port)
        .map_err(anyhow::Error::msg)?
        .implicit_tls(smtp.port == 465)
        .credentials((smtp.user.as_str(), smtp.password.as_str()))
        .timeout(Duration::from_secs(20))
        .connect()
        .await
        .with_context(|| format!("connecting to {}:{}", smtp.host, smtp.port))?;
    client
        .send(mail)
        .await
        .with_context(|| format!("sending through {}", smtp.host))?;
    let _ = client.quit().await;
    Ok(())
}

/// The task's one step.
pub async fn step(app: &App, ctx: &TaskContext) -> Result<Next> {
    let mut payload: Payload = serde_json::from_value(ctx.payload.clone())
        .context("a mail_parked task names its package and its park")?;
    let package = app.store.work_package(&payload.key).await?;
    let Some(event) = parked_by(app, &package)
        .await?
        .filter(|e| e.id == payload.event)
    else {
        // Answered since, or dropped.
        return Ok(Next::Done);
    };
    let park = |payload: &Payload| -> Result<Next> {
        Ok(Next::Park {
            state: PENDING,
            payload: serde_json::to_value(payload)?,
        })
    };
    if payload.after.is_some_and(|after| Utc::now() < after) {
        return park(&payload);
    }
    let key = &package.key;
    let approver = package
        .approved_by
        .ok_or_else(|| anyhow!("{key} is parked, and nobody approved it"))?;
    let who = app.store.identity_record(&approver).await?;
    let Some(to) = who.and_then(|w| w.email) else {
        tracing::warn!("{key} is parked, and {approver}, who approved it, has no address");
        return Ok(Next::Done);
    };
    let message = message(&package, &event, &app.settings.console_url, &to);
    match send(&app.settings.mail, &message).await {
        Ok(()) => {
            tracing::info!("{key} is parked: mailed {approver}, who approved it");
            Ok(Next::Done)
        }
        Err(err) => {
            let wait = MOST.min(FIRST * 2u32.saturating_pow(payload.failed.min(16)));
            tracing::warn!(
                "Mailing that {key} is parked failed, again in {}s: {err:#}",
                wait.as_secs()
            );
            payload.failed += 1;
            payload.after = Some(Utc::now() + wait);
            park(&payload)
        }
    }
}

/// After `package` was parked: a task mailing whoever approved it, started
/// right away and carried on by the sweep. The park is made already, so a
/// task that can't be made is a warning, not the request's failure.
pub async fn queue(app: &Arc<App>, package: &WorkPackage) {
    let Some(approver) = package.approved_by else {
        return;
    };
    if matches!(app.settings.mail, Mail::Off) {
        return;
    }
    let key = &package.key;
    let queued = async {
        let Some(event) = parked_by(app, package).await? else {
            return Ok(None);
        };
        let payload = Payload {
            key: key.clone(),
            event: event.id,
            failed: 0,
            after: None,
        };
        tasks::create_task(
            app,
            &EnvironmentId::first_of(&approver),
            MAIL_PARKED,
            PENDING,
            json!({"work_package": key}),
            serde_json::to_value(payload)?,
        )
        .await
        .map(Some)
    };
    match queued.await {
        Ok(Some(task)) => {
            let app = Arc::clone(app);
            let key = key.clone();
            tokio::spawn(async move {
                if let Err(err) = tasks::advance(&app, &task.assignee, &task.id).await {
                    tracing::warn!("Mailing that {key} is parked: {err:#}");
                }
            });
        }
        Ok(None) => {}
        Err(err) => tracing::warn!("Couldn't queue mailing that {key} is parked: {err:#}"),
    }
}

/// Where the tests' mails go, and whether the server is down.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct Outbox {
    pub sent: Vec<Message>,
    pub down: bool,
}

/// An outbox, with the test that reads it and the app that fills it.
#[cfg(test)]
pub type Shared = Arc<std::sync::Mutex<Outbox>>;

#[cfg(test)]
impl Outbox {
    fn take(&mut self, message: &Message) -> Result<()> {
        anyhow::ensure!(!self.down, "the mail server is down");
        self.sent.push(message.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::store::TaskRecord;
    use crate::work::tests::{approve, new_package};
    use crate::work::{Action, NewPackage};

    /// Every task run until none can go on now.
    async fn settle(app: &App) -> Vec<TaskRecord> {
        for _ in 0..100 {
            tasks::sweep(app).await.unwrap();
            let left = app.store.list_tasks("test").await.unwrap();
            if left.iter().all(|t| !t.payload["after"].is_null()) {
                return left;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("a task never settled");
    }

    /// Only a park is mailed, once, and only to who approved the package:
    /// not to who proposed it. While the mail server is down it waits, and
    /// an answer before it went out leaves nothing to say.
    #[tokio::test]
    async fn a_parked_package_is_mailed_to_who_approved_it() {
        let outbox = Shared::default();
        let mail = Mail::Memory(outbox.clone());
        let Some(t) = crate::testing::app(|s| s.mail = mail).await else {
            return;
        };
        let (app, store) = (&t.app, &t.app.store);
        let (author, approver, drive) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        for (who, name) in [(author, "author"), (approver, "approver")] {
            let email = format!("{name}@example.com");
            store.mirror(&who, Some(&email), Some(name)).await.unwrap();
        }
        let new = NewPackage {
            title: "Paint\nit",
            ..new_package("")
        };
        let key = store.create_work_package(&author, new).await.unwrap().key;
        let package = approve(store, &key, &approver).await;
        // It isn't parked: nothing to say, whoever asks.
        queue(app, &package).await;
        assert!(settle(app).await.is_empty());

        let park = Action::Park {
            question: "Which colour?".into(),
            options: vec!["red".into(), "blue".into()],
        };
        let answer = Action::Answer {
            answer: "red".into(),
        };
        let parked = store
            .advance_work_package(&key, &drive, &park)
            .await
            .unwrap();
        queue(app, &parked).await;
        assert!(settle(app).await.is_empty());
        let sent = outbox.lock().unwrap().sent.clone();
        assert_eq!(sent.len(), 1, "{sent:#?}");
        assert_eq!(sent[0].to, "approver@example.com");
        assert_eq!(
            sent[0].subject,
            format!("{key} waits for your answer: Paint it")
        );
        for part in [
            "Which colour?",
            "  1. red\n  2. blue\n",
            &format!("http://localhost:8080/work?wp={key}"),
        ] {
            assert!(sent[0].text.contains(part), "{part:?}: {}", sent[0].text);
        }

        // Another owner's goes to their board, and names no place of ours.
        let asked = parked_by(app, &parked).await.unwrap().unwrap();
        let theirs = message(
            &parked,
            &asked,
            "https://uz.acme.example",
            "ada@acme.example",
        );
        let board = format!("https://uz.acme.example/work?wp={key}");
        assert!(theirs.text.contains(&board), "{}", theirs.text);
        assert!(!theirs.text.contains("uzcode.ai") && !theirs.text.contains("clusterlean"));

        // The next park is a mail of its own; with the server down it stays
        // a task, and isn't tried again right away.
        let answered = store
            .advance_work_package(&key, &approver, &answer)
            .await
            .unwrap();
        queue(app, &answered).await;
        assert!(settle(app).await.is_empty());
        // It was asked ahead, so the answer takes a new approval.
        approve(store, &key, &approver).await;
        outbox.lock().unwrap().down = true;
        let parked = store
            .advance_work_package(&key, &drive, &park)
            .await
            .unwrap();
        queue(app, &parked).await;
        let waiting = settle(app).await;
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].payload["failed"], 1);
        assert_eq!(
            waiting[0].environment_id,
            EnvironmentId::first_of(&approver)
        );
        outbox.lock().unwrap().down = false;
        assert_eq!(settle(app).await[0].payload["failed"], 1);
        assert_eq!(outbox.lock().unwrap().sent.len(), 1);

        // Its time has come: it goes out.
        let mut due = waiting[0].payload.clone();
        due["after"] = json!(Utc::now() - Duration::from_secs(1));
        let id = waiting[0].id;
        store
            .set_task_state("test", &id, PENDING, Some(&due), None, None)
            .await
            .unwrap();
        tasks::sweep(app).await.unwrap();
        assert!(store.list_tasks("test").await.unwrap().is_empty());
        assert_eq!(outbox.lock().unwrap().sent.len(), 2);

        // Answered before the mail could go: it never does.
        store
            .advance_work_package(&key, &approver, &answer)
            .await
            .unwrap();
        approve(store, &key, &approver).await;
        outbox.lock().unwrap().down = true;
        let parked = store
            .advance_work_package(&key, &drive, &park)
            .await
            .unwrap();
        queue(app, &parked).await;
        assert_eq!(settle(app).await.len(), 1);
        store
            .advance_work_package(&key, &approver, &answer)
            .await
            .unwrap();
        outbox.lock().unwrap().down = false;
        tasks::sweep(app).await.unwrap();
        assert!(store.list_tasks("test").await.unwrap().is_empty());
        assert_eq!(outbox.lock().unwrap().sent.len(), 2);
    }
}
