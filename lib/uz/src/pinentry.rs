// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A passphrase asked for in a window of the desktop's own (`pinentry`, as
//! gpg does), so it can be given with no terminal and is never in one's
//! scrollback, nor seen by whoever started the command.

use age::secrecy::SecretString;
use anyhow::{Context, Result, bail};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Asks for a passphrase; twice, and the same, when it's a `new` one.
pub fn ask(title: &str, text: &str, new: bool) -> Result<SecretString> {
    let mut command = Command::new("pinentry");
    if let Ok(tty) = std::env::var("GPG_TTY") {
        command.args(["--ttyname", &tty]);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running pinentry, which asks for the passphrase")?;
    let mut to = child.stdin.take().context("pinentry's stdin")?;
    let mut from = BufReader::new(child.stdout.take().context("pinentry's stdout")?);
    let mut answer = || -> Result<Option<Zeroizing<String>>> {
        let mut data = None;
        loop {
            let mut line = Zeroizing::new(String::new());
            if from.read_line(&mut line)? == 0 {
                bail!("pinentry stopped");
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if let Some(d) = line.strip_prefix("D ") {
                data = Some(unescape(d));
            } else if line.starts_with("OK") {
                return Ok(data);
            } else if line.starts_with("ERR") {
                bail!("no passphrase was given");
            }
        }
    };
    answer()?;
    let mut setup = vec![
        format!("SETTITLE {}", escape(title)),
        format!("SETDESC {}", escape(text)),
        "SETPROMPT Passphrase:".to_string(),
    ];
    if new {
        setup.push("SETREPEAT Again:".into());
        setup.push("SETREPEATERROR The two aren't the same".into());
    }
    for line in setup {
        writeln!(to, "{line}")?;
        answer()?;
    }
    writeln!(to, "GETPIN")?;
    let given = answer()?.unwrap_or_default();
    writeln!(to, "BYE")?;
    drop(to);
    child.wait()?;
    if given.is_empty() {
        bail!("no passphrase was given");
    }
    Ok(SecretString::from(given.to_string()))
}

fn escape(text: &str) -> String {
    text.replace('%', "%25").replace('\n', "%0A")
}

fn unescape(data: &str) -> Zeroizing<String> {
    let bytes = data.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        let code = (bytes[i] == b'%')
            .then(|| data.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match code {
            Some(b) => {
                out.push(b);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passphrase_with_a_percent_or_an_accent_is_kept() {
        assert_eq!(unescape("100%25 é%0Ab%").as_str(), "100% é\nb%");
        assert_eq!(unescape(&escape("50%\n")).as_str(), "50%\n");
    }
}
