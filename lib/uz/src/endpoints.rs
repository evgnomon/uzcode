// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! uzcode's own addresses as uz uses them: uzcode.ai's and
//! git.clusterlean.com's, or yours. Each is a flag like any other
//! ([`crate::flag`]), given before the command:
//!
//! ```sh
//! uz --uzcode-repo https://git.example.com/ada/uzcode daemon install cave
//! export UZ_UZCODE_REPO=https://git.example.com/ada/uzcode
//! ```
//!
//! ```yaml
//! uz:
//!   uzcode_repo: https://git.example.com/ada/uzcode
//! ```

pub use ::endpoints::{Endpoints, FLAGS, Repo, env_name};

/// The endpoints as the command line, the environment and the user config
/// give them.
pub fn get() -> anyhow::Result<Endpoints> {
    Ok(Endpoints::from(|flag| crate::flag::value(None, flag))?)
}

/// Environment variables to set: names and values.
type Vars = Vec<(String, String)>;

/// `args` without the endpoints, and where the secrets are
/// ([`crate::secret::shared`]), given before the command, and those as the
/// variables they stand for; an error when one has no value.
pub fn take(args: Vec<String>) -> Result<(Vec<String>, Vars), String> {
    let (mut rest, mut vars) = (Vec::new(), Vec::new());
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        if FLAGS.contains(&flag) || crate::secret::shared::FLAGS.contains(&flag) {
            let value = inline
                .or_else(|| args.next())
                .ok_or_else(|| format!("{flag} needs a value"))?;
            vars.push((env_name(flag), value));
        } else if arg.starts_with('-') {
            rest.push(arg);
        } else {
            // The command: what comes after it is its own.
            rest.push(arg);
            rest.extend(args);
            break;
        }
    }
    Ok((rest, vars))
}

/// Puts the endpoints the user config gives in the environment, for the
/// tools uz hands over to that don't read the config themselves (the
/// daemon's). Only at the start of `main`, before any other thread runs.
pub fn export() {
    for flag in FLAGS {
        if let Some(value) = crate::flag::value(None, flag) {
            // SAFETY: no other thread runs yet, as above.
            unsafe { std::env::set_var(env_name(flag), value) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn the_flags_before_the_command_are_uzs() {
        let (rest, vars) = take(args(
            "--uzcode-repo https://g.example/a/b --ask --uzcode-api=http://localhost:8000 \
             daemon register --uzcode-api https://api.example cave",
        ))
        .unwrap();
        assert_eq!(
            rest,
            args("--ask daemon register --uzcode-api https://api.example cave")
        );
        let var = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(
            vars,
            [
                var("UZ_UZCODE_REPO", "https://g.example/a/b"),
                var("UZ_UZCODE_API", "http://localhost:8000"),
            ]
        );
        assert!(take(args("--uzcode-repo")).is_err());
        let (rest, vars) = take(args("--secrets-organization Owners kube vault")).unwrap();
        assert_eq!(rest, args("kube vault"));
        assert_eq!(vars, [var("UZ_SECRETS_ORGANIZATION", "Owners")]);
    }
}
