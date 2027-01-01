<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# IAM: one account for everything

`uz-iam` is where people sign up, log in and hold what they may do:
iam.clusterlean.com is ours, and you can run your own with your cluster. The
library half (`src/lib.rs`) is the groups, roles and permissions. Why it is
the way it is: [ADR-0003](../../docs/adr/ADR-0003-identity-and-access.md) and
[ADR-0004](../../docs/adr/ADR-0004-one-company-per-iam.md).

## Logging in

Your password, then a code from an authenticator app on your phone. Any app
that does TOTP works: Google Authenticator, Aegis, 1Password, Bitwarden.

- **Signing up**: we mail you a code to confirm your address, then you scan a
  QR code with the app and type the first code it shows. You get ten recovery
  codes, shown once: save them somewhere that isn't your phone.
- **Forgot your password?** It takes a mailed code and the app's code. Until
  both are right, the old password keeps working.
- **No phone at hand?** A recovery code stands in for the app's. Each works
  once.
- **A new phone?** On your account page, with a code from the old app or a
  recovery code. You can replace the app, not turn it off.
- **A mailed code too?** Turn it on there as well. It's an extra step on top
  of the app's code, never instead of it.
- **An account from before this** sets its app up at its next login, after the
  password and a mailed code.

We mail you when an app is set up or replaced, or a recovery code is used.
There are no app passwords: a password that skips the second step would undo
it. A program logs in through the browser (`uz iam`, `uz work`) or with an
API key.

## Letting someone back in

Someone who lost both the app and the recovery codes can't get in by
themselves, and that's the point. Whoever runs the IAM can let them, once
they're sure who's asking, in the iam pod (`kubectl -n iam exec iam-0 -c iam
-- ...`). Each change is in the audit log and raises an alert.

```bash
uz-iam iam app ada@example.com              # has she an app, and how many recovery codes
uz-iam iam app ada@example.com remove       # lost both: the next login sets up a new app
uz-iam iam app ada@example.com allow-reset  # see below
```

An account with staff permissions or `work.approve` that has no app yet can't
set a new password with a mailed code, or its mailbox alone would open it. It
logs in with the password it has; if that's lost too, `allow-reset` lets one
reset through, within the hour.

## How it's kept

- What decides the next step of every login, sign up and reset is one
  function, `next` in `src/server/authenticator.rs`. A login that isn't done
  is a row of `login_steps`, not a session, so it opens nothing.
- The app's secret is encrypted in the database (XChaCha20-Poly1305), and the
  recovery codes are keyed hashes. Both keys come from `UZ_IAM_SECRET_KEY`,
  which isn't in the database. Keep it: with another one, every app and
  recovery code stops working.
- A code works once, and ten wrong ones close the account's second step for
  an hour. Only who has the password, the mailbox or a session gets to try,
  so a stranger can't lock anyone out.
- Neither secrets nor codes are in a log or in the file an account downloads.

The app is mandatory for every account. If you run your own IAM and your
people need time to get there, `UZ_IAM_APP_REQUIRED=0` makes it optional for a
while: who sets one up logs in with it from then on, and the others log in with
a mailed code. Take it out once everyone has theirs.

## Making it yours

Running your own? These point its pages and mails at you (`uz kube sync` sets
them from your cluster's names, so there's usually nothing to do):

- `UZ_IAM_PUBLIC_URL`: where IAM itself is, which its mails link to.
- `UZ_IAM_SITE_URL`: your console, default `https://uzcode.ai`. The sign-up
  page's privacy notice is `/privacy` there, which goes on to your own notice
  once the console has its address (`PRIVACY_URL`, see
  [its README](../console/README.md)).
- `UZ_IAM_HOME_URL`: your company's site, where the logo goes.
- `UZ_IAM_BRAND`: the name the mails go by.

## Trying it

```bash
make test       # with lib/api's `make test-db` up for the database tests
make run        # on http://localhost:8100, the mails in its log
```
