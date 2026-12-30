<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# What each name in clusterlean.com, .net and .org is for

Every name has a line here saying what it's for. A name without one is a name
to ask about. Which ending a new name gets is in
[ADR-0007](adr/ADR-0007-uzcode-clusterlean-and-names.md), section 4.

Compared on 2026-12-30 with `uz dns list <zone>`, which shows every record on
our name servers. The name servers' own records (`@` NS) aren't listed here.

**Stays**: in use, and on the right ending. **Open**: from before the cluster,
and nothing uses the name that we found, but something answers at its address,
so it isn't removed yet.

## clusterlean.com

| Name | Record | For | |
|---|---|---|---|
| `@` | A | The company's site | Stays |
| `www` | A | Sends you to the site | Stays |
| `git` | A | Our git server, open to the public | Stays |
| `iam` | CNAME | Accounts and membership | Stays |
| `vault` | A | The password vault; its move is WP-41's and WP-45's | Stays for now |
| `@` | MX, TXT (SPF) | Mail, on Microsoft 365, and who may send it | Stays |
| `autodiscover` | CNAME | Microsoft 365: mail apps find their settings | Stays |
| `enterpriseregistration`, `enterpriseenrollment` | CNAME | Microsoft 365: devices sign up | Stays |
| `sip`, `lyncdiscover` | CNAME | Microsoft 365: Teams, once Skype. Microsoft's names behind them no longer resolve | Stays until said otherwise |
| `_sip._tls`, `_sipfederationtls._tcp` | SRV | Microsoft 365: calls and chat with other companies | Stays |
| `mta`, `mlsend._domainkey` | CNAME, TXT | The mail sender (MailerSend): bounces and signatures | Stays |
| `_dmarc` | TXT | What to do with forged mail. Reports go to `dmarc@clusterlean.com`, which Microsoft 365 turned away on 2026-12-30: that mailbox still has to be made | Stays |
| `api`, `api.staging`, `na.staging`, `api.remote-env-setup`, `na.remote-env-setup`, `m1.de` | A | An older setup, at 138.201.220.215. A web server answers there, but its SSH keys aren't the ones we knew, and it isn't in our Hetzner Cloud project | Open: is that server ours? |

## clusterlean.net

| Name | Record | For | |
|---|---|---|---|
| `@` | A | The cluster's edge, which `registry` and `s3` follow. Its test page is WP-50's | Stays |
| `registry` | CNAME | Container images | Stays |
| `s3` | CNAME | Object storage | Stays |
| `mail` | A, TXT | The mail server and its web pages | Stays |
| `@` | MX, TXT (SPF) | Mail, on our own server, and who may send it | Stays |
| `_imaps`, `_pop3s`, `_submission`, `_submissions`, `_jmap`, `_caldavs`, `_carddavs` (`._tcp`) | SRV | Mail apps find their settings | Stays |
| `_dmarc`, `_smtp._tls` | TXT | What to do with forged mail, and where reports go | Stays |
| `v1-ed25519-20261010._domainkey`, `v1-rsa-20261010._domainkey` | TXT | Mail's signatures | Stays |
| `out.mail` | A | The address our mail goes out from | Stays |
| `shadow` | A | The bastion, a server of ours: `uz image push` and `pull` go through it | Stays |
| `rasanak` | A | An older server, at 167.233.79.126. SSH answers there, but its keys aren't the ones we knew, and it isn't in our Hetzner Cloud project | Open: may it go? |

## clusterlean.org

| Name | Record | For | |
|---|---|---|---|
| `@`, `www` | A, CNAME | The domain seller's parking page, until our site takes its place (WP-47) | Stays, to be moved |
| `@` | MX, TXT (SPF) | Mail forwarding at the domain seller | Stays |

## Removed

On 2026-12-30 (WP-51), because nothing used them and nothing answered:

- clusterlean.com: `amplify`, `asuid.amplify` and `chat`. Two pointed at names
  at hosting providers that no longer exist, which someone else could have
  claimed.
- clusterlean.net: `git` (git is on `.com`) and `worker-1.rasanak`.

The old records are in the package's log.
