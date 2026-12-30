<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# What each name in clusterlean.com, .net and .org is for

Every name has a line here saying what it's for. A name without one is a name
to ask about. Which ending a new name gets is in
[ADR-0007](adr/ADR-0007-uzcode-clusterlean-and-names.md), section 4.

Looked up on 2026-12-30 from public DNS, name by name: the known names, the
ones in the certificate logs (.com and .net) and the ones in
evgnomon/dns-migrate's scripts. That can miss a name nobody wrote down.
`uz dns list <zone>` shows them all, and hasn't been compared with this list
yet.

**Stays**: in use, and on the right ending. **Goes**: from before the cluster,
nothing uses it that we found, and it doesn't answer. **Open**: something
answers there, or a use couldn't be ruled out, so it isn't removed yet.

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
| `_dmarc` | TXT | What to do with forged mail. Its report address is a placeholder; it becomes `dmarc@clusterlean.com` | Stays, to be changed |
| `amplify`, `asuid.amplify` | CNAME, TXT | An old site at a hosting provider | Goes, first |
| `chat` | CNAME | An old chat server at a hosting provider | Goes, first |
| `api`, `api.staging`, `na.staging`, `api.remote-env-setup`, `na.remote-env-setup`, `m1.de` | A | An older setup. A web server answers at the address, without a certificate for these names | Open: is that server ours? |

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
| `git` | CNAME | Nothing: the edge has no site by this name. Git is on `.com` | Goes |
| `worker-1.rasanak` | A | A host of its own; nothing answers | Goes, once the inventory shows no use |
| `rasanak`, `shadow` | A | Hosts of their own; both answer on SSH | Open: are they in use? |

## clusterlean.org

| Name | Record | For | |
|---|---|---|---|
| `@`, `www` | A, CNAME | The domain seller's parking page, until our site takes its place (WP-47) | Stays, to be moved |
| `@` | MX, TXT (SPF) | Mail forwarding at the domain seller | Stays |
