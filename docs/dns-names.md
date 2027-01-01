<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# What each name in clusterlean.com, .net and .org is for

Every name has a line here saying what it's for. A name without one is a name
to ask about. Which ending a new name gets is in
[ADR-0007](adr/ADR-0007-uzcode-clusterlean-and-names.md), section 4.

Compared on 2026-12-31 with `uz dns list <zone>`, which shows every record on
our name servers. The name servers' own records (`@` NS) aren't listed here.

**Stays**: in use, and on the right ending.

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
| `_sip._tls`, `_sipfederationtls._tcp` | SRV | Microsoft 365: calls and chat with other companies. The host `_sip._tls` names no longer resolves at Microsoft | Stays |
| `mta`, `mlsend._domainkey` | CNAME, TXT | The mail sender (MailerSend): bounces and signatures | Stays |
| `_dmarc` | TXT | What to do with forged mail. Reports go to `dmarc@clusterlean.net`, on our own mail server | Stays |

## clusterlean.net

| Name | Record | For | |
|---|---|---|---|
| `@` | A | The cluster's edge, which `registry` and `s3` follow. It serves no page | Stays |
| `ns1`, `ns2` | A | The name servers of all our zones, with glue at the registry (`uz dns glue`) | Stays |
| `registry` | CNAME | Container images | Stays |
| `s3` | CNAME | Object storage | Stays |
| `mail` | A, TXT | The mail server and its web pages | Stays |
| `@` | MX, TXT (SPF) | Mail, on our own server, and who may send it | Stays |
| `_imaps`, `_pop3s`, `_submission`, `_submissions`, `_jmap`, `_caldavs`, `_carddavs` (`._tcp`) | SRV | Mail apps find their settings | Stays |
| `_dmarc`, `_smtp._tls` | TXT | What to do with forged mail, and where reports go | Stays |
| `clusterlean.com._report._dmarc` | TXT | Lets clusterlean.com's DMARC reports come to `dmarc@clusterlean.net`, another address of `admin@` | Stays |
| `v1-ed25519-20261010._domainkey`, `v1-rsa-20261010._domainkey` | TXT | Mail's signatures | Stays |
| `out.mail` | A | The address our mail goes out from | Stays |
| `shadow` | A | The bastion, a server of ours: `uz image push` and `pull` go through it | Stays |

## clusterlean.org

| Name | Record | For | |
|---|---|---|---|
| `@`, `www` | A | Our site, at the edge; `www` is sent to the apex. `uz kube sync` keeps them there (`static_site`) | Stays |
| `@` | MX, TXT (SPF) | Mail forwarding at the domain seller | Stays |

## Mail, as tested

On 2027-01-01 (WP-82), after WP-51 changed clusterlean.com's records:

| From | To | What happened |
|---|---|---|
| A clusterlean.com mailbox, at Microsoft 365 | `dmarc@clusterlean.net` | Arrived, from `52.101.72.89`. SPF passed, DMARC passed on SPF alone, DKIM failed: no signature of clusterlean.com's was found |
| `no-reply@clusterlean.net`, on our own server | The same clusterlean.com mailbox | Arrived, in the inbox, as the mailbox's owner saw. Our server's delivery notice says `delivered` |

So clusterlean.com's mail has only SPF to vouch for it. Microsoft 365's DKIM
keys (`selector1._domainkey`, `selector2._domainkey`) aren't in the zone. Mail
that someone forwards on loses SPF, and with it DMARC. That does no harm while
`_dmarc` says `p=none`, but the keys have to be there before it gets stricter.

## Removed

Each with its old record, so a name can be put back:
`uz dns add <zone> <name> <type> <content>`. Every TTL was 3600.

On 2026-12-30 (WP-51), because nothing used them and nothing answered. `amplify`
and `chat` pointed at names at hosting providers that no longer exist, which
someone else could have claimed:

| Zone | Name | Old record |
|---|---|---|
| clusterlean.com | `amplify` | CNAME `amplify44.azurewebsites.net.` |
| clusterlean.com | `asuid.amplify` | TXT `3B1573A3398AD32F6CDF4F6C1A32C98B9D3A37119F3457FD6D8A152EF5045E0E` |
| clusterlean.com | `chat` | CNAME `rocketchat-vhsqu-u12445.vm.elestio.app.` |
| clusterlean.net | `git` (git is on `.com`) | CNAME `clusterlean.net.` |
| clusterlean.net | `worker-1.rasanak` | A `95.217.156.4` |

On 2026-12-31 (WP-51). Something answers at these two addresses, but neither is
in our Hetzner Cloud project or our UpCloud account, and nothing used the names.
Whoever has the servers could have served pages under them:

| Zone | Name | Old record |
|---|---|---|
| clusterlean.com | `api`, `api.staging`, `na.staging`, `api.remote-env-setup`, `na.remote-env-setup`, `m1.de` | A `138.201.220.215` |
| clusterlean.net | `rasanak` | A `167.233.79.126` |

And Microsoft 365's old names for Skype, which no longer resolve at Microsoft:

| Zone | Name | Old record |
|---|---|---|
| clusterlean.com | `sip` | CNAME `sipdir.online.lync.com.` |
| clusterlean.com | `lyncdiscover` | CNAME `webdir.online.lync.com.` |
