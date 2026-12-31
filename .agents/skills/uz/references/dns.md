# uz dns

Zones and records on your own name servers (PowerDNS on the cluster, one per
worker). Every command takes `--context NAME` or `UZ_KUBE_CONTEXT`.

```bash
uz dns servers                               # the instances and where port 53 answers
uz dns zones                                 # the zones, and those not every server has
uz dns zone add example.com                  # ns1, ns2, ... in the zone, one per worker
uz dns zone add example.com --ns ns1.other.net --ns ns2.other.net
uz dns zone rm example.com                   # the zone and all its records, everywhere
uz dns list example.com                      # the records, marking disagreements
uz dns add example.com @ A 192.0.2.10        # add, keeping the records it has
uz dns add example.com www CNAME @
uz dns add example.com @ MX '10 mail'
uz dns add example.com @ A 192.0.2.10 192.0.2.11 --ttl 300
uz dns set example.com @ TXT 'v=spf1 mx -all' --ttl 300   # replace that type's records
uz dns rm example.com www CNAME              # all of a name's records of a type
uz dns rm example.com @ A 192.0.2.11         # just these
uz dns sync --from pdns-1 -C                 # what the others are missing
uz dns sync --from pdns-1 -y [--prune] [example.com]
uz dns soa -C [example.com]                  # zones whose SOA names another server than their first
uz dns soa [example.com]                     # make it their first name server
uz dns glue example.com                      # the registry's glue next to ours; fails while they differ
uz dns glue example.com --apply              # move or register it at the registrar (Namecheap)
uz dns delegate [example.com]                # what the registry delegates to next to the NS records; fails while they differ
uz dns delegate example.com --apply          # delegate it to its NS records' servers (Namecheap)
```

`glue --apply` and `delegate --apply` change the domain at its registrar:
`ask: true`. They need Namecheap's API key, and an address on its allowlist.

To move zones to other name servers: `dns add` the servers' A records, `dns
set <zone> @ NS ...` in the zone they're in, `glue --apply` and `delegate
--apply` for it, then `set @ NS`, `soa` and `delegate --apply` for the others.
The old names have to resolve until the parents' TTL (48 hours for .com and
.net) has passed.

- A name without a dot is in the zone (`mail` is `mail.example.com`), one
  with dots is a full name, `@` is the zone itself.
- TXT contents are quoted for you; pass them plain.
- `add` keeps what is there, `set` replaces the records of that type.
- TTL defaults to the one there, or 3600.
- If a name server was down during a change, `uz dns sync --from <one that
  has it>` catches it up. Run with `-C` first; `--prune` also deletes zones
  the source doesn't have.

`zone rm`, `rm` and `sync --prune` delete: `ask: true`. Check with
`uz net dig` or `dig @<server>` that a change answers.
