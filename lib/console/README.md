<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# console

The uzcode.ai you land on: the landing page, and signing up and logging in.
It works with all your nodes, edge or Kubernetes, however many you add.

It sells nothing and names no price (ADR-0007): every company that runs its
own uzcode serves these pages. Whoever offers services on uzcode says so on
their own site, and `SERVICES_URL` puts a link there in the menu.

The pages are a [Vite](https://vite.dev) + React app styled with
[Tailwind CSS](https://tailwindcss.com) and [shadcn/ui](https://ui.shadcn.com)
(in `src/`), served by a small [Hono](https://hono.dev) server (in
`server/`). The server keeps no data: everything with state, sessions and
nodes, is the uzcode API's (`lib/api`, in Rust), and
the pages call it straight from the browser, at `https://api.uzcode.ai`.
The server is there for the pages: it sends them prerendered where it can,
tells them where the API is, and asks the API who's logged in so `/account`
and `/login` send you to the right one before anything loads.

Accounts and paying for membership are at clusterlean.com's IAM
(https://iam.clusterlean.com, `lib/iam`): "Upgrade" and "Your membership"
go to its membership page and come back. Stripe Checkout takes the payment
there, and its customer portal handles card changes and cancelling.

## Try it

```sh
make -C ../api test-db   # a throwaway Postgres for the API
UZCODE_AGENT_DATABASE_URL=postgres://postgres:test@127.0.0.1:55433/api \
  UZCODE_AGENT_NODE_NAME=api-1 make -C ../api run   # the API on :8000
make serve               # http://localhost:8080
make dev                 # the pages with hot reload on :5173
make test
```

## Settings

| Variable           | What it is                                                     |
| ------------------ | -------------------------------------------------------------- |
| `PUBLIC_URL`       | Where it's reached, e.g. `https://uzcode.ai`                 |
| `API_URL`          | Where browsers reach the API, default `http://localhost:8000`  |
| `API_INTERNAL_URL` | Where this server reaches it, e.g. `http://api:8000`; default `API_URL` |
| `PORT`             | Default `8080`                                                 |
| `SERVICES_URL`     | Where services on uzcode are offered, e.g. `https://clusterlean.com/uzcode/`: the menu's "Services" (`p`), and where `/pricing` goes. Without it there's no such entry, and `/pricing` is a 404 |
| `FORGE_URL`        | The forge work packages' issues, pull requests and commits are on, default the one of `REPO_URL` |
| `REPO_URL`         | Where your uzcode's source is, default `https://git.clusterlean.com/uzcode/uzcode`: "Source on ..." and the docs |
| `PRIVACY_URL`      | Your own privacy notice: the pages link there, and `/privacy` goes there, IAM's sign-up page's link too. Without it `/privacy` is the notice of uzcode.ai |

On the cluster, `SERVICES_URL` and `PRIVACY_URL` are in the ConfigMap
`console/console-links`, a key for each by its variable's name. The `console`
role puts them there (`uz kube sync -t console -e console_services_url=...`,
`-e console_privacy_url=...`) and leaves one alone when it isn't told it. It
takes `FORGE_URL` and `REPO_URL` from your `forgejo_host` and `uzcode_repo`.

The database is the API's setting (see `lib/api/README.md`); mail and
Stripe are IAM's (`lib/iam`, kept by the `iam` kube role).

Signing up and logging in happen at IAM (see `lib/iam/README.md`): the
password, then a code from the account's authenticator app. A new account
confirms its address with a mailed code first, and a forgotten password
takes the mailed code and the app's. An address without an account gets the
same answers and no mail, so the page doesn't tell who has one.

## Ship it

Commit and `git push` your change, then, with your kube context on the
cluster, `make deploy` at the top of the checkout: it ships the API first,
then the console. `make deploy` here ships only the console.

That's `scripts/deploy.sh`: it builds the image at the latest push
(origin/master, not the working tree, and it warns about anything local it
leaves out), pushes it as `<sha>` and `latest`, points `console/console` at
`<sha>`, waits for the rollout, then until `https://<host>/version`
says that one is live. Anyone may ask it: `{"version":"0.4.15-63-gc03ec057"}`,
the release and the commit, and nothing else.
The steps also run on their own: `make image`, `make push`, `make rollout`.

`make push` reads the registry host from `CONTAINER_REGISTRY` (falling back
to the `registry` HTTPRoute's host if it's unset), logs podman in with the
login the cluster keeps in the `registry-auth` secret (namespace `registry`)
and pushes `<sha>` and `latest`.

`make rollout` changes the image tag to that sha and waits until the new
replicas are Running. Verify with `curl -fsSL https://<host>/ | head` (the landing page
is prerendered, so new copy and fonts show straight away) or
`kubectl -n console get pods`.

Alternatively `uz kube sync -t console` reconciles the whole role — image,
Postgres, Gateway, certificate — and pins a build with
`-e console_image=$CONTAINER_REGISTRY/uzcode-console:<sha>`.

The `console` role runs it next to its own Postgres on a Hetzner Volume,
behind the edge (Envoy Gateway) with a Let's Encrypt certificate, on the name your config
gives as `console_host` under `kube.<context>`, e.g. `console_host: uzcode.ai`
(`console_image` goes there too). Without it the role leaves the cluster be;
see `lib/uz/src/kube/roles/console.rs` for the rest.

Copy lives in `src/content.ts` and the pages are in `src/pages/`. The API
they call is `lib/api`, through `src/lib/api.tsx`.

The landing page, the other content pages and the 404 are rendered to plain HTML at build
time (`src/prerender.tsx`, the pages marked `prerender` in `src/App.tsx`),
so search engines, AI tools and `curl` read the whole page without running
any JavaScript. The browser then picks them up and carries on as an app.
The account and login pages stay browser-only.

The look is one set of tokens in `src/index.css`, light and dark, mapped
onto shadcn/ui's variables, so a component from `pnpm dlx shadcn add <name>`
picks the theme up as it is. Corners are square everywhere (`--radius: 0`).
The console's pieces
(`NodeRow`, `OptionRow`, `Activity`, ...) are in `src/components/console.tsx`
and shadcn's own are in `src/components/ui/`.
