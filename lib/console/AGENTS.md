<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# AGENTS.md

Rules for working on the console (uzcode.ai).

# After a change
* When your task changed anything in `lib/console` and it is done, deploy it. Don't leave it for the user.
* The console keeps no data and has no database: accounts, billing and nodes are the API's (`lib/api`). The pages call the API straight from the browser; the server only renders and serves pages and asks the API who is logged in. Anything with state goes in the API.
* First check it builds and passes, from `lib/console`: `make` (the build) and `make test`.
* `make e2e` runs the browser tests (`test/e2e`, headless Chromium on a fresh profile): the pages against `mock_api.py`, then `journey.py`, a new user's whole way through (sign up, log in, get a host by its command, make one at a cloud provider and close it, make, stop, start and close a workspace, its shell with split panes, the admin shell), against the real API from this checkout on a Postgres in podman, with `fake_host.py` speaking uzcoded's side and `fake_cloud.py` Hetzner's. `make deploy` runs it first and stops when it fails. Any number of them run side by side on one machine, from one checkout or several: each takes ports, a database and a directory of its own (`take_slot` in `scripts/e2e.sh`), and one that was cut off holds nobody up. So a new server in the tests gets its port from the run's, never a fixed one, and a failure is never another run's doing. `make e2e E2E_HOST=real` walks it with a real host instead (`real_host.py`): the `uzcoded` of this checkout, put on a Debian with systemd in a rootful podman container (`sudo -n podman`) by the hosts page's command, bringing up k3s and the workspace itself; it takes about five minutes, so run it when the daemon, the relay or the install script changed. A new page or step of the journey gets its part in `journey.py`.
* The journey also walks uzcode.ai itself once a day (`scripts/e2e_site.sh`, a systemd user timer on silvermoon that `make e2e-daily` installs; `make e2e-site` walks it once now): as the kept account e2e@uzcode.ai, which logs in with an authenticator app of its own (`test/e2e/authenticator.py`; its secret is the item `e2e-uzcode-ai-app` in the vault, which vault-sync keeps as a Secret), its mailed codes read from its mailbox on our mail server, with a host kept for it in podman there (`real_host.KeptHost`). The rest of what it needs is in the Secret `console/e2e-uzcode-ai`. A failed run opens an issue "e2e: the journey broke on uzcode.ai" with its screenshot, and the next passing run closes it. A step that needs IAM's database or a stand-in (`if not SITE` in `journey.py`) is left out there; anything else new in the journey has to hold on uzcode.ai too.
* `make deploy` also stops when the latest release's uzcoded, the one hosts from the console install, is older than `uzcoded-version`. When a feature needs the daemon to learn something, raise `uzcoded-version` to the release that will have it, and tag that release before deploying.
* `make deploy` at the top of the checkout ships the API first, then the console; `make deploy` here ships only the console. It ships what is on origin/master, not the working tree, so commit and `git push` the change first.
* Then deploy from `lib/console`, with kubectl on the cluster:

  ```sh
  make
  make deploy
  ```

* `make deploy` ends with `https://<host> is up on <version>`, which it read from `https://<host>/version`; say which version went out. If it fails, read `kubectl -n console logs deploy/console` and fix it, rather than leaving the site on a broken build.
