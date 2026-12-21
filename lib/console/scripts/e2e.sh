#!/usr/bin/env bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# The browser tests on the built console (`make build` first), against a
# mock API: starts test/e2e/mock_api.py on :8000 and the console on :8080,
# runs each test/e2e test in headless Chromium, and stops them both.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 test/e2e/mock_api.py &
api=$!
API_URL=http://localhost:8000 PORT=8080 PUBLIC_URL=http://localhost:8080 node dist/server/main.js >/dev/null &
console=$!
trap 'kill $api $console 2>/dev/null || true' EXIT

for _ in $(seq 50); do
  curl -sf -o /dev/null http://localhost:8000/account && curl -sf -o /dev/null http://localhost:8080/ && break
  sleep 0.2
done

python3 test/e2e/split_panes.py
python3 test/e2e/workspace_power.py
python3 test/e2e/admin_shell.py
