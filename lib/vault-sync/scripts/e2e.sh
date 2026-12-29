#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# vault-sync on a throwaway vault and a throwaway k3s, both in containers on
# this machine, which are gone when it's done. tests/e2e.rs says what it
# checks.
set -euo pipefail

cd "$(dirname "$0")/.."
image=$(sed -n 's/^pub const IMAGE: &str = "\(.*\)";/\1/p' ../uz/src/kube/roles/vaultwarden.rs)
k3s=docker.io/rancher/k3s:${K3S_VERSION:-v1.36.5-k3s1}
work=$(mktemp -d)
vault=vault-sync-e2e-vault cluster=vault-sync-e2e-k3s mail=vault-sync-e2e-mail
trap 'docker rm -f "$vault" "$cluster" "$mail" >/dev/null 2>&1 || true
  docker network rm "$mail" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# Mailpit takes the invitations, whose links the accounts are made with.
docker network create "$mail" >/dev/null
docker run -d --name "$mail" --network "$mail" -p 127.0.0.1:18025:8025 \
  docker.io/axllent/mailpit:latest >/dev/null

# bw takes https only: a CA of the test's own, which it and the test trust.
mkdir "$work/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=vault-sync e2e" -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=127.0.0.1" \
  -keyout "$work/tls/key.pem" -out "$work/tls/req.pem" 2>/dev/null
openssl x509 -req -in "$work/tls/req.pem" -CA "$work/ca.pem" -CAkey "$work/ca.key" -days 2 \
  -extfile <(echo "subjectAltName=IP:127.0.0.1") -out "$work/tls/cert.pem" 2>/dev/null
chmod 755 "$work" "$work/tls"
chmod 644 "$work"/tls/*

docker run -d --name "$vault" --network "$mail" -p 127.0.0.1:18222:80 \
  -e DOMAIN=https://127.0.0.1:18222 -e SMTP_HOST="$mail" -e SMTP_PORT=1025 \
  -e SMTP_SECURITY=off -e SMTP_FROM=vault@owner.test -e SIGNUPS_VERIFY=false \
  -e INVITATIONS_ALLOWED=true -e ORG_EVENTS_ENABLED=true \
  -v "$work/tls:/tls:ro" -e 'ROCKET_TLS={certs="/tls/cert.pem",key="/tls/key.pem"}' \
  -e SIGNUPS_ALLOWED=true -e I_REALLY_WANT_VOLATILE_STORAGE=true "$image" >/dev/null
docker run -d --name "$cluster" --privileged -p 127.0.0.1:16443:6443 "$k3s" \
  server --disable=traefik,servicelb,metrics-server --tls-san=127.0.0.1 >/dev/null

for _ in $(seq 90); do
  docker exec "$cluster" kubectl get serviceaccount default >/dev/null 2>&1 && break
  sleep 2
done
docker exec "$cluster" cat /etc/rancher/k3s/k3s.yaml |
  sed 's#127.0.0.1:6443#127.0.0.1:16443#' >"$work/kubeconfig"
chmod 600 "$work/kubeconfig"

SSL_CERT_FILE=$work/ca.pem NODE_EXTRA_CA_CERTS=$work/ca.pem \
  E2E_VAULT=https://127.0.0.1:18222 E2E_MAIL=http://127.0.0.1:18025 \
  KUBECONFIG=$work/kubeconfig \
  ../../scripts/cargo.sh test -p uzcode-vault-sync --test e2e -- --ignored --nocapture
