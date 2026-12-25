#!/usr/bin/env bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Bring the current kube context (a uzcode k3s cluster) to the desired
# state: the edge (Envoy Gateway, `uz kube sync -t envoy_gateway`),
# cert-manager and its Let's Encrypt issuer, DNS pointing at the nodes the
# edge answers on, and the nginx test site with its TLS certificate. The
# container registry and the rest are roles of `uz kube sync`.
# Idempotent; safe to re-run on a live cluster.
#
# Needs: uz, kubectl, helm, cf (Cloudflare CLI), dig; INFRA_DOMAIN and
# CLOUDFLARE_API_TOKEN set (~/.bashrc.d/infra.sh, ~/.bashrc.d/cloudflare.sh).
set -euo pipefail
cd "$(dirname "$0")"

DOMAIN=${INFRA_DOMAIN:?source ~/.bashrc.d/infra.sh first}
: "${CLOUDFLARE_API_TOKEN:?source ~/.bashrc.d/cloudflare.sh first}"
echo "==> kube context: $(kubectl config current-context)"

# The edge before cert-manager: cert-manager turns its Gateway API support
# on only when it finds the Gateway API's CRDs as it starts.
echo "==> edge"
uz kube sync -t envoy_gateway

echo "==> cert-manager"
k8s/cert-manager/install.sh

# DNS before any Gateway: on a cluster that already has the issuer, a new
# name asks Let's Encrypt right away, so its records must already be there.
echo "==> Cloudflare DNS for $DOMAIN"
./dns.sh "$DOMAIN"

echo "==> nginx"
sed "s/@DOMAIN@/$DOMAIN/g" k8s/nginx/nginx.yaml | kubectl apply -f -

# The issuer is the edge's: through Traefik while it still runs, through
# Envoy after. Applied last, so Let's Encrypt never validates against
# stale DNS.
echo "==> Let's Encrypt issuer and certificate"
uz kube sync -t envoy_gateway
kubectl -n nginx wait certificate/nginx-tls --for=condition=Ready --timeout=10m

echo "==> check"
curl -fsS -o /dev/null -w "    https://$DOMAIN -> %{http_code}\n" "https://$DOMAIN/"
