#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Brings IAM's identities up to date with uz-agent-api's accounts on the
# cluster: `uz-iam import-api` from this machine, through port-forwards to
# console/console-db-rw (the API's database, `api`) and iam/iam-db-rw
# (`kubectl exec` is closed, so it can't run in the pods). It says what came
# over and names any IAM identity standing in an account's way.
#
#   import-api.sh [uz-iam binary]
set -euo pipefail

bin=${1:-$(command -v uz-iam || echo target/release/uz-iam)}
secret() { kubectl -n "$1" get secret "$2" -o "jsonpath={.data.$3}" | base64 -d; }

api_user=$(secret console console-db-auth username)
api_password=$(secret console console-db-auth password)
iam_user=$(secret iam iam-db-auth username)
iam_password=$(secret iam iam-db-auth password)

kubectl -n console port-forward svc/console-db-rw 15432:5432 >/dev/null &
api_pf=$!
kubectl -n iam port-forward svc/iam-db-rw 15433:5432 >/dev/null &
iam_pf=$!
trap 'kill $api_pf $iam_pf 2>/dev/null' EXIT
for port in 15432 15433; do
  for _ in $(seq 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
    sleep 0.2
  done
done

UZ_IAM_DATABASE_URL="postgres://$iam_user:$iam_password@127.0.0.1:15433/iam?sslmode=require" \
  "$bin" import-api "postgres://$api_user:$api_password@127.0.0.1:15432/api?sslmode=require"
