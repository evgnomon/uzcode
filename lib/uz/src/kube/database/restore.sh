#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Restores a dump of dump.sh, unpacked in /dump, to a throwaway
# server in this container, and compares every table's rows with the ones
# the live database had. Prints a line for each database; fails on the first
# that differs.
set -euo pipefail

export PGHOST=/tmp PGUSER=postgres
initdb -D /tmp/data -U postgres -E UTF8 --locale=C --auth=trust >/dev/null
pg_ctl -D /tmp/data -o "-c listen_addresses= -k /tmp -c fsync=off" -l /tmp/log -w start >/dev/null
owner=$(cat /dump/owner)
createuser "$owner"
for dump in /dump/*.dump; do
  db=$(basename "$dump" .dump)
  createdb -O "$owner" "$db"
  pg_restore --exit-on-error --single-transaction --no-owner --role="$owner" -d "$db" "$dump"
  psql -X -q -At -v ON_ERROR_STOP=1 -d "$db" -f /uz/rows.sql >/tmp/rows
  if ! diff "/dump/$db.rows" /tmp/rows >&2; then
    echo "$db: the rows above differ (< the live one, > the restored one)" >&2
    exit 1
  fi
  awk -v db="$db" '{ rows += $(NF - 1) } END { print db ": " NR " tables, " rows + 0 " rows, all the same" }' /tmp/rows
done
