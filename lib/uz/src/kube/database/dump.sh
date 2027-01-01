#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Dumps every database of a Postgres server to $OUT/dump.tar: for each one
# `pg_dump`'s custom format and the rows it had (rows.sql), both
# from one snapshot, so a restore can be compared with them row by row. It
# only reads. The last dump is there until the new one is whole.
#
# Runs in the database's own image, with PGHOST, PGUSER and PGPASSWORD set,
# ROWS the path of rows.sql, and IMAGE that image's name.
set -euo pipefail

# One at a time: `uz kube database now` runs it beside the hourly one.
exec 9>"$OUT/lock"
flock 9

new=$OUT/new
rm -rf "$new"
mkdir -p "$new"
export NEW=$new PGCONNECT_TIMEOUT=15

databases=$(psql -X -At -d postgres -c "SELECT datname FROM pg_database
  WHERE datallowconn AND NOT datistemplate AND datname <> 'postgres' ORDER BY 1")
[ -n "$databases" ] || { echo "no databases on $PGHOST" >&2; exit 1; }
for db in $databases; do
  export DB=$db
  psql -X -q -At -v ON_ERROR_STOP=1 -d "$db" <<'SQL'
\getenv rows ROWS
\getenv new NEW
\getenv db DB
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SELECT pg_export_snapshot() AS snapshot \gset
\setenv SNAPSHOT :snapshot
\! pg_dump -Fc --snapshot="$SNAPSHOT" -f "$NEW/$DB.dump" -d "$DB" </dev/null
\if :SHELL_ERROR
  SELECT 'pg_dump failed'::int;
\endif
\set file :new '/' :db '.rows'
\o :file
\i :rows
\o
COMMIT;
SQL
done
echo "$IMAGE" >"$new/image"
echo "$PGUSER" >"$new/owner"
tar -C "$new" -cf "$OUT/dump.tar.new" .
mv "$OUT/dump.tar.new" "$OUT/dump.tar"
rm -rf "$new"
