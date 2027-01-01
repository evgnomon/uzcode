-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)
--
-- A line for each table: its name, how many rows it has, and a hash of them
-- all, whatever order they are in. The same lines from two databases are the
-- same rows.
SET timezone = 'UTC';
SET datestyle = 'ISO, YMD';
SET intervalstyle = 'postgres';
SET extra_float_digits = 1;
SET bytea_output = 'hex';
SELECT format('%I.%I', n.nspname, c.relname)
       || ' ' || (xpath('/row/n/text()', x))[1]::text
       || ' ' || (xpath('/row/h/text()', x))[1]::text
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace,
LATERAL query_to_xml(format(
  'SELECT count(*) AS n, md5(coalesce(string_agg(h, '''' ORDER BY h COLLATE "C"), '''')) AS h
   FROM (SELECT md5(uz_row::text) AS h FROM ONLY %I.%I uz_row) s',
  n.nspname, c.relname), false, true, '') x
WHERE c.relkind = 'r' AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
ORDER BY 1;
