-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- What each session on a work package took (ADR-0005)
--
-- uz counts a session's tokens, context, tools, jobs, subagents and time,
-- and sends them in its export as `stats` (lib/uz/src/chat/stats.rs has the
-- shape). They're kept beside the export too, so a package's page reads
-- them without reading every conversation. A session from a uz that didn't
-- count has only what its messages tell: its requests, its tool calls and
-- how long before it was attached it started; it has no `output`, which is
-- how a reader knows its tokens weren't recorded.

CREATE FUNCTION work_session_stats(export JSONB, attached TIMESTAMP WITH TIME ZONE)
RETURNS JSONB
LANGUAGE sql STABLE AS $$
    SELECT jsonb_strip_nulls(jsonb_build_object(
        'started', export->'started',
        'effort', export->'effort'
    )) || CASE
        WHEN jsonb_typeof(export->'stats') = 'object' THEN export->'stats'
        WHEN jsonb_typeof(export->'messages') = 'array' THEN jsonb_strip_nulls(jsonb_build_object(
            'ms', CASE
                WHEN export->>'started' ~ '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d'
                THEN greatest(0, extract(epoch FROM attached - (export->>'started')::timestamptz) * 1000)::bigint
            END,
            'requests', (
                SELECT count(*) FROM jsonb_array_elements(export->'messages') m
                WHERE m->>'role' = 'assistant'
            ),
            'tools', COALESCE((
                SELECT jsonb_object_agg(name, jsonb_build_object('calls', calls))
                FROM (
                    SELECT left(c->'function'->>'name', 40) AS name, count(*) AS calls
                    FROM jsonb_array_elements(export->'messages') m,
                         jsonb_array_elements(
                             CASE jsonb_typeof(m->'tool_calls')
                                 WHEN 'array' THEN m->'tool_calls' ELSE '[]'
                             END) c
                    WHERE c->'function'->>'name' IS NOT NULL
                    GROUP BY 1
                ) called
            ), '{}')
        ))
        ELSE '{}'
    END;
$$;

ALTER TABLE work_package_sessions ADD COLUMN stats JSONB NOT NULL DEFAULT '{}';
UPDATE work_package_sessions SET stats = work_session_stats(export, created_at);
