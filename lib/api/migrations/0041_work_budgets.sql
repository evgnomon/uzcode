-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Budgets for work packages, and a limit for a day (ADR-0005)
--
-- Drive runs with nobody watching, so each package has a budget: working
-- time, tokens or both, two hours when nobody says. The uz on it reports
-- what its turn has used as it goes, and past the budget the package is
-- parked until a person says how it goes on (src/work/budgets.rs).
--
-- work_usage has each turn's use by day, in the limit's time zone, so the
-- amounts outlive a uz that's stopped halfway, and a day adds up.

ALTER TABLE work_packages
    ADD COLUMN budget_ms BIGINT DEFAULT 7200000 CHECK (budget_ms > 0),
    ADD COLUMN budget_tokens BIGINT CHECK (budget_tokens > 0),
    -- All its turns together.
    ADD COLUMN used_ms BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN used_tokens BIGINT NOT NULL DEFAULT 0,
    -- What was used when the budget it's on began.
    ADD COLUMN budget_from_ms BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN budget_from_tokens BIGINT NOT NULL DEFAULT 0,
    -- 'asked': parked past its budget. 'split': a person said to split the rest.
    ADD COLUMN over_budget TEXT CHECK (over_budget IN ('asked', 'split')),
    ADD CONSTRAINT ck_work_packages_budget
        CHECK (budget_ms IS NOT NULL OR budget_tokens IS NOT NULL);

CREATE TABLE work_usage (
    package_id BIGINT NOT NULL REFERENCES work_packages (id),
    -- The turn's name, one a turn: a report of it replaces the one before.
    turn TEXT NOT NULL,
    day DATE NOT NULL,
    ms BIGINT NOT NULL CHECK (ms >= 0),
    tokens BIGINT NOT NULL CHECK (tokens >= 0),
    PRIMARY KEY (package_id, turn, day)
);
CREATE INDEX ix_work_usage_day ON work_usage (day);

-- One row: what all packages together may use in a day; NULL is no limit.
CREATE TABLE work_limits (
    one BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (one),
    day_ms BIGINT CHECK (day_ms > 0),
    day_tokens BIGINT CHECK (day_tokens > 0),
    -- Where a day begins and ends.
    zone TEXT NOT NULL DEFAULT 'UTC',
    set_by UUID,
    set_at TIMESTAMP WITH TIME ZONE
);
INSERT INTO work_limits DEFAULT VALUES;

-- What the sessions so far took. Each package's budget begins after them.
CREATE FUNCTION pg_temp.count_of(stats JSONB, name TEXT) RETURNS BIGINT
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE jsonb_typeof(stats->name)
        WHEN 'number' THEN greatest(0, (stats->>name)::numeric)::bigint ELSE 0 END
$$;

INSERT INTO work_usage (package_id, turn, day, ms, tokens)
SELECT s.package_id, s.session, (s.created_at AT TIME ZONE 'UTC')::date,
       pg_temp.count_of(s.stats, 'ms'),
       (SELECT COALESCE(sum(pg_temp.count_of(part, 'input') + pg_temp.count_of(part, 'cached')
                            + pg_temp.count_of(part, 'written') + pg_temp.count_of(part, 'output')), 0)
        FROM (SELECT s.stats AS part
              UNION ALL
              SELECT sub FROM jsonb_array_elements(
                  CASE jsonb_typeof(s.stats->'subagents')
                      WHEN 'array' THEN s.stats->'subagents' ELSE '[]' END) sub) parts)
FROM work_package_sessions s;

UPDATE work_packages p
SET used_ms = u.ms, used_tokens = u.tokens, budget_from_ms = u.ms, budget_from_tokens = u.tokens
FROM (SELECT package_id, sum(ms)::bigint AS ms, sum(tokens)::bigint AS tokens
      FROM work_usage GROUP BY package_id) u
WHERE u.package_id = p.id;
