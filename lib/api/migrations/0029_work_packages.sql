-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Work packages: what drive is asked to do, and who asked (#219, ADR-0005)
--
-- A package holds the prompt (its body), the log of what happened to it,
-- and links to issues, commits, PRs, sessions and other packages. The
-- state machine lives in `src/work.rs`; the checks here keep a row from
-- saying what no transition could have left behind.
--
-- People and drive are IAM identities, so every `*_by` and `actor` is a
-- user id. They are plain columns, not foreign keys: `users` is spread
-- over the instances, while the board is one table on the main database
-- (schema.rs: WholeSpace), read by state and priority, not by a key.

CREATE TABLE work_packages (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key TEXT GENERATED ALWAYS AS ('WP-' || id) STORED NOT NULL UNIQUE,
    title TEXT NOT NULL CHECK (title <> ''),
    body TEXT NOT NULL,
    -- owner/name on the forge: where the work is done.
    repo TEXT NOT NULL CHECK (repo ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
    state VARCHAR NOT NULL CHECK (state IN
        ('proposal', 'backlog', 'in_progress', 'parked', 'review', 'done', 'dropped')),
    -- Higher goes first; the older package wins a tie.
    priority INTEGER NOT NULL DEFAULT 0,
    created_by UUID NOT NULL,
    approved_by UUID,
    approved_at TIMESTAMP WITH TIME ZONE,
    -- sha256 of the body as it was approved, in hex.
    approved_sha CHAR(64),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CHECK ((approved_by IS NULL) = (approved_at IS NULL)
        AND (approved_at IS NULL) = (approved_sha IS NULL)),
    -- A proposal is never approved; from the backlog on, always.
    CHECK (state <> 'proposal' OR approved_by IS NULL),
    CHECK (state IN ('proposal', 'dropped') OR approved_by IS NOT NULL)
);

-- The board's columns and `next`: one state, in order.
CREATE INDEX ix_work_packages_state ON work_packages (state, priority DESC, id);

-- The log: every transition, update, decision, answer, summary and edit,
-- with who made it. Append-only: the triggers below refuse to change or
-- remove a row, so the log can't be rewritten after the fact.
CREATE TABLE work_package_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY,
    package_id BIGINT NOT NULL REFERENCES work_packages (id),
    kind VARCHAR NOT NULL CHECK (kind IN
        ('transition', 'update', 'decision', 'answer', 'summary', 'edit')),
    actor UUID NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    -- A decision's options, for whoever answers it.
    options TEXT[],
    -- Set on the events that moved the package; `from_state` is NULL on
    -- the one that created it.
    from_state VARCHAR,
    to_state VARCHAR,
    at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (package_id, id),
    CHECK (from_state IS NULL OR to_state IS NOT NULL)
);

CREATE FUNCTION work_package_events_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'work_package_events is append-only: % refused', TG_OP;
END;
$$;

CREATE TRIGGER work_package_events_append_only
    BEFORE UPDATE OR DELETE ON work_package_events
    FOR EACH ROW EXECUTE FUNCTION work_package_events_append_only();
CREATE TRIGGER work_package_events_no_truncate
    BEFORE TRUNCATE ON work_package_events
    FOR EACH STATEMENT EXECUTE FUNCTION work_package_events_append_only();

-- Pointers from a package, many to many, never content:
--   forgejo_issue  owner/name#N
--   pr             owner/name#N
--   commit         owner/name@sha
--   session        a uz session id
--   package        WP-N, with `relation` blocks (this one blocks it) or
--                  relates; `target_package_id` is its id
-- `relation` is '' for every kind but package.
CREATE TABLE work_package_links (
    package_id BIGINT NOT NULL REFERENCES work_packages (id),
    kind VARCHAR NOT NULL CHECK (kind IN ('forgejo_issue', 'pr', 'commit', 'session', 'package')),
    target TEXT NOT NULL CHECK (target <> ''),
    relation VARCHAR NOT NULL DEFAULT '',
    target_package_id BIGINT REFERENCES work_packages (id),
    created_by UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (package_id, kind, target, relation),
    CHECK ((kind = 'package') = (target_package_id IS NOT NULL)),
    CHECK (CASE WHEN kind = 'package' THEN relation IN ('blocks', 'relates') ELSE relation = '' END),
    CHECK (target_package_id IS DISTINCT FROM package_id)
);

-- What links to an issue, a commit, a package: the reverse question.
CREATE INDEX ix_work_package_links_target ON work_package_links (kind, target);
CREATE INDEX ix_work_package_links_target_package ON work_package_links (target_package_id)
    WHERE target_package_id IS NOT NULL;
