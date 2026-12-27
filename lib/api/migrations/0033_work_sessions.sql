-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- The sessions drive ran on a work package (#229, ADR-0005)
--
-- After each turn on a package, drive attaches the turn's session: the
-- conversation as `uz agent export` writes it, each tool output cut short,
-- so the package answers what ran, not only who asked and in which words.
-- `session` is the session's name (its file's, like 20261227-101500), the
-- target of the package's `session` link; `agent` is `uz <model>`. A turn
-- attached again (it went on after a stop) replaces its export.

CREATE TABLE work_package_sessions (
    package_id BIGINT NOT NULL REFERENCES work_packages (id),
    session TEXT NOT NULL CHECK (session <> ''),
    agent TEXT NOT NULL,
    export JSONB NOT NULL,
    created_by UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (package_id, session)
);
