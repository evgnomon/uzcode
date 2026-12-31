-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Projects: the packages for one result (ADR-0005)
--
-- `next` takes the project with the highest score first
-- (src/work/projects.rs), so work that belongs together gets finished
-- together. A project is only a name for a result: it has no body, nobody
-- approves it, and it's done when its packages are.
--
-- A package can also be part of another one. Its parts wait with it as
-- proposals, are approved with it, and it goes once they're handed in. A
-- part is always in its parent's project.

CREATE TABLE work_projects (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key TEXT GENERATED ALWAYS AS ('P-' || id) STORED NOT NULL UNIQUE,
    -- The result, in a few plain words.
    title TEXT NOT NULL CHECK (title <> ''),
    created_by UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL
);

-- Named again, it's the same one.
CREATE UNIQUE INDEX uq_work_projects_title ON work_projects (lower(title));

-- Plain columns, not foreign keys: the board is placed whole, by a map of
-- its own (schema.rs), and no project or package is ever deleted.
ALTER TABLE work_packages
    ADD COLUMN project_id BIGINT,
    ADD COLUMN part_of BIGINT CHECK (part_of <> id);
CREATE INDEX ix_work_packages_part_of ON work_packages (part_of) WHERE part_of IS NOT NULL;
