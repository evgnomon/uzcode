-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- A work package without a repository, or a title of its own (ADR-0005)
--
-- `repo` is NULL when nobody named one: drive works out from the body
-- where the work is done, and clones it when it's missing. A package
-- proposed without a title gets one from its body's first line, and
-- `auto_title` says so until a person or drive gives it a better one.

ALTER TABLE work_packages ALTER COLUMN repo DROP NOT NULL;
ALTER TABLE work_packages ADD COLUMN auto_title BOOLEAN NOT NULL DEFAULT FALSE;
