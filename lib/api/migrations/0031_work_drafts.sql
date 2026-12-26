-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Work packages drafted from Forgejo issues (#225, ADR-0005)
--
-- `uz work draft` has a model with no tools read issues and write
-- proposals from them. Such a proposal is marked with the model that
-- wrote it, so whoever approves it knows its words came from issue text,
-- not from the person it's proposed under; NULL for one a person wrote.
-- A drafted package always links the issues it was drafted from (the
-- store refuses one without), and keeps the mark through edits and
-- approval: it says where the words began.

ALTER TABLE work_packages
    ADD COLUMN drafted_with TEXT CHECK (drafted_with IS NULL OR drafted_with <> '');
