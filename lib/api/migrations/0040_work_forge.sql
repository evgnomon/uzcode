-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Drive's own account on the forge (ADR-0005)
--
-- The repositories drive's account was let into for a package, which names
-- each. When drive hands the package in, its branch in each of them becomes
-- a pull request. Once no open package is here with a repository, the
-- account is taken out of it, and the rows go.

CREATE TABLE work_package_repos (
    package_id BIGINT NOT NULL REFERENCES work_packages (id),
    -- owner/name, as the forge spells it.
    repo TEXT NOT NULL CHECK (repo <> ''),
    granted_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (package_id, repo)
);
