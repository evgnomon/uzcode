-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Work packages, back to Forgejo, one way (#224, ADR-0005)
--
-- How far each linked issue has been told of its package's moves: the id
-- of the last transition event a comment went out for. The log itself is
-- the outbox: what's left to say is every transition after this one, so a
-- reflection that stops half way picks up where it stopped. Nothing here
-- comes from Forgejo.

CREATE TABLE work_package_reflections (
    package_id BIGINT NOT NULL REFERENCES work_packages (id),
    -- owner/name#N, as the link has it.
    issue TEXT NOT NULL CHECK (issue <> ''),
    event_id BIGINT NOT NULL,
    reflected_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (package_id, issue)
);
