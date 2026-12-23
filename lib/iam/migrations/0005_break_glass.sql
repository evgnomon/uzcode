-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Every way in leaves a trace (ADR-0004, #207): each change `uz-iam iam`
-- makes on the database (the bootstrap and break-glass way, through
-- `kubectl exec`), and each one it tried and couldn't, is a row here.
-- The serving process writes every row it hasn't yet as a line under the
-- audit log's target (`iam::AUDIT`), so it lands in the logs with the
-- management API's calls, and sets `logged_at`. Rows stay: `iam show`
-- lists an account's.

CREATE TABLE break_glass (
    id BIGSERIAL PRIMARY KEY,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    who TEXT NOT NULL,
    what TEXT NOT NULL,
    email TEXT NOT NULL,
    user_id UUID,
    outcome TEXT NOT NULL,
    logged_at TIMESTAMPTZ
);

CREATE INDEX break_glass_user ON break_glass (user_id, at);
CREATE INDEX break_glass_unlogged ON break_glass (id) WHERE logged_at IS NULL;
