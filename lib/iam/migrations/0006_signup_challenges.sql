-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- The proof-of-work challenges sign up took (#202), so a solved one only
-- works once, on whichever instance it comes to. A row goes once its
-- challenge has run out: it can't come back past its expiry anyway.

CREATE TABLE spent_challenges (
    challenge TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX spent_challenges_expires ON spent_challenges (expires_at);
