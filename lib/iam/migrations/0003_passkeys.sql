-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Passkeys (WebAuthn), and staff powers only behind a touch of one (#186):
-- `iam.manage` and `catalog.sync` come with a session, a code, a refresh
-- token and the tokens made from them only for `iam::TOUCH_HOURS` after a
-- passkey assertion (`touched_at`).

-- A passkey: its credential id (base64url), the P-256 public key it signs
-- with (SEC1, uncompressed) and the count it last signed with.
CREATE TABLE passkeys (
    id VARCHAR NOT NULL,
    user_id UUID NOT NULL,
    public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    name VARCHAR NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_used_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_passkeys_user_id ON passkeys (user_id);

-- A challenge IAM gave a browser to sign, good once, for a few minutes.
CREATE TABLE passkey_challenges (
    challenge_hash VARCHAR NOT NULL,
    purpose VARCHAR NOT NULL CHECK (purpose IN ('register', 'assert')),
    user_id UUID NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (challenge_hash),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

-- When the session's last passkey touch was, carried on to the codes it
-- gets and the refresh tokens those are swapped for.
ALTER TABLE sessions ADD COLUMN touched_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE oauth_codes ADD COLUMN touched_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE refresh_tokens ADD COLUMN touched_at TIMESTAMP WITH TIME ZONE;
