-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- An authenticator app (TOTP) as every account's second factor (#300): the
-- mailbox alone no longer gets anyone in, by a login or by a reset.

-- The app of an account. Its secret is encrypted with a key that isn't
-- here (made from UZ_IAM_SECRET_KEY), bound to the account it's for.
-- `last_step` is the 30 seconds of the last code it took, so none works
-- twice; `wrong` counts the wrong codes since `wrong_since`.
CREATE TABLE authenticators (
    user_id UUID NOT NULL,
    secret BYTEA NOT NULL,
    last_step BIGINT NOT NULL,
    wrong INTEGER NOT NULL DEFAULT 0,
    wrong_since TIMESTAMP WITH TIME ZONE,
    set_up_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (user_id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

-- An app being set up: on only once a first code of it is right. Only the
-- session or login that began it (`holder_hash`) can finish it.
CREATE TABLE authenticator_setups (
    user_id UUID NOT NULL,
    holder_hash VARCHAR NOT NULL,
    secret BYTEA NOT NULL,
    -- Whether it takes the place of an app the account has.
    replaces BOOLEAN NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (user_id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_authenticator_setups_expires_at ON authenticator_setups (expires_at);

-- The codes that stand in for the app's, each good once. Only keyed hashes
-- are kept, with a key that isn't here either.
CREATE TABLE recovery_codes (
    user_id UUID NOT NULL,
    code_hash VARCHAR NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    used_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (user_id, code_hash),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

-- A login or reset that isn't done: the password or the mailed code was
-- right, and it waits for the app's code (`app`) or for an app to be set up
-- (`setup`). It's no session and opens nothing else. A reset's new password
-- waits here too, so the old one works until everything is right.
CREATE TABLE login_steps (
    token_hash VARCHAR NOT NULL,
    step VARCHAR NOT NULL CHECK (step IN ('app', 'setup')),
    purpose VARCHAR NOT NULL CHECK (purpose IN ('signup', 'login', 'reset')),
    user_id UUID NOT NULL,
    password_hash VARCHAR,
    -- Whether the mailed code was right already.
    mailed BOOLEAN NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (token_hash),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CHECK ((purpose = 'reset') = (password_hash IS NOT NULL))
);
CREATE INDEX ix_login_steps_user_id ON login_steps (user_id);
CREATE INDEX ix_login_steps_expires_at ON login_steps (expires_at);

-- Whether the app's code was right before this one was mailed.
ALTER TABLE email_codes ADD COLUMN app_checked BOOLEAN NOT NULL DEFAULT false;

-- A mailed code at login on top of the app's, for who turns it on.
ALTER TABLE users ADD COLUMN mail_code BOOLEAN NOT NULL DEFAULT false;
-- Until when staff's break-glass way (`uz-iam iam app EMAIL allow-reset`)
-- lets a reset set up the account's first app.
ALTER TABLE users ADD COLUMN reset_allowed_until TIMESTAMP WITH TIME ZONE;
