-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- iam.clusterlean.com's own database (#170, ADR-0003)
--
-- One identity per person: an email, a password and a username, and what
-- it holds. A user's id is the `sub` of every token, and the `user_id` the
-- API's rows already carry, so `uz-iam import-api` keeps the ids it finds.
-- Unlike the API this database isn't sharded: every table is here.

CREATE TABLE users (
    id UUID NOT NULL,
    email VARCHAR NOT NULL,
    username VARCHAR,
    password_hash VARCHAR,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);
CREATE UNIQUE INDEX ix_users_email ON users (email);
CREATE UNIQUE INDEX ix_users_username ON users (username);

-- A code mailed to finish a sign up, a log in or a password reset, as in
-- the API: the browser holds the token, the person the code; only their
-- hashes are kept. A sign up's account doesn't exist yet, so its email,
-- username and password hash wait here until the code is right.
CREATE TABLE email_codes (
    token_hash VARCHAR NOT NULL,
    purpose VARCHAR NOT NULL CHECK (purpose IN ('signup', 'login', 'reset')),
    email VARCHAR NOT NULL,
    user_id UUID,
    password_hash VARCHAR,
    username VARCHAR,
    code_hash VARCHAR NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (token_hash),
    CHECK (purpose <> 'signup' OR user_id IS NULL),
    CHECK (purpose <> 'login' OR user_id IS NOT NULL),
    CHECK ((purpose = 'login') = (password_hash IS NULL))
);
CREATE INDEX ix_email_codes_expires_at ON email_codes (expires_at);

-- A browser logged in to iam.clusterlean.com. Only the token's hash is kept.
CREATE TABLE sessions (
    token_hash VARCHAR NOT NULL,
    user_id UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (token_hash),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_sessions_user_id ON sessions (user_id);

-- The codes a site swaps for tokens, once, within a couple of minutes.
CREATE TABLE oauth_codes (
    code_hash VARCHAR NOT NULL,
    client_id VARCHAR NOT NULL,
    user_id UUID NOT NULL,
    redirect_uri VARCHAR NOT NULL,
    scope VARCHAR NOT NULL,
    nonce VARCHAR,
    code_challenge VARCHAR,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (code_hash),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_oauth_codes_expires_at ON oauth_codes (expires_at);

-- What a site swaps for new tokens once its short-lived ones run out: each
-- is used once and replaced, and each swap reads the user's permissions
-- again, so a grant taken away lands within a token's life.
CREATE TABLE refresh_tokens (
    token_hash VARCHAR NOT NULL,
    client_id VARCHAR NOT NULL,
    user_id UUID NOT NULL,
    scope VARCHAR NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (token_hash),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX ix_refresh_tokens_expires_at ON refresh_tokens (expires_at);

-- Groups, roles and permissions, as lib/iam reads them (and as the API's
-- migration 0022 has them, until #171 moves every check here).
CREATE TABLE roles (
    name VARCHAR NOT NULL,
    permissions TEXT[] NOT NULL,
    description TEXT NOT NULL,
    PRIMARY KEY (name)
);

CREATE TABLE groups (
    name VARCHAR NOT NULL,
    roles TEXT[] NOT NULL,
    description TEXT NOT NULL,
    PRIMARY KEY (name)
);

CREATE TABLE user_roles (
    user_id UUID NOT NULL,
    role VARCHAR NOT NULL,
    until TIMESTAMP WITH TIME ZONE,
    granted_by TEXT NOT NULL,
    granted_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (user_id, role),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (role) REFERENCES roles (name)
);

CREATE TABLE group_members (
    user_id UUID NOT NULL,
    group_name VARCHAR NOT NULL,
    granted_by TEXT NOT NULL,
    granted_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (user_id, group_name),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (group_name) REFERENCES groups (name)
);

INSERT INTO roles (name, permissions, description) VALUES
    ('member', ARRAY[
        'hosts.list', 'hosts.enroll', 'hosts.delete',
        'groups.list', 'groups.rotate',
        'workspaces.list', 'workspaces.manage', 'workspaces.shell',
        'shell.admin',
        'servers.list', 'servers.create', 'servers.delete',
        'providers.credentials',
        'tasks.list', 'tasks.cancel',
        'api_keys.manage'
    ], 'what a paying user does with their own hosts, workspaces, groups, servers, providers, tasks and API keys'),
    ('staff', ARRAY[
        'membership.waived', 'login.forgejo', 'catalog.sync', 'iam.manage'
    ], 'what staff need beyond a member: no end to membership, Forgejo, the shared catalog, and granting access');

INSERT INTO groups (name, roles, description) VALUES
    ('staff', ARRAY['member', 'staff'], 'the people running uzcode');

-- One subscription per user, as the payment provider last told us about
-- it; carried over from the API, for billing here (#169).
CREATE TABLE subscriptions (
    user_id UUID NOT NULL,
    stripe_customer_id VARCHAR NOT NULL,
    stripe_subscription_id VARCHAR,
    status VARCHAR NOT NULL DEFAULT 'incomplete',
    current_period_end TIMESTAMP WITH TIME ZONE,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT false,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (user_id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
