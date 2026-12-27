-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- The passkeys an owner registered on uzcode.ai for their clusters'
-- admin tokens (#152).
--
-- Only the public half is kept, and only so the owner's `uz kube group
-- passkeys pull` can take it into the user config: the controllers'
-- token signer trusts the passkeys the user config delivers, never this
-- table, so whoever writes here can't make an admin.

CREATE TABLE IF NOT EXISTS admin_passkeys (
    -- The credential's id, base64url.
    id TEXT PRIMARY KEY CHECK (id <> ''),
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- P-256, SubjectPublicKeyInfo DER in base64url.
    public_key TEXT NOT NULL CHECK (public_key <> ''),
    name TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS admin_passkeys_user ON admin_passkeys (user_id);
