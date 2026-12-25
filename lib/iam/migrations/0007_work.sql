-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Who moves work packages (ADR-0005, #220). `work.run` is drive's alone
-- and the people's powers never go with it: `work-agent` holds
-- `work.read` and `work.run` only, so drive can never approve, answer or
-- accept its own work, and no person's role holds `work.run`, so nobody
-- passes for drive. Since nobody grants what they don't hold (ADR-0004),
-- no person can hand `work-agent` out through the management API either:
-- it comes from here, or from the break-glass `uz-iam iam`.

INSERT INTO roles (name, permissions, description) VALUES
    ('work-owner', ARRAY[
        'work.read', 'work.propose', 'work.approve', 'work.plan',
        'work.answer', 'work.accept'
    ], 'everything on work packages but running them: approving what drive runs alone, planning, answering and accepting'),
    ('work-reviewer', ARRAY[
        'work.read', 'work.propose', 'work.answer', 'work.accept'
    ], 'proposing work, answering drive''s parked decisions and accepting or reopening its reviews, but not approving or planning'),
    ('work-agent', ARRAY['work.read', 'work.run'],
     'drive''s own identity: taking approved packages in order, parking, handing in for review, writing updates; never approving, answering or accepting');

-- The first grants, as decided on #220 (a reviewed migration, no passkey
-- touch). Whoever answers for this IAM (holds `owner`) gets `work-owner`;
-- a first owner made later gets it with `owner` (`first_owner`).
INSERT INTO user_roles (user_id, role, until, granted_by, granted_at)
SELECT DISTINCT user_id, 'work-owner', NULL::timestamptz,
       'migration 0007_work (#220, decided by evgnomon)', now()
  FROM user_roles
 WHERE role = 'owner' AND (until IS NULL OR until > now())
ON CONFLICT DO NOTHING;

-- Drive's identity, `uz-drive`, holding `work-agent` only. It has no
-- password and an address that can't take mail (`.invalid`), so no code,
-- reset or sign up reaches it: nobody logs in as drive. What drive calls
-- the API with is its own credential (#230).
INSERT INTO users (id, email, username, password_hash, created_at)
VALUES (gen_random_uuid(), 'uz-drive@agents.invalid', 'uz-drive', NULL, now())
ON CONFLICT DO NOTHING;

INSERT INTO user_roles (user_id, role, until, granted_by, granted_at)
SELECT id, 'work-agent', NULL::timestamptz, 'migration 0007_work (#220, decided by evgnomon)', now()
  FROM users
 WHERE email = 'uz-drive@agents.invalid'
ON CONFLICT DO NOTHING;

-- Each grant goes in the trace, so the serving process writes it to the
-- audit log like every other way in.
INSERT INTO break_glass (who, what, email, user_id, outcome)
SELECT ur.granted_by, 'grant role ' || ur.role, u.email, u.id,
       u.email || ' holds role ' || ur.role
  FROM user_roles ur JOIN users u ON u.id = ur.user_id
 WHERE ur.granted_by = 'migration 0007_work (#220, decided by evgnomon)';
