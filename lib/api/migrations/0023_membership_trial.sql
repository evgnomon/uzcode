-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- membership: a 7-day trial, then paid (ADR-0003, #165)
--
-- From now on a sign-up holds role member for 7 days, and each paid period
-- moves its end to the period's end (`granted_by` 'trial', 'billing:stripe').
-- Accounts made before this never had a trial: those with a paid Stripe
-- period get member to its end, and the rest a trial of 7 days from now.
-- Accounts holding member already, in any way, keep what they have.

INSERT INTO user_roles (user_id, role, until, granted_by, granted_at)
SELECT s.user_id, 'member', s.current_period_end, 'billing:stripe', now()
  FROM subscriptions s
  JOIN users u ON u.id = s.user_id
 WHERE s.status IN ('active', 'trialing')
   AND s.current_period_end > now()
ON CONFLICT (user_id, role) DO NOTHING;

INSERT INTO user_roles (user_id, role, until, granted_by, granted_at)
SELECT u.id, 'member', date_trunc('second', now()) + interval '7 days', 'trial', now()
  FROM users u
 WHERE NOT EXISTS (
     SELECT 1 FROM group_members gm JOIN groups g ON g.name = gm.group_name
      WHERE gm.user_id = u.id AND 'member' = ANY (g.roles))
ON CONFLICT (user_id, role) DO NOTHING;
