-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- Billing moves here from uz-agent-api (#174): Stripe's webhook names a
-- customer, found by its subscription row, and delivers each event at
-- least once, so the ones handled are kept.

CREATE INDEX subscriptions_customer ON subscriptions (stripe_customer_id);

CREATE TABLE stripe_events (
    id VARCHAR NOT NULL,
    received_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);
