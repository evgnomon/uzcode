-- License-Identifier: HGL
-- Copyright (C) The uzcode Authors (see AUTHORS)

-- the node groups a controller's cluster runs
--
-- A controller's uzcoded hands on what the cluster's autoscaler says about
-- its node groups (#97): each group's nodes, their state and age, what it
-- costs, and the autoscaler's recent decisions, for the console's Groups
-- page. NULL is a host that said none: no controller, no autoscaler, or a
-- uzcoded older than that.

ALTER TABLE hosts ADD COLUMN groups JSONB;
