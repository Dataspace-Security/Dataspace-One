-- Endpoints that are not verifying the control plane's certificate.
--
-- # The comment that was not true
--
-- `config.InsecureSkipVerify` carried, from the day it was written: "Development
-- only; the agent refuses to start with it set outside a dev build." Nothing
-- implemented that. The phrase "dev build" appeared nowhere else in the
-- repository, and a release binary would happily disable certificate
-- verification because somebody typed a flag.
--
-- It became stickier when enrollment learned to persist the agent's settings so
-- the service could run with no arguments. That is the right design, and it is
-- what turns a development shortcut into a permanent condition: set once during
-- a hurried pilot, written to config.json, carried through every restart, and
-- never mentioned again by anything.
--
-- # What it actually exposes
--
-- Worth being precise, because "insecure" invites both panic and shrugging.
--
-- Policy is safe. Bundles are verified against the Ed25519 key pinned at
-- enrollment, so an on-path attacker can neither install a rule nor roll one
-- back.
--
-- Two things are not. Event uploads go to whoever answers -- metadata about
-- every sensitive file the endpoint saw, plus any redacted evidence the policy
-- asked for. And the heartbeat response carries the enforcement kill switch, so
-- whoever answers it can turn enforcement off on that endpoint while the console
-- goes on showing it as enforcing.
--
-- # Why false is the honest default
--
-- The same reasoning as health_extension_ok and health_shim_healthy: a device
-- that has not said otherwise has not said otherwise. Defaulting to true would
-- mark a whole pre-existing fleet as insecure on the strength of a migration.
-- It corrects itself on the next heartbeat, which is thirty seconds.
--
-- Note the limit of this column, since it is a security signal arriving over the
-- very connection it describes: an attacker already in that position can strip
-- the flag. It is not built to survive one. It is built to catch a forgotten
-- flag, and a forgotten flag reports itself honestly.
alter table devices
    add column health_insecure_transport boolean not null default false;

-- The fleet question is "is anything not verifying us", and on a healthy fleet
-- nothing matches. Partial, so the index carries the exception rather than the
-- rule.
create index devices_insecure_transport_idx on devices (tenant_id)
    where retired_at is null and health_insecure_transport;
