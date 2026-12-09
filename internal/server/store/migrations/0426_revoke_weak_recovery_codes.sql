-- Per-user recovery codes minted before 1d4af050 came from math/rand seeded
-- with the clock: anyone who knew roughly when a person set up their
-- authenticator could reproduce their codes, and on a single-workspace
-- install an email and one code sign in. The hash does not say which codes
-- are which, so every unspent code that exists when this runs is revoked.
-- People mint a new set under Sign-in & SSO; the console says why.
--
-- revoked_at marks the codes this retired (and any later revocation), so the
-- settings page can tell "you have none" from "yours were withdrawn".
alter table user_recovery_codes add column revoked_at timestamptz;

-- Migrations bind no tenant, so under FORCE ROW LEVEL SECURITY an update
-- here would see no rows (0021_triage_backfill_redo.sql explains). Row
-- security is off only inside this transaction.
alter table user_recovery_codes disable row level security;

update user_recovery_codes
set used_at = now(), revoked_at = now()
where used_at is null;

alter table user_recovery_codes enable row level security;
