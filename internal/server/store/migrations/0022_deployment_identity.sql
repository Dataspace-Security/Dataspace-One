-- Who this installation is, and what time it has seen.
--
-- # Why a deployment needs an identity
--
-- The private edition is licensed per installation, and the licence travels as a
-- signed file because the bank it runs in has no route to a licence server. A
-- file can be copied. Binding the licence to an identity the deployment
-- generates once, on first start, is the only thing standing between one
-- agreement and two production installations -- and it is the reason this row
-- exists rather than the deployment being identified by its hostname, its
-- database name, or anything else an operator can change or a second install can
-- coincidentally share.
--
-- The id is not a secret. It appears in the console and in the licence file, and
-- it names an installation to us; anyone who can read it can already read the
-- database it is in.
--
-- # Why the clock is written down
--
-- An offline licence expires against the local clock and nothing else. On an
-- air-gapped machine that clock is whatever somebody set, and setting it back
-- two years is not a difficult attack -- it is a single command, and on a VM
-- restored from an old snapshot it is not even deliberate.
--
-- clock_high_water is the highest wall clock this deployment has ever observed.
-- Expiry is judged against the later of it and the current time, so the clock
-- going backwards cannot revive a lapsed licence. It ratchets forward only, is
-- stamped periodically rather than on every request, and is deliberately
-- tolerant: an NTP correction of a few seconds is not an event, and the check
-- exists to catch years, not milliseconds.
--
-- What it cannot do is survive the database being restored from a backup taken
-- before the rollback, or being edited by the superuser who already owns the
-- machine. That is the honest limit of enforcing anything locally, and it is why
-- the licence is a commercial control rather than a security one.
--
-- # Not tenant-scoped
--
-- One installation may host several tenants -- a bank and its subsidiaries -- and
-- the licence covers the installation. So there is no tenant_id here and no
-- row-level security, the same as deployment_key.
create table deployment (
    -- Exactly one row. A second would mean two answers to "which installation is
    -- this", which is the question the table exists to make unambiguous.
    id smallint primary key default 1 constraint deployment_singleton check (id = 1),

    -- Generated in Go on first start, like every other id in this schema, and
    -- never regenerated. Rebuilding a deployment from scratch produces a new one
    -- and needs a re-issued licence; that is the intended cost of binding.
    deployment_id uuid not null,

    installed_at timestamptz not null default now(),

    -- Highest wall clock ever seen here. Only ever moves forward.
    clock_high_water timestamptz not null default now(),

    -- The licence last loaded. Recorded so that a support engineer holding a
    -- database dump can say which licence the deployment was running and when it
    -- was installed, without the file.
    license_id      text,
    license_seen_at timestamptz
);

-- Startup writes it, before any tenant is bound, so it goes through the system
-- role. The console reads it to display the licence, so the app role may select.
-- No delete: removing the row is a way to mint a fresh identity for a licence
-- that was bound to the old one.
grant select, insert, update on deployment to dlp_system;
grant select on deployment to dlp_app;
