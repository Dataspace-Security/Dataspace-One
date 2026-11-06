-- Retention window for the optional log-lake tier (internal/server/lake).
--
-- event_days governs the hot copy in Postgres; lake_days governs the cold,
-- compressed copy in the object store. They are separate numbers because the
-- two tiers have very different costs: a year of events in Postgres is a
-- partitioned-table and vacuum bill, a year of gzip NDJSON in an object store
-- is cents. A tenant can keep a short hot window and a long cold one.
--
-- # The default is duplicated here, on purpose
--
-- 0017 keeps defaults in Go and floors in the database, and explains why. This
-- column cannot follow that rule to the letter: adding a NOT NULL column to a
-- table that already has rows needs a value for those rows, and the value is
-- the shipped default. retention.Defaults.LakeDays must equal it, and a test
-- asserts that (TestFloorsMatchTheDatabase), so the two cannot drift silently.
--
-- The floor of 30 days matches event_days: a lake shorter than the hot tier
-- would only ever hold rows Postgres already has. The ceiling matches the other
-- classes. No evidence-style cross-column constraint is added: the lake holds no
-- evidence, and a lake window shorter than event_days is harmless (the hot copy
-- remains authoritative for that period).
--
-- No new table, so no new row-level-security policy and no change to the
-- isolation test's list of tenant-scoped tables.
alter table retention_settings
    add column lake_days integer not null default 365
        constraint retention_lake_days_range check (lake_days between 30 and 3650);
