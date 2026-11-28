-- 0210: audit entry enrichment (GC2) and a record of chain verifications.
--
-- The Audit log screen shows, per entry, who acted in which role, from which
-- address and client, whether the attempt succeeded, whether it was a
-- sensitive change, and the state before and after. None of that was stored.
--
-- The chain must keep verifying for every row written before this migration.
-- So the new columns are covered by the hash only for rows that say so:
-- hash_version 1 (the default every existing row takes) hashes exactly the
-- fields it always did; hash_version 2 hashes those fields and then the new
-- ones. Rewriting a version-2 row as version 1 to strip its enrichment changes
-- the hash it must match, so the downgrade is itself detected.
--
-- before_state / after_state are text holding canonical JSON for the same
-- reason detail is: the exact hashed bytes survive the round trip.

alter table audit_log
    add column if not exists hash_version smallint not null default 1,
    add column if not exists actor_role   text,
    add column if not exists ip           text,
    add column if not exists user_agent   text,
    add column if not exists result       text,
    add column if not exists sensitive    boolean,
    add column if not exists before_state text,
    add column if not exists after_state  text;

-- The CHECKs are NOT VALID: a plain ADD CONSTRAINT scans all of audit_log
-- under ACCESS EXCLUSIVE, once per constraint, and audit rows are written
-- inside many request transactions, so every audited action would stall for
-- the deploy. NOT VALID still enforces each CHECK on every new row, and every
-- existing row passes (hash_version takes its default 1, the rest are null).
-- 0224 validates them later under a lock that lets reads and writes go on.
do $$
begin
    if not exists (select 1 from pg_constraint where conname = 'audit_log_hash_version_check') then
        alter table audit_log add constraint audit_log_hash_version_check
            check (hash_version in (1, 2)) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'audit_log_result_check') then
        alter table audit_log add constraint audit_log_result_check
            check (result is null or result in ('success', 'denied', 'failed')) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'audit_log_before_is_json') then
        alter table audit_log add constraint audit_log_before_is_json
            check (before_state is null or before_state::jsonb is not null) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'audit_log_after_is_json') then
        alter table audit_log add constraint audit_log_after_is_json
            check (after_state is null or after_state::jsonb is not null) not valid;
    end if;
end$$;

-- Every run of "Verify chain", by a person or by the nightly check. The
-- console's "chain checked at …" stat reads the newest row. Nothing here is
-- covered by the chain: it is a record about the chain, kept beside it.
create table if not exists audit_verifications (
    id           uuid primary key,
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    verified_at  timestamptz not null default now(),
    verified     boolean     not null,
    rows_checked bigint      not null default 0,
    head_seq     bigint      not null default 0,
    head_hash    bytea,
    detail       text        not null default ''
        constraint audit_verifications_detail_check check (length(detail) <= 2000),
    -- Empty for the nightly check, which has no person behind it.
    verified_by  text        not null default ''
);

create index if not exists audit_verifications_tenant_idx
    on audit_verifications (tenant_id, verified_at desc);

alter table audit_verifications enable row level security;
alter table audit_verifications force row level security;

drop policy if exists tenant_isolation on audit_verifications;
create policy tenant_isolation on audit_verifications
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- Append-only, like the log it describes.
grant select, insert on audit_verifications to dlp_app, dlp_system;
