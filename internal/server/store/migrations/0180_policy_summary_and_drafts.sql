-- 0180: what the Policies list says about each policy, where it came from,
-- and discarding a draft (gaps GA20, GA22, GA25).
--
-- 1. policies.description: one plain line under the policy's name on the
--    list. Not part of the rule and not versioned: it never reaches a device
--    and changes nothing a policy matches. Bounded so the list stays a list.
--
-- 2. policies.template_id: the catalogue template a policy was created from
--    (internal/server/api/policy_templates.go ids), so the template gallery
--    can say "In use here" from a fact instead of a guess by name. Null for a
--    policy written from scratch, imported, or created before this column.
--    Text, not a foreign key: the catalogue lives in code, not in a table.
--
-- 3. policy_version_discards: the record that a draft was discarded.
--    policy_versions stays immutable (0001/0002 revoke UPDATE and DELETE from
--    dlp_app, and an incident cites the exact version it fired under), so a
--    discard does not delete the draft's versions. It points the policy back
--    at the version the live bundle carries and writes one row here per
--    version it stepped over, so the history can say "discarded" and the next
--    save allocates past them rather than reusing their numbers. Append-only
--    for the same reason the audit log is: it is history.

do $$
begin
    if not exists (
        select 1 from information_schema.columns
        where table_name = 'policies' and column_name = 'description') then
        alter table policies
            add column description text not null default ''
            constraint policies_description_length check (char_length(description) <= 300);
    end if;
end $$;

do $$
begin
    if not exists (
        select 1 from information_schema.columns
        where table_name = 'policies' and column_name = 'template_id') then
        alter table policies
            add column template_id text
            constraint policies_template_id_length check (char_length(template_id) between 1 and 100);
    end if;
end $$;

create index if not exists policies_template_idx on policies (tenant_id, template_id)
    where template_id is not null;

create table if not exists policy_version_discards (
    tenant_id     uuid        not null references tenants (id) on delete cascade,
    policy_id     uuid        not null,
    version       integer     not null,
    -- The version the policy was pointed back at: what the live bundle
    -- carries for it at the moment of the discard.
    reverted_to   integer     not null,
    discarded_by  uuid,
    discarded_at  timestamptz not null default now(),

    primary key (policy_id, version),
    foreign key (tenant_id, policy_id) references policies (tenant_id, id) on delete cascade,
    constraint policy_version_discards_order check (version > reverted_to)
);

create index if not exists policy_version_discards_tenant_idx on policy_version_discards (tenant_id);

alter table policy_version_discards enable row level security;
alter table policy_version_discards force row level security;

do $$
begin
    if not exists (
        select 1 from pg_policies
        where tablename = 'policy_version_discards' and policyname = 'tenant_isolation') then
        create policy tenant_isolation on policy_version_discards
            using (tenant_id = app_current_tenant())
            with check (tenant_id = app_current_tenant());
    end if;
end $$;

-- Append-only, like policy_versions: an application bug cannot un-discard a
-- draft or rewrite when it happened.
grant select, insert on policy_version_discards to dlp_app, dlp_system;

-- "Last changed" on the Policies list reads the newest policy change per
-- policy from the audit log, through audit_log_policy_target_idx. 0225 builds
-- that index CONCURRENTLY, outside a transaction: built here, inside this
-- migration's transaction, it would hold a SHARE lock on audit_log and block
-- every audit insert for the length of the build.
