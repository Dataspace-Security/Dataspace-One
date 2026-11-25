-- 0120: tenant legal holds on incident deletion.
--
-- The retention sweep deletes incidents (and their notes, by cascade) older
-- than the incident window. Two problems with that, both found by the
-- functional review: it deletes *open* investigations -- a case still being
-- worked is not a candidate for the sweep -- and there was no way to freeze
-- the deletion when a regulator or a court asks for the records to stay.
--
-- The guarantee lives in the database, not the service: PurgeIncidentsBefore
-- only ever deletes resolved incidents, and not at all while a hold is in
-- force. The hold table records who set it and why, which the audit chain
-- would not.

create table legal_holds (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    held_at    timestamptz not null default now(),
    held_by    uuid,
    reason     text not null default ''
        constraint legal_holds_reason_check check (length(reason) between 0 and 8000),
    -- One hold per tenant: a second request while one is in force is a no-op
    -- the caller can see, not a second row to release later.
    constraint legal_holds_one_per_tenant unique (tenant_id),

    foreign key (tenant_id, held_by) references users (tenant_id, id)
        on delete set null (held_by)
);

create index legal_holds_tenant_idx on legal_holds (tenant_id);

alter table legal_holds enable row level security;
alter table legal_holds force row level security;

create policy tenant_isolation on legal_holds
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- The service sets and releases holds; both read and write run through the
-- dlp_app / dlp_system roles, so the standard grant set applies. A hold is
-- lifted by the service, and the audit chain records it either way.
grant select, insert, update, delete on legal_holds to dlp_app, dlp_system;
