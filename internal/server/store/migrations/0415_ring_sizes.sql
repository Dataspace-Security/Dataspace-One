-- Percentage rollout: a tenant sets how much of its fleet each derived ring
-- holds, as cumulative percentages (canary < early < broad < 100; general is
-- the rest). Without a row the defaults stand: 1, 10, 50. A device's place is
-- still a stable hash of its id (store.RingPosition), so changing the sizes
-- moves only the devices whose boundary moved, and pinned devices never.
create table tenant_ring_sizes (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    canary_pct numeric(5, 2) not null,
    early_pct numeric(5, 2) not null,
    broad_pct numeric(5, 2) not null,
    updated_at timestamptz not null,
    updated_by text not null default '',
    check (canary_pct >= 0.1 and canary_pct < early_pct and early_pct < broad_pct and broad_pct < 100)
);

alter table tenant_ring_sizes enable row level security;
alter table tenant_ring_sizes force row level security;
create policy tenant_isolation on tenant_ring_sizes
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_ring_sizes to dlp_app, dlp_system;
