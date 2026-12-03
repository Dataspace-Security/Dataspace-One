-- One row per account notice that has been claimed. The account sweep
-- inserts the row and then sends. A second replica finds the row and
-- does not send again. A failed send is not retried: retrying on every
-- replica would deliver the same notice twice.

create table account_notices (
    tenant_id uuid not null references tenants (id) on delete cascade,
    kind text not null,
    claimed_at timestamptz not null,
    primary key (tenant_id, kind),
    constraint account_notices_kind check (kind in (
        'trial_7', 'trial_3', 'trial_1',
        'dunning_1', 'dunning_2', 'dunning_3', 'dunning_4', 'dunning_5'
    ))
);

alter table account_notices enable row level security;
alter table account_notices force row level security;

create policy tenant_isolation on account_notices
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on account_notices to dlp_app, dlp_system;
