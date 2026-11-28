-- Software catalogue policy (gaps-p7, GB5): the apps an administrator has
-- approved or blocked, by name and publisher, with a category, a risk and a
-- note. Blocking reports; it removes nothing (nothing is uninstalled unless
-- someone runs a script). An app with no row is neither: "not reviewed".

create table if not exists software_policy (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    name       text not null constraint software_policy_name_len check (length(btrim(name)) between 1 and 256),
    publisher  text not null default '' constraint software_policy_publisher_len check (length(publisher) <= 256),
    status     text not null constraint software_policy_status_check check (status in ('approved', 'blocked')),
    category   text not null default '' constraint software_policy_category_len check (length(category) <= 64),
    risk       text not null default '' constraint software_policy_risk_check check (risk in ('', 'low', 'medium', 'high')),
    note       text not null default '' constraint software_policy_note_len check (length(note) <= 500),
    updated_by uuid,
    updated_by_email text not null default '',
    updated_at timestamptz not null default now(),

    unique (tenant_id, id)
);
create unique index if not exists software_policy_app_idx
    on software_policy (tenant_id, lower(name), lower(publisher));

alter table software_policy enable row level security;
alter table software_policy force row level security;
drop policy if exists tenant_isolation on software_policy;
create policy tenant_isolation on software_policy
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on software_policy to dlp_app, dlp_system;
