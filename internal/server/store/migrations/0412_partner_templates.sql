-- PRD 45: templates a partner publishes to its customers.
--
-- A template is named by its partner; each version is immutable once
-- published: a policies document (the dssone.policies/v1 format the policy
-- import reads) and the fields a customer may set for itself. A customer of
-- the partner (an active link, 0411) sees the templates, adopts a version,
-- and keeps its overrides across upgrades. Adoption writes the customer's own
-- policies through the ordinary import path; the adoption row records which
-- policies the template manages, so a later version updates exactly those.
create table partner_templates (
    id uuid primary key,
    partner_tenant_id uuid not null references tenants (id) on delete cascade,
    kind text not null default 'policies' check (kind in ('policies')),
    name text not null check (char_length(name) between 1 and 120),
    description text not null default '' check (char_length(description) <= 2000),
    created_at timestamptz not null,
    created_by text not null default '',
    archived_at timestamptz,
    unique (partner_tenant_id, name)
);

create table partner_template_versions (
    template_id uuid not null references partner_templates (id) on delete cascade,
    partner_tenant_id uuid not null references tenants (id) on delete cascade,
    version integer not null check (version > 0),
    document jsonb not null,
    overridable text[] not null default '{}',
    notes text not null default '' check (char_length(notes) <= 2000),
    published_at timestamptz not null,
    published_by text not null default '',
    primary key (template_id, version)
);

create table customer_template_adoptions (
    customer_tenant_id uuid not null references tenants (id) on delete cascade,
    template_id uuid not null references partner_templates (id) on delete cascade,
    version integer not null,
    overrides jsonb not null default '{}',
    policy_names text[] not null default '{}',
    adopted_at timestamptz not null,
    adopted_by text not null default '',
    primary key (customer_tenant_id, template_id)
);

alter table partner_templates enable row level security;
alter table partner_templates force row level security;
create policy tenant_isolation on partner_templates
    using (partner_tenant_id = app_current_tenant())
    with check (partner_tenant_id = app_current_tenant());

alter table partner_template_versions enable row level security;
alter table partner_template_versions force row level security;
create policy tenant_isolation on partner_template_versions
    using (partner_tenant_id = app_current_tenant())
    with check (partner_tenant_id = app_current_tenant());

alter table customer_template_adoptions enable row level security;
alter table customer_template_adoptions force row level security;
create policy tenant_isolation on customer_template_adoptions
    using (customer_tenant_id = app_current_tenant())
    with check (customer_tenant_id = app_current_tenant());

grant select, insert, update, delete on partner_templates, partner_template_versions,
    customer_template_adoptions to dlp_app, dlp_system;
