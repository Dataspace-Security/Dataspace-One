-- Billing and plan: what a workspace pays for, how much of it is in use, and
-- every invoice so far.
--
-- There is no payment processor behind any of this yet. What exists is the
-- ledger -- the plan a tenant is on, the seats it bought, the invoices it was
-- issued -- and a provider interface (internal/server/billing/provider.go)
-- whose only implementation is "manual": it records an invoice as open and
-- charges nothing. A card gateway, when one is contracted, slots in behind
-- that interface without changing a row here. The schema is written so that
-- the honest state of the world today ("you owe this; finance will collect
-- it") is representable, not so that a card number can be stored -- only the
-- last four digits and an expiry ever will be, and nothing writes them yet.

-- The plan columns live on tenants rather than in a subscriptions table:
-- there is exactly one plan per workspace, every page that shows the
-- workspace chip wants it, and a join for one text column on every request
-- is the wrong trade. Shared with the workspaces work, which adds the same
-- five columns with the same specs, so both migrations apply in any order.
alter table tenants add column if not exists region text not null default 'ap-south-1';
alter table tenants add column if not exists plan text not null default 'trial';
alter table tenants add column if not exists trial_ends_at timestamptz;
alter table tenants add column if not exists seat_limit integer not null default 25;
alter table tenants add column if not exists billing_cycle text not null default 'monthly';

-- A downgrade never applies now: features above the lower plan's limits go
-- read-only at the end of the paid period, nothing is deleted, and until
-- then the tenant can change its mind. pending_plan is that decision, and
-- period_ends_at is when the maintenance tick in internal/server/billing
-- acts on it. cancel_at_period_end is the same shape for the most final
-- version of a downgrade; "keep" simply clears it.
alter table tenants add column if not exists pending_plan text;
alter table tenants add column if not exists period_ends_at timestamptz;
alter table tenants add column if not exists cancel_at_period_end boolean not null default false;

-- Invoices are the ledger. Amounts are in paise, as a bigint, for the same
-- reason every money column anywhere should be an integer in the smallest
-- unit: Rs 1,38,000.00 has no floating-point representation worth trusting,
-- and a yearly Team invoice for a few hundred seats is already well past
-- what an int4 of paise can hold.
--
-- number is the human identifier printed on the document and quoted in a
-- finance email -- INV-2026-0912 -- and is unique per tenant, not globally:
-- two workspaces may each have an INV-2026-0001, and neither should learn
-- how many invoices the other has from a gap in its own sequence.
--
-- pdf_url is nullable and, today, always null: nothing generates the
-- document. The console says so rather than offering a link that 404s.
create table invoices (
    id           uuid primary key,
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    number       text        not null,
    period_start timestamptz not null,
    period_end   timestamptz not null,
    seats        integer     not null,
    amount_paise bigint      not null,
    currency     text        not null default 'INR',
    status       text        not null
        constraint invoices_status_check check (status in ('paid', 'open', 'refunded', 'trial')),
    pdf_url      text,
    created_at   timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, number),
    constraint invoices_period_check check (period_end > period_start),
    constraint invoices_seats_check check (seats >= 0),
    constraint invoices_amount_check check (amount_paise >= 0)
);
create index invoices_tenant_idx on invoices (tenant_id, created_at desc);

alter table invoices enable row level security;
alter table invoices force row level security;

create policy tenant_isolation on invoices
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on invoices to dlp_app, dlp_system;

-- What prints on the invoice, and how the tenant pays. One row per tenant,
-- keyed on tenant_id, because there is nothing to list: a workspace has one
-- legal name, one GSTIN, one address invoices go to.
--
-- payment_method_kind is 'none' until something sets it. 'invoice' (NEFT,
-- net 30) is a choice a tenant can make today, because it needs no gateway:
-- finance collects against the open invoice. 'card' cannot be chosen until a
-- provider exists to tokenise one -- the API refuses it, and card_last4 and
-- card_expiry are here only so the row does not need altering when it can.
create table billing_details (
    tenant_id           uuid primary key references tenants (id) on delete cascade,
    legal_name          text not null default '',
    gstin               text not null default '',
    invoice_email       text not null default '',
    po_number           text not null default '',
    payment_method_kind text not null default 'none'
        constraint billing_details_method_check check (payment_method_kind in ('card', 'invoice', 'none')),
    card_last4          text,
    card_expiry         text,
    updated_at          timestamptz not null default now()
);

alter table billing_details enable row level security;
alter table billing_details force row level security;

create policy tenant_isolation on billing_details
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on billing_details to dlp_app, dlp_system;

-- Every move between plans, whoever made it and why. The audit log records
-- the request; this records the effect, including the ones the maintenance
-- tick makes on its own at period end, which have no request to audit.
-- actor is the email of the owner who asked, or 'system' for the tick.
create table plan_changes (
    id           uuid        primary key,
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    from_plan    text        not null,
    to_plan      text        not null,
    effective_at timestamptz not null,
    actor        text        not null default 'system',
    reason       text        not null default '',

    unique (tenant_id, id)
);
create index plan_changes_tenant_idx on plan_changes (tenant_id, effective_at desc);

alter table plan_changes enable row level security;
alter table plan_changes force row level security;

create policy tenant_isolation on plan_changes
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on plan_changes to dlp_app, dlp_system;
