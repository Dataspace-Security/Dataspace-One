-- Commercial operations (Stage 6): the metered invoice line and the dunning
-- state the payment provider seam reports.
--
-- 0054_billing built the ledger and said plainly what it lacked: a provider
-- that collects and a line-item view of what a period cost. This adds the
-- data side of the Stage-6 work. The provider interface (
-- internal/server/billing/provider.go) and its dry-run implementation
-- (internal/server/billing/providers) are code, not schema; what lives here
-- is what they write.
--
-- 1. invoice_lines: the per-endpoint metering that a metered invoice is
-- built from. One row per (invoice, product, feature): how many distinct
-- endpoints had the paid feature on during the period, the per-endpoint
-- price, and the line total. The invoice row keeps the sum; the lines are
-- the detail a tenant or an auditor reads when they ask "why that
-- number". Tenant-scoped like invoices itself: a tenant must not be able
-- to read another tenant's prices, and forced RLS is the gate, not the
-- application's goodwill.
--
-- 2. dunning_state on tenants: the state a failed charge leaves the
-- account in -- past_due, grace or service_stopped -- recorded when the
-- provider's webhook says so. The state is a pure function of the invoice
-- data (internal/server/billing/dunning.go), so the column is the
-- RECORD of what the platform acted on, and the pure machine is what the
-- console computes on demand; the two are only ever in disagreement when
-- a provider event is in flight, and the column carries the timestamp
-- that says so. The check constraint keeps the vocabulary closed, the
-- same way tenants.plan and invoices.status already are. No new table:
-- one state per tenant, and tenants already owns the dunning clock
-- (payment_failed_at, dunning_step -- 0056_account_state), so the state
-- sits beside the clock it describes.
--
-- 3. invoices.reference: the provider's own reference for a charge
-- (Stripe's charge id, PayPal's invoice id, the dry-run's sequence
-- number). A webhook names the invoice by it; without the column the
-- callback could only guess "which open invoice do you mean".

create table invoice_lines (
    id           uuid        primary key,
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    invoice_id   uuid        not null references invoices (id) on delete cascade,
    product      text        not null
        constraint invoice_lines_product_check check (product in ('dlp', 'patcher')),
    feature      text        not null,
    endpoints    integer     not null
        constraint invoice_lines_endpoints_check check (endpoints >= 0),
    unit_paise   bigint      not null
        constraint invoice_lines_unit_check check (unit_paise >= 0),
    amount_paise bigint      not null
        constraint invoice_lines_amount_check check (amount_paise >= 0),
    created_at   timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, invoice_id, product, feature)
);
create index invoice_lines_invoice_idx on invoice_lines (tenant_id, invoice_id);
create index invoice_lines_tenant_idx on invoice_lines (tenant_id, created_at desc);

alter table invoice_lines enable row level security;
alter table invoice_lines force row level security;

create policy tenant_isolation on invoice_lines
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on invoice_lines to dlp_app, dlp_system;

alter table tenants
    add column if not exists dunning_state text not null default 'current'
        check (dunning_state in ('current', 'past_due', 'grace', 'service_stopped')),
    add column if not exists dunning_state_at timestamptz;

alter table invoices add column if not exists reference text not null default '';
