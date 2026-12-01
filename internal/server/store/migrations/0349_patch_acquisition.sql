-- Migration 0349: patch acquisition requests and transfer receipts.
--
-- Acquisition requests are the console's export of what the fleet is missing:
-- winget package ids and Windows KBs, written by an operator and carried on
-- removable media to the connected acquisition zone. Transfer receipts record
-- what the acquisition host sent and whether the server received it.

-- 1. Acquisition requests -----------------------------------------------

create table patch_acquisition_requests (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    request_id      text not null,
    created_at      text not null default '',
    created_by      text not null default '',
    intel_generated_at text not null default '',
    apps            jsonb not null default '[]',
    kbs             jsonb not null default '[]',
    state           text not null default 'pending'
        check (state in ('pending','approved','fulfilled','cancelled')),
    approved_by     text not null default '',
    approved_at     text not null default '',
    fulfilled_at    text not null default '',
    cancel_reason   text not null default '',
    updated_at      timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, request_id)
);

alter table patch_acquisition_requests enable row level security;
alter table patch_acquisition_requests force row level security;

create policy tenant_isolation on patch_acquisition_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_acquisition_requests to dlp_app, dlp_system;

create index patch_acquisition_requests_tenant_state_idx
    on patch_acquisition_requests (tenant_id, state);

-- 2. Transfer receipts --------------------------------------------------

create table patch_transfer_receipts (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    file_name       text not null default '',
    file_sha256     text not null default '',
    size            bigint not null default 0,
    adapter         text not null default '',
    sent_at         text not null default '',
    received_at     text not null default '',
    key_id          text not null default '',
    signature_ok    boolean not null default false,
    bundle_id       text not null default '',

    unique (tenant_id, id)
);

alter table patch_transfer_receipts enable row level security;
alter table patch_transfer_receipts force row level security;

create policy tenant_isolation on patch_transfer_receipts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_transfer_receipts to dlp_app, dlp_system;

create index patch_transfer_receipts_tenant_sha_idx
    on patch_transfer_receipts (tenant_id, file_sha256);
