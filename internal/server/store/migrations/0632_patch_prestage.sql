-- 0632: pre-download before approval.
--
-- While a patch deployment waits for approval, each device its requested
-- scope covers may download the payload (vendor-first, as always: the server
-- does not host it) and keep it in its own staging store, so the install can
-- start as soon as the deployment is approved. The device is sent a signed
-- prestage ticket for that: download and hash-check only, never install.
-- This table is the server's record of those provisional targets and how far
-- each download has come ("downloaded -- waiting for approval").
--
-- state: pending (provisional target; ticket_id set once one was sent),
-- downloading, downloaded, failed (as the device reports them), converted
-- (the deployment was approved with this device in scope: its ordinary target
-- takes over), discarded (rejected, cancelled, superseded or out of the
-- approved scope; the device was told to delete the payload).

create table patch_prestage (
    tenant_id        uuid not null references tenants (id) on delete cascade,
    deployment_id    text not null,
    endpoint_id      text not null,
    package_id       text not null,
    state            text not null default 'pending'
        constraint patch_prestage_state_check check (state in
            ('pending', 'downloading', 'downloaded', 'failed', 'converted', 'discarded')),
    detail           text not null default '',
    bytes_done       bigint not null default 0,
    bytes_total      bigint not null default 0,
    ticket_id        text not null default '',
    ticket_not_after text not null default '',
    grants_issued    integer not null default 0,
    created_at       text not null,
    updated_at       text not null,

    primary key (tenant_id, deployment_id, endpoint_id),
    foreign key (tenant_id, deployment_id)
        references patch_deployments (tenant_id, deployment_id) on delete cascade
);

create index patch_prestage_endpoint on patch_prestage (tenant_id, endpoint_id);

alter table patch_prestage enable row level security;
alter table patch_prestage force row level security;

create policy tenant_isolation on patch_prestage
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_prestage to dlp_app, dlp_system;

-- Per deployment: download before approval (on unless the creator turned it
-- off). Per tenant: the default a new deployment takes.
alter table patch_deployments add column pre_download boolean not null default true;
alter table patch_settings add column pre_download boolean not null default true;
