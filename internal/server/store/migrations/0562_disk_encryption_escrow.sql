-- Disk encryption (PRD 41): per-volume status, recovery key escrow, the
-- workspace's "require encryption" policy, and remediation requests.

-- What the device last reported about each volume: BitLocker protection and
-- protector ids, FileVault, LUKS header version and key slots. No secret is
-- ever stored here.
create table device_encryption_status (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    platform    text not null default '',
    encrypted   text not null default 'unknown' check (encrypted in ('on', 'off', 'partial', 'unknown')),
    volumes     jsonb not null default '[]',
    reported_at timestamptz not null default now(),
    primary key (tenant_id, device_id)
);

alter table device_encryption_status enable row level security;
alter table device_encryption_status force row level security;
create policy tenant_isolation on device_encryption_status
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on device_encryption_status to dlp_app, dlp_system;

-- An escrowed recovery secret. sealed_secret is the secret sealed under the
-- deployment's key encryption key; it is opened only for a holder of
-- encryption.recovery_key.read who gives a reason, and every opening is
-- audited. A newer key for the same protector supersedes the older one.
create table encryption_escrow (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    device_id     uuid not null,
    kind          text not null check (kind in ('bitlocker', 'filevault')),
    volume        text not null default '',
    protector_id  text not null default '',
    sealed_secret bytea not null,
    escrowed_at   timestamptz not null default now(),
    superseded_at timestamptz,
    last_read_at  timestamptz,
    last_read_by  text not null default ''
);

create index encryption_escrow_device_idx on encryption_escrow (tenant_id, device_id, escrowed_at desc);

alter table encryption_escrow enable row level security;
alter table encryption_escrow force row level security;
create policy tenant_isolation on encryption_escrow
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on encryption_escrow to dlp_app, dlp_system;

-- A request sent to a device: read and escrow its keys, or (Windows only)
-- turn BitLocker on. 'enable' waits in awaiting_approval for an
-- administrator other than the requester; once approved it is sent in two
-- steps: 'enable_prepare' adds a recovery password and escrows it, and only
-- after that escrow is stored is 'enable_start' sent, which turns
-- encryption on with the TPM. sealed_key is the private half of the
-- one-request key the device seals its answer to.
create table encryption_requests (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    device_id    uuid not null,
    kind         text not null check (kind in ('escrow', 'enable')),
    step         text not null default '' check (step in ('', 'escrow', 'enable_prepare', 'enable_start')),
    state        text not null default 'sent'
        check (state in ('awaiting_approval', 'sent', 'done', 'failed', 'rejected')),
    command_id   uuid,
    sealed_key   bytea,
    protector_id text not null default '',
    reason       text not null default '',
    requested_by text not null,
    approved_by  text not null default '',
    error        text not null default '',
    created_at   timestamptz not null default now(),
    completed_at timestamptz
);

create index encryption_requests_cmd_idx on encryption_requests (tenant_id, command_id);

alter table encryption_requests enable row level security;
alter table encryption_requests force row level security;
create policy tenant_isolation on encryption_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on encryption_requests to dlp_app, dlp_system;

-- The workspace's encryption policy. require: an unencrypted device is a
-- compliance gap. remediate_windows: an administrator may approve turning
-- BitLocker on for a Windows device that has the gap.
create table encryption_policy (
    tenant_id         uuid primary key references tenants (id) on delete cascade,
    require_encryption boolean not null default false,
    remediate_windows boolean not null default false,
    updated_by        text not null default '',
    updated_at        timestamptz not null default now()
);

alter table encryption_policy enable row level security;
alter table encryption_policy force row level security;
create policy tenant_isolation on encryption_policy
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on encryption_policy to dlp_app, dlp_system;
