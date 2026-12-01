create table server_settings (
    tenant_id uuid not null references tenants(id) on delete cascade primary key,
    -- Server identity
    instance_name text not null default '',
    console_name text not null default '',
    -- Keys info
    signing_key_label text not null default '',
    ca_key_label text not null default '',
    -- Storage
    object_store_backend text not null default '',
    object_store_bucket text not null default '',
    -- Intake
    intake_mode text not null default 'api',
    intake_batch_max int not null default 1000,
    -- Settings
    hsts_enabled boolean not null default false,
    hsts_max_age int not null default 31536000,
    mfa_required text not null default 'all',
    egress_lock_enabled boolean not null default false,
    backup_retention int not null default 14,
    updated_at timestamptz not null default now()
);
