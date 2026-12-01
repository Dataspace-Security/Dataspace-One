-- Migration 0355: audit export checkpoints (R3, G-90).
--
-- The WORM exporter (internal/server/auditexport) appends each tenant's audit
-- events to signed JSONL files meant for write-once storage. This table
-- records how far each tenant's export has reached, so a restarted server
-- resumes where it stopped, and a database restored from an older backup is
-- detected (the export directory is ahead of it) instead of silently
-- re-exporting.

create table audit_export_checkpoints (
    tenant_id  uuid primary key references tenants (id) on delete cascade,
    last_seq   bigint not null default 0
        constraint audit_export_checkpoints_seq_chk check (last_seq >= 0),
    -- The row_hash of last_seq: what the newest checkpoint signed.
    last_hash  text not null default '',
    -- The ed25519 key id (manifest.KeyID format) that signed the checkpoints.
    key_id     text not null default '',
    updated_at timestamptz not null default now()
);

alter table audit_export_checkpoints enable row level security;
alter table audit_export_checkpoints force row level security;
create policy tenant_isolation on audit_export_checkpoints
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- No delete: a tenant's checkpoint row goes with the tenant (cascade), and a
-- checkpoint that gets updated is the whole point of the table.
grant select, insert, update on audit_export_checkpoints to dlp_app, dlp_system;
