-- Two additions for Phase 5's channels.
--
-- 1. mail_addin_tokens. The DSS ONE Outlook add-in checks a message as it is
--    sent by posting it to POST /api/v1/mail/check. It authenticates with a
--    per-tenant add-in token an administrator issues in the console: scoped
--    to that one endpoint and nothing else, stored only as a hash, and
--    rotatable (issuing a new one revokes the old). At most one is live per
--    tenant.
--
--    The events the add-in's checks produce need a device: every event row
--    references one. The add-in is not an endpoint, so issuing the first
--    token creates one stand-in device for the tenant -- machine id
--    "dssone:outlook-addin", hostname "Outlook add-in" -- and retires it at
--    once. Retired, it counts towards no seat, raises no coverage gap, and
--    no agent can ever enrol as it (enrolment refuses a retired machine id);
--    its events still read in the console under that name.
--
-- 2. devices.health_ocr. Whether the agent found tesseract on the machine,
--    so scanned images and image-only PDFs are read (OCR): 'available',
--    'unavailable', or null when the agent does not report it -- every agent
--    before this one, which says nothing either way.

create table mail_addin_tokens (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    -- The stand-in device the add-in's events are recorded against.
    device_id    uuid not null,
    token_hash   bytea not null unique,
    -- The first characters of the token after its prefix, so an
    -- administrator can tell which token a deployed manifest carries.
    token_hint   text not null
        constraint mail_addin_tokens_hint_len check (length(token_hint) <= 16),
    created_by   uuid,
    created_at   timestamptz not null default now(),
    last_used_at timestamptz,
    revoked_at   timestamptz,
    revoked_by   uuid,

    unique (tenant_id, id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    -- The column lists keep tenant_id when a user is deleted; see
    -- 0018_composite_set_null.sql.
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by),
    foreign key (tenant_id, revoked_by) references users (tenant_id, id) on delete set null (revoked_by)
);
-- One live token per tenant: rotating revokes the old one in the same
-- transaction that inserts the new.
create unique index mail_addin_tokens_live_idx on mail_addin_tokens (tenant_id)
    where revoked_at is null;

alter table mail_addin_tokens enable row level security;
alter table mail_addin_tokens force row level security;
create policy tenant_isolation on mail_addin_tokens
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on mail_addin_tokens to dlp_app, dlp_system;
-- A token is a record of who could post to the add-in endpoint and when; the
-- app revokes one, it never deletes it.
revoke delete on mail_addin_tokens from dlp_app;

alter table devices
    add column health_ocr text
        constraint devices_health_ocr_chk check (health_ocr is null or health_ocr in ('available', 'unavailable'));
