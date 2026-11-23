-- Employee-facing privacy: "Report as false positive", coaching notes, and
-- pseudonyms until a case is opened.
--
-- DSS ONE records policy events, not people. Everything here is about an
-- event or a tenant setting; nothing records who read what.
--
-- 1. false_positive_reports. The person stopped or warned by a policy says,
--    with one click and an optional comment, that it got it wrong. The
--    report is keyed by the event it is about (the agent's own event id),
--    not by the person: the event already names whoever it names. It may
--    arrive before the event itself is ingested, so it is linked by
--    (tenant, device, event_id) when read rather than by a foreign key --
--    events is partitioned and its rows can be retired before a report is.
--    policy_id is copied from the device's decision so a report counts
--    towards tuning that policy even before its event arrives.
--
-- 2. tenant_privacy_settings. Two switches and a key, absent until an owner
--    or administrator changes something; no row means coaching on and
--    pseudonyms off.
--
--    pseudonym_key is a random 32-byte HMAC key sealed with the deployment's
--    key-encryption key (pki.Sealer: the local AES key or the customer's own
--    KMS). It is created the first time pseudonyms are switched on and never
--    rotated: rotating it would change every pseudonym an analyst has
--    already written down.
--
-- 3. coaching_overrides. The tenant's own wording for a coaching note, per
--    language; an empty language keeps the shipped text. Compiled into the
--    signed bundle with the coaching switch (policy.Bundle.Coaching).
--
-- 4. incidents.identity_revealed_*. With pseudonyms on, a case's real user
--    name is shown once an analyst opens or assigns it, and that moment is
--    recorded here and in the audit log as a reveal.

create table false_positive_reports (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    event_id    text not null
        constraint false_positive_reports_event_id_len check (length(event_id) between 1 and 64),
    policy_id   uuid,
    -- The person's own words about their own work. Shown to analysts on the
    -- event; never sent to webhooks, the SIEM or a notification.
    comment     text
        constraint false_positive_reports_comment_len check (comment is null or length(comment) <= 500),
    reported_at timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, device_id, event_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

create index false_positive_reports_policy_idx
    on false_positive_reports (tenant_id, policy_id, reported_at desc);

alter table false_positive_reports enable row level security;
alter table false_positive_reports force row level security;

create policy tenant_isolation on false_positive_reports
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on false_positive_reports to dlp_app, dlp_system;

create table tenant_privacy_settings (
    tenant_id          uuid primary key references tenants (id) on delete cascade,
    coaching_enabled   boolean not null default true,
    pseudonymise_users boolean not null default false,
    pseudonym_key      bytea,
    updated_by         uuid,
    updated_at         timestamptz not null default now()
);

alter table tenant_privacy_settings enable row level security;
alter table tenant_privacy_settings force row level security;

create policy tenant_isolation on tenant_privacy_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_privacy_settings to dlp_app, dlp_system;

create table coaching_overrides (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    topic      text not null
        constraint coaching_overrides_topic_chk check (topic ~ '^[a-z][a-z0-9-]{1,40}$'),
    text_en    text not null default ''
        constraint coaching_overrides_en_len check (length(text_en) <= 600),
    text_hi    text not null default ''
        constraint coaching_overrides_hi_len check (length(text_hi) <= 600),
    updated_by uuid,
    updated_at timestamptz not null default now(),

    primary key (tenant_id, topic)
);

alter table coaching_overrides enable row level security;
alter table coaching_overrides force row level security;

create policy tenant_isolation on coaching_overrides
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on coaching_overrides to dlp_app, dlp_system;

alter table incidents
    add column identity_revealed_at timestamptz,
    add column identity_revealed_by uuid;
