-- Migration 0353: reviewer attestation on report packs (G-85).
--
-- A compliance officer's pack is a claim. An attestation is a named person
-- saying, after reading it: "I have reviewed this pack" (attested) or
-- "I have not assessed it" (not_assessed). Until someone records one, the
-- pack shows as not assessed -- the status is never presumed.
--
-- Attestations belong to the tenant that produced the pack and cascade with
-- it: a purged pack loses its attestations too.

create table report_pack_attestations (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    pack_id    uuid not null,
    reviewer   uuid not null,
    -- 'attested' or 'not_assessed'; anything else is rejected at insert.
    status     text not null
        check (status in ('attested', 'not_assessed')),
    note       text not null default ''
        check (char_length(note) <= 1000),
    recorded_at timestamptz not null default now(),

    -- A reviewer attests one pack at a time: re-attesting replaces the
    -- row, so a pack's history is "who said what, most recent wins".
    unique (tenant_id, pack_id, reviewer),
    foreign key (tenant_id, pack_id)
        references report_packs (tenant_id, id) on delete cascade
);

alter table report_pack_attestations enable row level security;
alter table report_pack_attestations force row level security;

create policy tenant_isolation on report_pack_attestations
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on report_pack_attestations to dlp_app, dlp_system;

create index report_pack_attestations_pack_idx
    on report_pack_attestations (tenant_id, pack_id);
