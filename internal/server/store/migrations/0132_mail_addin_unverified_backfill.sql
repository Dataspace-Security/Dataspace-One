-- Mail add-in events recorded before 0129: the claimed mailbox comes off the
-- event's user.
--
-- # The gap this closes
--
-- Until 0129 the Outlook add-in's event recorded the mailbox the add-in
-- claimed as actor_user. Nothing verified that address: the add-in's token is
-- in every mailbox's manifest, so anyone on staff could post a check naming
-- anyone (internal/server/mailcheck). New add-in events record it as
-- unverified_mailbox and leave actor_user empty; the ones already stored
-- still name the claimed address as their user, and the incidents they
-- opened were opened against it.
--
-- # What this does
--
-- 1. Every event recorded against a tenant's add-in stand-in device (the
--    device whose machine_id is 'dssone:outlook-addin',
--    store.MailAddinMachineID) that still has a user: the user moves to
--    unverified_mailbox and actor_user is blanked. No agent can enrol as that
--    device -- it is created retired -- so every event on it came from the
--    add-in.
-- 2. Incidents are not re-pointed. Changing user_ref would quietly rewrite who
--    a case an analyst has already worked was about. Each incident that names
--    a user and was opened from such an event -- an event this moves points
--    at it, or it is on the stand-in device -- is flagged
--    attributed_unverified_mailbox, which the console shows as "Attributed
--    from an unverified mailbox". The device check catches an incident whose
--    events retention has already deleted.
-- 3. The counts per workspace go into mail_addin_backfill_audit. The audit
--    chain is hashed in Go, so this file cannot write the audit row; the
--    server writes one per marked workspace at start-up
--    (store.AuditMailAddinBackfill) and clears the mark in the same
--    transaction -- the pattern 0127 uses.
--
-- # RLS escape
--
-- events, incidents and devices are FORCE ROW LEVEL SECURITY and this runs as
-- dlp_migrate with no tenant bound, so every statement would otherwise match
-- nothing and still be recorded as applied. Disabled for this transaction
-- only and re-enabled before it ends; ALTER TABLE is transactional, so a
-- failure rolls the disable back with everything else (0021, 0124). Updates
-- go through the events parent, whose policy alone governs them (0076).
-- dlp_migrate owns events, so no grant is needed here; dlp_app's own write on
-- unverified_mailbox is 0129's narrow column grant, unchanged.
--
-- Re-running the update is a no-op: a moved event has no user left to move.

alter table incidents add column attributed_unverified_mailbox boolean not null default false;

create table mail_addin_backfill_audit (
    tenant_id         uuid primary key references tenants (id) on delete cascade,
    events_moved      integer not null default 0,
    incidents_flagged integer not null default 0,
    -- The start-up audit row is still to be written (see above).
    audit_pending     boolean not null default true
);

alter table events disable row level security;
alter table incidents disable row level security;
alter table devices disable row level security;

-- One statement: the incidents update reads the events this one moved from
-- its RETURNING, and the counts come from both.
with moved as (
    update events e
    set unverified_mailbox = coalesce(nullif(e.unverified_mailbox, ''), e.actor_user),
        actor_user = null
    from devices d
    where d.tenant_id = e.tenant_id and d.id = e.device_id
      and d.machine_id = 'dssone:outlook-addin'
      and coalesce(e.actor_user, '') <> ''
    returning e.tenant_id, e.incident_id
), flagged as (
    update incidents i
    set attributed_unverified_mailbox = true
    where not i.attributed_unverified_mailbox
      and coalesce(i.user_ref, '') <> ''
      and (exists (select 1 from moved m
                   where m.tenant_id = i.tenant_id and m.incident_id = i.id)
           or exists (select 1 from devices d
                      where d.tenant_id = i.tenant_id and d.id = i.device_id
                        and d.machine_id = 'dssone:outlook-addin'))
    returning i.tenant_id
)
insert into mail_addin_backfill_audit (tenant_id, events_moved, incidents_flagged)
select t.tenant_id,
       (select count(*) from moved m where m.tenant_id = t.tenant_id),
       (select count(*) from flagged f where f.tenant_id = t.tenant_id)
from (select tenant_id from moved union select tenant_id from flagged) t
on conflict (tenant_id) do nothing;

alter table events enable row level security;
alter table incidents enable row level security;
alter table devices enable row level security;

create index mail_addin_backfill_audit_pending_idx on mail_addin_backfill_audit (tenant_id)
    where audit_pending;

alter table mail_addin_backfill_audit enable row level security;
alter table mail_addin_backfill_audit force row level security;

create policy tenant_isolation on mail_addin_backfill_audit
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, update on mail_addin_backfill_audit to dlp_app, dlp_system;
