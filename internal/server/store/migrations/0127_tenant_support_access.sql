-- Vendor support access becomes the workspace owner's to grant.
--
-- # The gap this closes
--
-- A platform operator could enter any workspace: the "Dataspace support"
-- administrator was created, enabled, on the first entry, and the only way
-- an owner could refuse was to disable that user after it already existed
-- -- after support had already been in. Entry is now refused unless an
-- owner has granted time-boxed access (one row per workspace, below), and a
-- support session stops working the moment the grant expires or is revoked
-- (store.LookupSession reads the grant on every request).
--
-- # Shape
--
-- One row per workspace, the current grant. granted_at/expires_at are both
-- set or both null; a grant lasts at most three days. revoked_at ends it
-- early. Who granted and revoked, and why, is also on the audit chain; the
-- row is what the console card and the entry check read.
--
-- # The upgrade
--
-- Nothing is grandfathered. Every existing workspace gets a row with no
-- grant, so entry is refused until its owner grants access, and with
-- notice_pending set, so the owner is told support access is now off until
-- they grant it. Every live session of an existing support user ends here.
-- The workspace's audit chain is hashed in Go, so this file cannot write the
-- row that tells its owners; it marks the workspaces that had a support user
-- (upgrade_audit_pending) and the server writes one audit row for each at
-- start-up (store.AuditSupportAccessUpgrade), clearing the mark in the same
-- transaction.

create table tenant_support_access (
    tenant_id   uuid primary key references tenants (id) on delete cascade,
    granted_at  timestamptz,
    granted_by  uuid,
    expires_at  timestamptz,
    reason      text not null default ''
        constraint tenant_support_access_reason_check check (length(reason) <= 500),
    revoked_at  timestamptz,
    revoked_by  uuid,
    -- The owner has not yet seen (or dismissed) "support access is now off
    -- until you grant it". Cleared by a grant or a dismissal.
    notice_pending        boolean not null default false,
    -- The upgrade's audit row is still to be written (see above).
    upgrade_audit_pending boolean not null default false,
    upgrade_sessions_ended integer not null default 0,

    constraint tenant_support_access_window check (
        (granted_at is null) = (expires_at is null)
        and (expires_at is null
             or (expires_at > granted_at and expires_at <= granted_at + interval '3 days'))),

    foreign key (tenant_id, granted_by) references users (tenant_id, id)
        on delete set null (granted_by),
    foreign key (tenant_id, revoked_by) references users (tenant_id, id)
        on delete set null (revoked_by)
);

-- The upgrade, before this table's own row security is switched on.
-- tenants, users and sessions are under FORCE ROW LEVEL SECURITY and
-- migrations bind no tenant, so a plain read of them here would see nothing
-- (0021_triage_backfill_redo.sql explains); their row security is off only
-- inside this transaction.
alter table tenants disable row level security;
alter table users disable row level security;
alter table sessions disable row level security;

with ended as (
    update sessions s set revoked_at = now()
    from users u
    where u.tenant_id = s.tenant_id and u.id = s.user_id
      and u.email = 'platform-support@dataspace.invalid'
      and s.revoked_at is null and s.expires_at > now()
    returning s.tenant_id
)
insert into tenant_support_access (tenant_id, notice_pending, upgrade_audit_pending, upgrade_sessions_ended)
select t.id, true,
       exists (select 1 from users u
               where u.tenant_id = t.id and u.email = 'platform-support@dataspace.invalid'),
       (select count(*) from ended e where e.tenant_id = t.id)
from tenants t
on conflict (tenant_id) do nothing;

alter table tenants enable row level security;
alter table users enable row level security;
alter table sessions enable row level security;

create index tenant_support_access_audit_pending_idx on tenant_support_access (tenant_id)
    where upgrade_audit_pending;

alter table tenant_support_access enable row level security;
alter table tenant_support_access force row level security;

create policy tenant_isolation on tenant_support_access
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_support_access to dlp_app, dlp_system;
