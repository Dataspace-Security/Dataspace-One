-- Fix every composite foreign key declared `on delete set null`.
--
-- # The defect
--
-- All of this schema's cross-entity keys carry tenant_id, deliberately: a plain
-- single-column reference would let a row in tenant A point at a row in tenant B,
-- because referential integrity checks run with RLS bypassed. See the header of
-- 0001_core.sql.
--
-- `on delete set null` on a multi-column key nulls *every* column of the key, and
-- tenant_id is `not null` on all of them. So the parent delete does not orphan
-- the reference as intended -- it fails:
--
--   delete from users where id = ...
--   ERROR: null value in column "tenant_id" of relation "siem_destinations"
--          violates not-null constraint
--   CONTEXT: SQL statement "UPDATE ONLY siem_destinations
--            SET tenant_id = NULL, created_by = NULL WHERE ..."
--
-- The intent was always to null the reference and keep the row. incident_notes
-- says so in as many words -- "Denormalised so a note still says who wrote it
-- after the account is deleted. The foreign key goes to null; the name in the
-- record does not" -- and it could not have happened once.
--
-- # What it actually broke
--
-- Nothing noticed, because deleting a parent row is rare and the tests that
-- delete users delete them before anything references them. The reachable cases:
--
--   * DELETE /api/v1/policies/{id} fails with a 500 as soon as any incident has
--     cited that policy -- which is every policy that has ever fired.
--   * Deleting a user fails if they ever resolved an incident, wrote a note,
--     uploaded a dataset, configured a SIEM destination or took a snapshot.
--     That is the DPDP erasure path for our own operators.
--   * Deleting a device group fails if any device or token is in it.
--   * Deleting an incident fails if any of its events survive -- which is what
--     the retention sweep in 0017 does on every pass, and how this was found.
--
-- PostgreSQL 15 added the column list that says which columns to null. Deploy
-- and CI are both on 16.
--
-- # Why re-declaring rather than altering
--
-- There is no ALTER for a constraint's action, so each one is dropped and
-- recreated. Recreating validates the existing rows, which for these keys is a
-- scan of the referencing table -- acceptable here, and the alternative (NOT
-- VALID plus a later VALIDATE) would leave the fix half-applied for anyone who
-- skipped the second step.

alter table devices
    drop constraint devices_tenant_id_device_group_id_fkey,
    add constraint devices_tenant_id_device_group_id_fkey
        foreign key (tenant_id, device_group_id) references device_groups (tenant_id, id)
        on delete set null (device_group_id);

alter table enrollment_tokens
    drop constraint enrollment_tokens_tenant_id_device_group_id_fkey,
    add constraint enrollment_tokens_tenant_id_device_group_id_fkey
        foreign key (tenant_id, device_group_id) references device_groups (tenant_id, id)
        on delete set null (device_group_id);

alter table events
    drop constraint events_tenant_id_incident_id_fkey,
    add constraint events_tenant_id_incident_id_fkey
        foreign key (tenant_id, incident_id) references incidents (tenant_id, id)
        on delete set null (incident_id);

alter table incident_notes
    drop constraint incident_notes_tenant_id_author_id_fkey,
    add constraint incident_notes_tenant_id_author_id_fkey
        foreign key (tenant_id, author_id) references users (tenant_id, id)
        on delete set null (author_id);

alter table incidents
    drop constraint incidents_tenant_id_device_id_fkey,
    add constraint incidents_tenant_id_device_id_fkey
        foreign key (tenant_id, device_id) references devices (tenant_id, id)
        on delete set null (device_id);

alter table incidents
    drop constraint incidents_tenant_id_policy_id_fkey,
    add constraint incidents_tenant_id_policy_id_fkey
        foreign key (tenant_id, policy_id) references policies (tenant_id, id)
        on delete set null (policy_id);

alter table incidents
    drop constraint incidents_resolved_by_fkey,
    add constraint incidents_resolved_by_fkey
        foreign key (tenant_id, resolved_by) references users (tenant_id, id)
        on delete set null (resolved_by);

-- assigned_to carried two identical constraints: one inline in 0001_core.sql and
-- one added by name in 0009_triage.sql, which did not notice the first. Both
-- fired on every delete. The unnamed one goes; the named one is corrected.
alter table incidents
    drop constraint incidents_tenant_id_assigned_to_fkey;

alter table incidents
    drop constraint incidents_assigned_to_fkey,
    add constraint incidents_assigned_to_fkey
        foreign key (tenant_id, assigned_to) references users (tenant_id, id)
        on delete set null (assigned_to);

alter table compliance_snapshots
    drop constraint compliance_snapshots_tenant_id_created_by_fkey,
    add constraint compliance_snapshots_tenant_id_created_by_fkey
        foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by);

alter table edm_datasets
    drop constraint edm_datasets_tenant_id_created_by_fkey,
    add constraint edm_datasets_tenant_id_created_by_fkey
        foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by);

alter table siem_destinations
    drop constraint siem_destinations_tenant_id_created_by_fkey,
    add constraint siem_destinations_tenant_id_created_by_fkey
        foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by);
