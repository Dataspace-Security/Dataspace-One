-- 0366's update matched nothing on any database that had already applied it:
-- dlp_migrate is subject to FORCE ROW LEVEL SECURITY and binds no tenant.
-- Those rows are still the accidental fail-closed default from 0364. Turn
-- them off. An owner turns the setting on afterwards, on purpose.

alter table server_settings disable row level security;

update server_settings set fail_closed_blocking = false where fail_closed_blocking = true;

alter table server_settings enable row level security;
alter table server_settings force row level security;

-- 0312 declared the prerequisite link as ON DELETE SET NULL with no column
-- list. On a key that includes tenant_id that would blank tenant_id too, so
-- deleting the prerequisite fails. Name the column.

alter table patch_deployments drop constraint if exists prereq_deployment_fk;

alter table patch_deployments
    add constraint prereq_deployment_fk
        foreign key (tenant_id, prerequisite_deployment_id)
        references patch_deployments (tenant_id, deployment_id)
        on delete set null (prerequisite_deployment_id);

-- An agent built from main rejects a ticket that contains a field it does not
-- know. lenient_tickets is set from the agent's own sync, never from its
-- version string. ticket_lenient records which shape the ticket it holds was
-- signed with, so a check-in reissues once when the two disagree. Existing
-- tickets are treated as the new shape: that is what the server was signing.

alter table patch_endpoints
    add column if not exists lenient_tickets boolean not null default false;

alter table patch_targets
    add column if not exists ticket_lenient boolean not null default true;
