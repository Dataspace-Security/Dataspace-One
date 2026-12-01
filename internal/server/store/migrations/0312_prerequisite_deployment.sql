-- 0312: prerequisite_deployment_id links a deployment to a deployment that
-- must complete before this one may activate. A deployment cannot be its own
-- prerequisite.

alter table patch_deployments
    add column prerequisite_deployment_id text;

alter table patch_deployments
    add constraint prereq_not_self
        check (prerequisite_deployment_id <> deployment_id);

alter table patch_deployments
    add constraint prereq_deployment_fk
        foreign key (tenant_id, prerequisite_deployment_id)
        references patch_deployments (tenant_id, deployment_id)
        on delete set null (prerequisite_deployment_id);

create index patch_deployments_prereq_idx on patch_deployments (tenant_id, prerequisite_deployment_id);
