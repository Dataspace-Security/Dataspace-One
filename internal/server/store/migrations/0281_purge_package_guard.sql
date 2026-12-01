-- Migration 0281: index to speed up the purge guard on patch_deployments.

-- The PurgePackage handler checks patch_deployments(package_id, state) for
-- active or paused deployments. Without a composite index that query falls back
-- to a seq scan on the tenant's deployment rows.
create index patch_deployments_pkg_state_idx
    on patch_deployments (package_id, state);
