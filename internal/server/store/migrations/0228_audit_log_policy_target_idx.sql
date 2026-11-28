-- dssone:no-transaction
--
-- 0225: the partial index "Last changed" on the Policies list reads (0180).
--
-- Built CONCURRENTLY so audit inserts keep flowing while it builds; a plain
-- CREATE INDEX holds a SHARE lock on audit_log for the whole build. CREATE
-- INDEX CONCURRENTLY cannot run inside a transaction block, so this file is a
-- no-transaction migration (see store/migrate.go): each statement runs on its
-- own and the file is recorded as applied only after all of them succeed.
--
-- A failed concurrent build leaves an INVALID index behind, which "create
-- index if not exists" would then take as done. So it first drops any index of
-- that name, concurrently, and builds it fresh: a retry after a failure always
-- ends with a valid index. A database whose 0180 built the index the old way
-- rebuilds it once here, without blocking writes.

drop index concurrently if exists audit_log_policy_target_idx;

create index concurrently if not exists audit_log_policy_target_idx
    on audit_log (tenant_id, target_id, occurred_at desc)
    where target_type = 'policy';
