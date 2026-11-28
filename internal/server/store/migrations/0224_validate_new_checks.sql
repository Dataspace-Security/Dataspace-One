-- 0224: validate the CHECK constraints 0152 and 0210 added as NOT VALID.
--
-- Each was added NOT VALID so its migration took ACCESS EXCLUSIVE only for the
-- catalogue change. VALIDATE CONSTRAINT scans the table under SHARE UPDATE
-- EXCLUSIVE, which lets reads, inserts and updates go on, and it runs here in
-- its own migration (its own transaction) so the stronger lock the ADD took is
-- long released. Every existing row passes by construction (the columns are
-- new: null, or hash_version's default 1). On events this recurses into every
-- partition.
--
-- Idempotent: validating an already valid constraint is a no-op, so a
-- database whose 0152/0210 ran before they said NOT VALID is unaffected.

alter table events    validate constraint events_destination_account_check;
alter table audit_log validate constraint audit_log_hash_version_check;
alter table audit_log validate constraint audit_log_result_check;
alter table audit_log validate constraint audit_log_before_is_json;
alter table audit_log validate constraint audit_log_after_is_json;
