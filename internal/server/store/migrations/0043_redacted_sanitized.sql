-- Persists what protocol.VerdictSummary.Redacted/Sanitized now carry on the
-- wire: whether a redact_content or sanitize_attachment action actually
-- rewrote the content that left the endpoint, distinct from the verdict
-- column, which only names which policy fired. Until now a sanitized upload
-- or a redacted paste was reported back identically to one the policy
-- matched but, for lack of anything to redact or no macro part to strip,
-- passed through unchanged -- docs/features/04-policy-enforcement.md's CDR
-- entry named this gap explicitly: "a sanitized upload is never reported
-- back to the control plane as such".
--
-- Both columns default false and existing rows are left as they are, the
-- same reasoning 0040's user_applied column used: a row ingested before this
-- shipped never carried the fact either way, and false is the honest
-- default for history this migration cannot see, not a guess.
alter table events add column redacted boolean not null default false;
alter table events add column sanitized boolean not null default false;
