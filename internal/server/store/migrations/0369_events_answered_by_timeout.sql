-- events.answered_by_timeout: the enforcement channel let the operation go
-- on a fail-open decision-budget timeout, so the recorded verdict is what
-- policy would have done, not what stopped the operation.
--
-- Without it the incident record for a timed-out Block policy says
-- "enforced block" for data that actually exfiltrated -- the opposite of
-- the truth, and the one record a DLP customer audits. The flag is set by
-- the agent only when a fail-open budget expiry let the operation through
-- under a blocking policy; a fail-closed expiry denied it, so its record
-- is untouched. Null-safe on every existing row: the column is boolean
-- not null default false, like approved/redacted (0031, 0152).

alter table events
    add column if not exists answered_by_timeout boolean not null default false;

alter table events_archive
    add column if not exists answered_by_timeout boolean not null default false;
