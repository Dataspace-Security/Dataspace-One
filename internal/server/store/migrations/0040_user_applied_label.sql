-- Persists what protocol.Classification.UserApplied and protocol.Finding.UserApplied
-- have carried on the wire since the label-floor feature shipped
-- (docs/features/01-detection-classification.md's "User-applied classification"
-- entry) but the server has, until now, dropped on arrival -- both fields are
-- additive, so an old server reading a new agent's report simply ignored them,
-- and an analyst had no way to tell a Restricted verdict driven by an operator's
-- own sidecar label apart from one driven by an actual detector match.
--
-- Both columns default false and existing rows are left as they are: a row
-- ingested before this shipped never carried the fact either way, and false
-- ("detection-derived, as far as we know") is the honest default for
-- everything this migration does not touch, not a guess about history it
-- cannot see.
alter table events add column user_applied boolean not null default false;
alter table discovery_findings add column user_applied boolean not null default false;
