-- Two narrow column-update grants for DSAR erasure (EraseSubjectData,
-- internal/server/store/dsar.go).
--
-- events.actor_user was never a writable column at all: 0005_events.sql
-- revokes UPDATE from dlp_app entirely and grants it back by name for
-- exactly two columns (incident_id, risk_score) plus 0014_risk_explainability.sql's
-- risk_factors, on the stated principle that "an event is a report of
-- something that happened... everything the agent reported stays
-- immutable" except a named, deliberate exception. Erasing the identifier
-- of the person a DSAR request names is the next deliberate exception, not
-- a reopening of the row: nothing else on events becomes writable here.
--
-- incident_notes never had an UPDATE grant of any kind (0009_triage.sql
-- only grants select, insert -- a note, once written, was not meant to
-- change). author_email is the one column erasure needs; the note's own
-- body stays exactly as immutable as it always was.
grant update (actor_user) on events to dlp_app;
grant update (author_email) on incident_notes to dlp_app;
