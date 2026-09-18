-- Risk scoring: the evidence, and the arithmetic.
--
-- Two columns, both closing the same kind of gap -- something the system already
-- computed and then threw away.
--
-- `datasets` is exact-match results. The endpoint has always worked out whether
-- a file contains the tenant's own customer records, used it to pick a verdict,
-- and then dropped it on the floor: protocol.Event carried no such field, so the
-- strongest statement the agent can make about a file never reached the server.
-- Counts only, never the matched values -- those stay on the endpoint under the
-- same rule as match evidence.
--
-- `risk_factors` is why the score is what it is. internal/server/risk opens by
-- saying an analyst has to be able to look at a score of 90 and say why, and it
-- built exactly that explanation and returned it to a caller that kept only the
-- integer. An unexplained score is one analysts learn to ignore.
alter table events add column datasets jsonb not null default '[]'
    constraint events_datasets_is_array check (jsonb_typeof(datasets) = 'array');

alter table events add column risk_factors jsonb not null default '[]'
    constraint events_risk_factors_is_array check (jsonb_typeof(risk_factors) = 'array');

-- Tenant working hours, so that "outside working hours" can be computed at all.
--
-- risk.Input has carried an OffHours field since the scorer was written and
-- nothing has ever set it, because the server had no idea what a working hour
-- was for any given customer. Defaults are an Indian bank's: 09:00-19:00 IST,
-- Monday to Friday.
--
-- Stored as minutes from midnight in the tenant's own zone rather than as a
-- time, because the comparison is a clock comparison and storing timestamptz
-- would invite the timezone to be applied twice.
alter table tenants add column work_start_minute integer not null default 540
    constraint tenants_work_start_check check (work_start_minute between 0 and 1440);
alter table tenants add column work_end_minute integer not null default 1140
    constraint tenants_work_end_check check (work_end_minute between 0 and 1440);
alter table tenants add column work_timezone text not null default 'Asia/Kolkata';
-- Bit 0 is Monday, through bit 6 for Sunday. 0b0011111 = weekdays.
alter table tenants add column work_days integer not null default 31
    constraint tenants_work_days_check check (work_days between 0 and 127);

-- Events are immutable except for the columns named here (0005). risk_factors
-- joins incident_id and risk_score for the same reason they are there: it is
-- only knowable after the row exists, because the score depends on the running
-- count of the incident the row was just correlated into.
--
-- datasets is deliberately *not* granted. It arrives with the insert and must
-- never be rewritten afterwards: "these are our customers" is a statement about
-- what the endpoint saw at that moment, and an event whose exact-match results
-- could be edited later is not evidence of anything.
grant update (risk_factors) on events to dlp_app;
