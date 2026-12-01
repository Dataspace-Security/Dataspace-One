-- devices.health_verdict_overloads: how many times the device's enforcement
-- shim refused to queue a decision because the decision engine was already
-- saturated (verdict.Server's MaxInFlight queue full) and answered
-- "available, allow" without deciding the operation.
--
-- Distinct from health_verdict_timeouts (0008): a timeout is one slow
-- decision that beat the clock; an overload is the whole engine unable to
-- take the next request, and under a cache-miss content wave that is
-- every operation on the device failing open at once. Neither is visible
-- to the server until the heartbeat carries the counter, and without it a
-- saturated fleet answers everything allow with the console showing a
-- healthy green row.

alter table devices add column health_verdict_overloads bigint not null default 0;
