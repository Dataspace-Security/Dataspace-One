-- How long the device's synchronous decisions take: the 95th percentile of
-- its last decisions (up to 1024) where someone waits -- the kernel shim and
-- the browser. The PRD target is under 100 ms. Null when the agent has not
-- decided anything since it started, or predates the figure.
alter table devices
    add column health_decision_p95_ms integer,
    add column health_decision_samples integer;
