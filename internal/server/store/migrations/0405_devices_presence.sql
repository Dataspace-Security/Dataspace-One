-- Presence: telling a closed laptop from an agent that was killed.
--
-- heartbeat_seconds is the interval the agent says it beats at, so missed
-- check-ins are counted against its own schedule. announces_departure says the
-- agent sends a goodbye before the machine sleeps or shuts down (or the machine
-- does not sleep), which is what makes three missed beats without one news.
-- departure_reason / departed_at are the last goodbye: 'sleep', 'shutdown' or
-- 'stopped'; an ordinary heartbeat clears them.
alter table devices
    add column heartbeat_seconds integer,
    add column announces_departure boolean not null default false,
    add column departure_reason text
        check (departure_reason in ('sleep', 'shutdown', 'stopped')),
    add column departed_at timestamptz;
