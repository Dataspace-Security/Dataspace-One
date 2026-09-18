-- Events an endpoint threw away because its spool was full.
--
-- # The guarantee that was written down and not delivered
--
-- The agent's spool has a byte cap. Past it, makeRoom discards the
-- lowest-priority, oldest entries -- never a block or a quarantine, which are
-- the records enforcement depends on, but freely the telemetry that makes up a
-- bank's "who copied what" history. It has counted every discard since it was
-- written, in Spool.overflow.
--
-- Spool.TakeOverflowCount existed to report that count, and its comment said:
-- "Reported once when connectivity returns, so the server learns that this
-- device lost telemetry rather than silently having a gap. A gap nobody knows
-- about is the worst outcome."
--
-- It had no caller outside the spool's own tests. The endpoint counted exactly
-- what it discarded, cleared the counter, and told no one -- which is the
-- outcome that comment calls the worst one, asserted as though it had been
-- avoided.
--
-- # Why this column accumulates
--
-- The heartbeat carries a delta since the last acknowledged beat, not a running
-- total, because the agent restarts and its counter does not survive that. The
-- server adds. So this is monotonic per device for as long as the row lives, and
-- `rate()` over it is the number an operator actually wants: not "has this
-- device ever lost anything" but "is it losing anything now".
--
-- Never decreases, which is worth stating because every other health column is
-- a snapshot that the next heartbeat overwrites. An operator who clears the
-- condition sees the rate fall to zero, not the total.
alter table devices
    add column health_events_dropped bigint not null default 0
        constraint devices_events_dropped_check check (health_events_dropped >= 0);

-- The fleet question -- "which endpoints are losing data" -- should not be a
-- sequential scan. Partial, because on a healthy fleet no row matches and there
-- is no reason for the index to carry one.
create index devices_dropping_events_idx on devices (tenant_id)
    where retired_at is null and health_events_dropped > 0;
