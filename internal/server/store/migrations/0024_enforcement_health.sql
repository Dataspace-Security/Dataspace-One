-- Whether an endpoint can actually block, as opposed to being configured to.
--
-- # The claim this makes checkable
--
-- Enforcement on Windows runs through a kernel shim. The agent answers it; the
-- driver asks. When nothing is attached the agent fails open by design
-- (ADR-0004) -- the operation proceeds, because a data-loss-prevention product
-- that wedges a bank's endpoints is worse than one that misses a copy.
--
-- Fail-open is right and its consequence is that a device in enforce mode with
-- no shim attached looks, from the console, exactly like a device that is
-- enforcing. Same mode, same heartbeat, same green row. It blocks nothing.
--
-- The agent has always computed this. `verdict.Server.ShimAttached` exists, its
-- comment says "it is a promotion gate", and the heartbeat has carried
-- `shim_healthy` on the wire since the protocol was written. The handler dropped
-- it on the floor, so nothing stored it, no probe read it, and the rollout
-- promoter -- the gate the comment refers to -- advanced bundles through the
-- rings on crash and timeout rates alone.
--
-- Meanwhile the Compliance Center said, in as many words, "enforcement is
-- enabled; agents in enforce mode apply verdicts". It knew the kill switch was
-- not thrown. It had no idea whether a single endpoint could apply anything.
--
-- # Why false is the honest default
--
-- The same reasoning as health_extension_ok. A device that has not said it has a
-- shim has not said it has one, and a default of true would mark an entire
-- pre-existing fleet as enforcing on the strength of a migration. It corrects
-- itself on the next heartbeat, which is thirty seconds.
--
-- Monitor-mode agents have no driver at all and report false, which is accurate
-- rather than a fault -- readers must pair this with devices.mode, and the
-- queries that do are in store/enforcement.go.
alter table devices
    add column health_shim_healthy boolean not null default false,

    -- Two operational counters the agent has also always reported and nothing
    -- has ever stored. Spool bytes is the one that matters: an endpoint whose
    -- spool is filling has events it has not delivered, and past the cap it
    -- starts dropping them. Depth alone does not say that -- a thousand small
    -- events and a thousand large ones are the same depth and very different
    -- amounts of disk.
    add column health_spool_bytes bigint not null default 0
        constraint devices_spool_bytes_check check (health_spool_bytes >= 0),

    -- Uptime distinguishes a quiet agent from one that is crash-looping: a
    -- device heartbeating every thirty seconds with an uptime that keeps
    -- resetting to zero is restarting, and nothing else in the health set says
    -- so. The crash counter resets with the process.
    add column health_uptime_seconds bigint not null default 0
        constraint devices_uptime_check check (health_uptime_seconds >= 0);

-- Finding the devices that are configured to enforce and cannot is the query
-- this exists for, and on a large fleet it should not be a sequential scan.
-- Partial: the rows that match are the exception, and the index has no reason to
-- carry a fleet that is working.
create index devices_cannot_enforce_idx on devices (tenant_id)
    where retired_at is null and mode = 'enforce' and not health_shim_healthy;
