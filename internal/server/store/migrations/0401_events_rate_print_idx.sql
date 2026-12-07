-- 0401: indexes for two per-event or per-page reads (R4, R9).
--
-- Rate-deviation scoring counts one person's events on one channel by server
-- receive time for every ingested event; without this it scanned 14 days of
-- events. The printers page asks whether any print event was stamped.
--
-- events is partitioned, and Postgres cannot build an index on a partitioned
-- table CONCURRENTLY, so these are plain builds like 0129. Each holds a SHARE
-- lock on events while it builds: run this migration in a quiet window on a
-- large deployment.

create index if not exists events_actor_channel_received_idx
    on events (tenant_id, actor_user, channel, received_at);

create index if not exists events_print_stamped_idx
    on events (tenant_id)
    where channel = 'print' and print_stamped;
