-- 0640: connector scans count what they could not read.
--
-- A file the connector lists but cannot export as text (a Google Form,
-- Drawing or Site) was counted as inspected and clean. It is now counted as
-- skipped, with the reason, so the scan stats do not claim coverage the scan
-- did not have. Per sync, like items_seen and items_inspected.
alter table cloud_connectors
    add column items_skipped int not null default 0,
    add column skip_reasons jsonb not null default '{}';
