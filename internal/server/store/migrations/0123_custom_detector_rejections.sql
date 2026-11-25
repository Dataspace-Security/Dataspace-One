-- Which of the tenant's own detectors each endpoint would not run, and why.
--
-- # The gap this closes
--
-- The bundle carries the tenant's custom detectors, and a detector the
-- control plane accepted is still one an older endpoint can drop on its own:
-- a build too old for a regex feature or a detector kind, or one that only
-- fails against the endpoint's content pack. health_content_version and
-- health_content_rejected (0023) say whether the *pack* reached the
-- endpoint; neither can say that detector 17 of 20 stopped working while
-- 19 still run. Without this the console shows a detector as live on the
-- fleet while a subset of devices silently detects without it.
--
-- # Shape
--
-- JSONB, {"<detector id>": "<engine's reason>", ...}, empty (not null, not
-- []) when the endpoint runs everything it was given. Two consequences:
--   * a device that has not reported since the column existed reads as
--     "nothing rejected", the same honest default health_content_rejected
--     uses;
--   * the console groups by id: "rejected on N devices" is one query, and
--     the reason is the most recent one reported under that id.
--
-- Overwritten on each heartbeat, never accumulated: the map describes what
-- the endpoint runs *now*, and a detector fixed on the server rebuilds the
-- set, so an old entry would be a stale claim.

alter table devices
    add column health_custom_rejected jsonb not null default '{}'::jsonb;
