-- Loss counters the agent now sends on its heartbeat (DLP-2/4/5). Each is
-- cumulative since the agent started, so the server assigns them, like
-- health_verdict_timeouts: a restart resets the agent's counter and the
-- stored figure together.
--
--   health_eval_errors          observations the decision loop could not evaluate
--   health_spool_write_failures decided events that never reached the spool
--   health_watch_overflows      directory-watch buffers the kernel overflowed
--                               (each followed by a rescan)
--   health_verdict_fail_open    operations the enforcement engine let through
--                               without a decision
--   health_browser_missed       browser checks the extension allowed while it
--                               could not reach the agent
alter table devices
    add column health_eval_errors          bigint not null default 0,
    add column health_spool_write_failures bigint not null default 0,
    add column health_watch_overflows      bigint not null default 0,
    add column health_verdict_fail_open    bigint not null default 0,
    add column health_browser_missed       bigint not null default 0;
