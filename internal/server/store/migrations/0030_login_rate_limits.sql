-- Throttling POST /api/v1/session.
--
-- internal/server/agentapi's own comment says its listener "is not a substitute for
-- rate limiting at the edge" -- meaning there is none in-process, by design, deferred
-- to infrastructure outside this repository. The console API had not even said that
-- much: POST /api/v1/session exchanges a bearer credential for a session cookie, and
-- nothing bounded how many guesses a caller could make against it.
--
-- Not tenant-scoped, and cannot be: the request that lands here has no tenant yet --
-- that is what this endpoint establishes -- so there is no tenant_id to key on and no
-- row-level security, the same reason `deployment` has none.
--
-- One row per bucket key (the caller decides what a key is; today it is a client IP),
-- holding a fixed window's attempt count. A caller past its limit is refused with 429
-- until the window rolls over. Rows are never swept in v1: cardinality is bounded by
-- distinct keys ever seen rather than by request volume, which for a client-IP key is
-- a slow, tolerable growth -- cleanup is a later problem, not a v1 one, the same
-- position device_commands' retention took.
create table login_rate_limits (
    key          text primary key,
    window_start timestamptz not null,
    attempts     integer     not null default 1
);

-- Written on every attempt to the endpoint it guards, before any tenant is bound, so
-- it goes through the system role only. Nothing in the console reads it directly.
grant select, insert, update, delete on login_rate_limits to dlp_system;
