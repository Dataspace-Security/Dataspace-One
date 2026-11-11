-- Per-target presigned download grant accounting (Stage 5 FEAT-006).
-- UNVERIFIED: written on a host with no Go toolchain or Postgres; CI applies it.
--
-- A presigned URL is a bearer capability for its TTL. To bound how many one
-- assignment may mint, AuthorizeDownload increments grants_issued atomically
-- and refuses past a ceiling; dispatch resets it. last_grant_at and
-- last_grant_ip record the most recent grant (the audit row also carries the
-- client address). patch_targets keeps RFC3339Nano TEXT timestamps, and it
-- already has forced per-tenant RLS from 0067, so no policy changes here.
alter table patch_targets
    add column grants_issued  integer not null default 0,
    add column last_grant_at  text    not null default '',
    add column last_grant_ip  text    not null default '';
