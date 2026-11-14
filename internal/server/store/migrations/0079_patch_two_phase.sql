-- Patch two-phase delivery: the server half of "download + stage now, install
-- on a trigger or at the deadline".
--
-- State machine persisted in patch_targets.state (enforced in Go by
-- allowedTransition in internal/server/patch/states.go, deliberately NOT by a
-- CHECK here: legacy values such as 'downloaded' exist and the table is
-- forward-only):
--
--   pending -> assigned -> downloading -> staged -> installing -> installed
--                                   |         ^  |                  |
--                                   |         |  +-> failed         +-> verified
--                                   v         |                     +-> lost_after_install
--                                 failed      +-- deferred <-> staged
--   failed -> assigned (retry bump), installing -> pending_reboot -> installed
--
-- Delivery policy is per deployment (the existing deadline / window /
-- reboot_policy / ignore_windows columns plus admin_only, bandwidth_kbps,
-- defer_step_minutes and policy_rev below). A tenant-wide defaults table is
-- deferred.
--
-- This migration only adds columns. It creates no table, so patch_targets and
-- patch_deployments keep the ENABLE + FORCE row level security and the
-- tenant_isolation policy they got in 0067; nothing here touches them.

alter table patch_targets
    add column assigned_at      text   not null default '',
    add column staged_at        text   not null default '',
    add column installing_at    text   not null default '',
    add column installed_at     text   not null default '',
    add column deferred_until   text   not null default '',
    add column defer_count      int    not null default 0,
    add column trigger          text   not null default '',
    add column trigger_by       text   not null default '',
    add column command_id       uuid,
    add column ticket_id        text   not null default '',
    add column ticket_not_after text   not null default '',
    add column policy_rev       int    not null default 0,
    add column bytes_done       bigint not null default 0,
    add column bytes_total      bigint not null default 0;

alter table patch_deployments
    add column admin_only        boolean not null default false,
    add column bandwidth_kbps    int     not null default 0
        check (bandwidth_kbps >= 0),
    add column defer_step_minutes int    not null default 240
        check (defer_step_minutes between 5 and 10080),
    add column policy_rev        int     not null default 1;

-- The dispatcher scans for pending targets per tenant and deployment.
create index patch_targets_dispatch_idx on patch_targets (tenant_id, state, deployment_id);
