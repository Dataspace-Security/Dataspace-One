-- Phase 2 of the protection redesign: how fast a publish spreads, who has to
-- agree to it, and how far each policy has got from trial to enforcement.
--
-- policy_rollouts.speed
--   standard  -- today's behaviour: 30 minutes per ring, promoted
--                automatically while the health and impact gates pass.
--   cautious  -- the same gates, but every ring waits for a person to widen
--                it (auto_promote false).
--   emergency -- no soak and no impact gate: for a block that has to reach
--                the fleet now. Health gates still apply. Always needs a
--                second person's approval (bundle.publish below).
-- soak_seconds overrides the 30-minute soak; null means the default.
-- held_at / held_reason: the impact gate's verdict. A held rollout is still
--   'rolling' -- devices already in reached rings keep receiving it -- but
--   will not widen until someone promotes it anyway, halts it or rolls it
--   back. A spike in blocks is as often the policy working as the policy
--   misfiring, so it asks a person instead of halting outright.
alter table policy_rollouts
    add column speed text not null default 'standard'
        constraint policy_rollouts_speed_check check (speed in ('standard', 'cautious', 'emergency')),
    add column soak_seconds integer
        constraint policy_rollouts_soak_check check (soak_seconds is null or soak_seconds >= 0),
    add column held_at timestamptz,
    add column held_reason text;

-- policies.stage: how a policy's verdict is applied when compiled.
--   simulate -- matched and recorded, nothing shown to the user, nothing
--               blocked; compiled as a log verdict.
--   notify   -- the user is told what would have happened and may carry on;
--               compiled as a warn verdict.
--   enforce  -- the policy's own verdict.
-- The policy's own verdict is kept in the compiled bundle beside the stage,
-- so an event can be read as "would have blocked". Existing policies are
-- enforcing today and stay so; compiled exactly as before, they do not show
-- as changed after this migration.
-- stage_changed_at: when it last moved, which is where its evidence starts.
alter table policies
    add column stage text not null default 'enforce'
        constraint policies_stage_check check (stage in ('simulate', 'notify', 'enforce')),
    add column stage_changed_at timestamptz;

-- Publishing joins the actions a tenant can put behind a second person.
-- An emergency publish always needs one, whatever this setting says.
alter table change_approval_settings
    drop constraint change_approval_settings_action_check,
    add constraint change_approval_settings_action_check
        check (action in ('enforcement.disable', 'retention.change', 'billing.change', 'bundle.publish'));
alter table change_approvals
    drop constraint change_approvals_action_check,
    add constraint change_approvals_action_check
        check (action in ('enforcement.disable', 'retention.change', 'billing.change', 'bundle.publish'));
