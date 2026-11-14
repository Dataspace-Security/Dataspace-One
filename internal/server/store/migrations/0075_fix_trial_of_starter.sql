-- Narrow a trial-of-starter's seeded entitlement to match billing.Allows.
--
-- # The over-grant this fixes (Phase 4 review note a)
--
-- 0072_entitlements_from_plan.sql seeded every trial tenant with the five
-- team-equivalent gated features (ai_prompt, edm, siem, ticketing, sso),
-- reasoning that a trial enjoys the team set under EffectivePlan. That is true
-- of a trial with no pending_plan (EffectivePlan returns 'team') and of a
-- trial of team/enterprise -- but NOT of a trial whose pending_plan is
-- 'starter'. EffectivePlan('trial', 'starter') returns 'starter', and
-- billing.Allows('starter', f) is false for all five gated features (they are
-- the teamFeatures set, on Team and above only). So 0072 over-granted exactly
-- those tenants: a trial of starter was seeded five features it is not
-- entitled to.
--
-- # Why a forward migration, not an edit to 0072
--
-- 0072 already ran and is committed; rewriting an applied migration would
-- diverge the schema history between a fresh install and an upgraded one, and
-- the migration runner keys on filename. The correct fix is a new, forward
-- migration that corrects the data 0072 wrote.
--
-- # Scope and idempotency
--
-- Scoped precisely to DLP entitlements of tenants that are on plan 'trial' with
-- pending_plan = 'starter'. It replaces allowed_features with the empty set
-- (the starter entitlement: none of the five gated features), matching
-- billing.Allows. Re-running it is a no-op once the rows already hold '{}'.
-- Seats, cycle and expiry are left untouched -- only the feature set was wrong.
--
-- # RLS escape
--
-- This is a data migration: it rewrites tenant_entitlements, a FORCE ROW LEVEL
-- SECURITY table, as dlp_migrate with no tenant bound. Under RLS the policy
-- matches nothing, so the UPDATE below would silently do nothing in every
-- deployment and still be recorded as applied. Disable RLS for the duration of
-- this transaction -- ALTER TABLE is transactional, so a failure anywhere rolls
-- the disable back with everything else, leaving no unprotected window -- and
-- re-enable it at the end. The same idiom 0021_triage_backfill_redo.sql uses.
alter table tenant_entitlements disable row level security;

update tenant_entitlements e
set allowed_features = array[]::text[],
    updated_at = now()
from tenants t
where e.tenant_id = t.id
  and e.product = 'dlp'
  and t.plan = 'trial'
  and t.pending_plan = 'starter'
  and e.allowed_features <> array[]::text[];

alter table tenant_entitlements enable row level security;
