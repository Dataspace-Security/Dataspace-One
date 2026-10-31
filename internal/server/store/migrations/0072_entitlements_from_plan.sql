-- Seed one DLP entitlement per existing tenant from its current plan, so that
-- turning entitlements on does not silently take away a feature a customer is
-- already paying for.
--
-- The CASE mirrors billing.Allows (internal/server/billing/entitlements.go)
-- EXACTLY: team, enterprise and trial allow the five gated features
-- (ai_prompt, edm, siem, ticketing, sso); starter, cancelled and any unknown
-- plan allow none. A trial is seeded with the team-equivalent set it enjoys
-- today under EffectivePlan.
--
-- discovery, long_retention and the patcher features are intentionally NOT
-- seeded here: none was ever sold a la carte before this schema, so no existing
-- tenant has them today and nobody loses anything by their absence. They become
-- buyable going forward through feature_prices; they are not back-granted.
--
-- Idempotent via ON CONFLICT (tenant_id, product) DO NOTHING, so re-running the
-- migration (or running it after FEAT code has already created rows) is a
-- no-op rather than a duplicate-key error.
--
-- ids are application-supplied uuids everywhere else (0001_core.sql), so this
-- migration generates one per row in a do-block rather than relying on a column
-- default.
do $$
declare
    t record;
begin
    for t in
        select id, plan, seat_limit, billing_cycle
        from tenants
        where deleted_at is null
    loop
        insert into tenant_entitlements
            (id, tenant_id, product, allowed_features, seats, cycle, expires_at)
        values (
            gen_random_uuid(),
            t.id,
            'dlp',
            case
                when t.plan in ('team', 'enterprise', 'trial')
                    then array['ai_prompt', 'edm', 'siem', 'ticketing', 'sso']
                else array[]::text[]
            end,
            t.seat_limit,
            t.billing_cycle,
            null
        )
        on conflict (tenant_id, product) do nothing;
    end loop;
end $$;
