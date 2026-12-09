-- Antivirus and EDR coexistence (Rule 22): the security products an agent
-- found on its device, and whether each excludes DSS One where the agent can
-- tell (Microsoft Defender on Windows). A JSON array of
-- protocol.SecurityProduct, replaced on each heartbeat that carries it; null
-- until an agent that knows the field reports. A product known not to
-- exclude the agent's folders is the coverage gap av_exclusion_missing.
alter table devices add column health_security_products jsonb
    check (health_security_products is null or jsonb_typeof(health_security_products) = 'array');
