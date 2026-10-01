-- API keys: scoped, self-describing service-account tokens.
--
-- 0034 gave a script or integration a credential to authenticate with, and
-- that credential carried exactly the access its service account's role
-- carried -- an analyst-role token could read every event, every incident,
-- every device, and resolve incidents, whether the script behind it was a
-- SIEM pull that only ever reads events or a CI job that only lints
-- policies. The role vocabulary is shaped for people (owner, admin, analyst,
-- auditor) and a machine credential is nearly always narrower than any of
-- them. This migration lets a token say what it is for, so a leaked
-- `splunk-pull` key can read events and nothing else.
--
-- The vocabulary is deliberately small and mirrors the console's own
-- surfaces: events:read, incidents:read, incidents:write, devices:read,
-- policies:read, policies:write. internal/server/api/middleware.go maps a
-- request to the scope it needs (requiredScope) and refuses with 403 when
-- the token does not hold it. A scope never grants more than the role
-- allows -- an analyst-role token with policies:write still cannot create a
-- policy -- it only ever subtracts.
--
-- Empty means "everything the role allows": that is what every token minted
-- before this migration was, and they keep working unchanged. A legacy
-- token is therefore distinguishable from a scoped one by this column alone,
-- and the Developers page labels it so rather than pretending it is scoped.
alter table service_account_tokens add column scopes text[] not null default '{}';

-- The first eight characters of the token body after the dsdlp_sat_ prefix,
-- stored at mint time. The hash is the only other thing ever kept, and a hash
-- cannot be matched by eye against the credential sitting in a script's
-- environment. Eight characters of a 256-bit value identify a key to an
-- operator without reducing it to anything guessable, the same reason
-- RedactToken keeps a four-character tail for the audit log. Empty for a
-- token minted before this column existed; the console shows those as
-- `dsdlp_sat_…` rather than inventing a prefix.
alter table service_account_tokens add column prefix text not null default '';

-- 0034 wrote expires_at as never-null and explained why: a credential whose
-- operator asked for "never expires" is the one that leaks a year later.
-- That reasoning still holds for the general case, and the ceiling of 400
-- days stays. The exception is narrow: an owner -- and only an owner -- may
-- mint a key with no expiry, for the integration that genuinely cannot
-- tolerate a rotation gap (a regulator's pull that nobody wants to find
-- silently expired on a filing deadline). The gate is the role, not a
-- setting, so the decision is always attributable to the person with the
-- most to answer for. Null here means no expiry; LookupServiceAccountToken
-- treats it as never expiring, and the console colours it amber for the
-- same reason an expiry inside 30 days is amber: both deserve a look.
alter table service_account_tokens alter column expires_at drop not null;
