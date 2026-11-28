-- Make a policy's "Open an incident" choice (action.create_incident) the one
-- that decides, without changing what any existing policy does.
--
-- # Why the stored values cannot simply start counting
--
-- Until now the server decided whether a match opens an incident from the
-- verdict alone: warn and stronger open one, allow and log do not
-- (internal/server/ingest). create_incident was written to every policy and
-- read by nothing on that path. The console's editor ticked it by default
-- for every verdict, so most stored policies -- record-only (log) ones
-- included -- carry an explicit true that has never had any effect. Honouring
-- those as written would start opening incidents for every log policy on the
-- day of the upgrade.
--
-- # What this does
--
-- 1. Rewrites every stored policy version's create_incident to what the
--    verdict rule gave it (policy.Verdict.OpensIncidentByDefault), so the
--    flag now says what the policy has always done. policy_versions.document
--    is the only stored policy body: there is no drafts table, and a pending
--    approval holds a digest, not a document.
-- 2. Adds policy_bundles.honours_create_incident, the cutover marker. Every
--    bundle that exists now was compiled from the old values and is false;
--    every bundle published from here on is true. Ingest honours a policy's
--    flag only for events that name a bundle marked true, so a fleet still
--    running a bundle published before the upgrade keeps the verdict rule
--    until the next publish reaches it.
--
-- # RLS escape
--
-- policy_versions is FORCE ROW LEVEL SECURITY and this runs as dlp_migrate
-- with no tenant bound, so the UPDATE would otherwise match nothing and still
-- be recorded as applied. Disabled for this transaction only and re-enabled
-- at the end -- ALTER TABLE is transactional, so a failure rolls the disable
-- back with everything else. The idiom 0021 and 0075 use.
--
-- Re-running the update is a no-op: it only touches rows whose value differs.
alter table policy_versions disable row level security;

update policy_versions
set document = jsonb_set(document, '{action,create_incident}',
        to_jsonb(coalesce(document #>> '{action,verdict}', '')
                 in ('warn', 'justify', 'approve', 'block', 'quarantine', 'encrypt')))
where jsonb_typeof(document -> 'action') = 'object'
  and (document #> '{action,create_incident}') is distinct from
      to_jsonb(coalesce(document #>> '{action,verdict}', '')
               in ('warn', 'justify', 'approve', 'block', 'quarantine', 'encrypt'));

alter table policy_versions enable row level security;

alter table policy_bundles
    add column honours_create_incident boolean not null default false;
