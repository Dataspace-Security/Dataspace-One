-- What detection content each endpoint is actually running.
--
-- # The failure this makes visible
--
-- A detector content pack is distributed inside the signed policy bundle, and
-- the agent verifies the vendor's signature itself before applying it. Both of
-- those are right, and together they produced a fleet whose detection state
-- nobody could see: the control plane knew which pack it was *sending*, and had
-- no idea which pack any endpoint was *using*.
--
-- The two come apart for ordinary reasons -- a laptop that has not been online
-- since the pack shipped, an agent too old for the pack's engine version -- and
-- for one alarming one. An agent that refuses a pack because the signature does
-- not verify logs it locally and tells nobody. On a single machine that is a
-- corrupt file. Across a subset of the fleet it is either a broken distribution
-- path or somebody tampering with what the endpoints are told to look for, and
-- it should be the loudest thing on the page.
--
-- Two columns, deliberately, rather than one nullable version:
--
--   health_content_version   what the endpoint is running; 0 is the built-in set
--   health_content_rejected  the endpoint was handed a pack and refused it
--
-- "Running the built-in set because no pack was sent" and "running the built-in
-- set because the pack would not verify" are the same number and completely
-- different events. Collapsing them into one column is how the second hides
-- inside the first.
alter table devices
    -- 0 is the built-in detector set, which is a complete detector set. It is
    -- the honest default for a device that has not reported since this column
    -- existed: it is certainly not running a pack we have no record of.
    add column health_content_version integer not null default 0
        constraint devices_content_version_check check (health_content_version >= 0),

    -- False by default for the same reason ExtensionOK is: a device that has not
    -- said otherwise has not reported a rejection, and inventing one would put a
    -- security alert on a page for a machine that is merely quiet.
    add column health_content_rejected boolean not null default false;

-- Finding the devices that disagree with what is being distributed is the whole
-- query this table gains, and on a hundred-thousand-device deployment it should
-- not be a sequential scan. Partial, because the devices that match are the
-- exception and the index has no reason to carry the rest of the fleet.
create index devices_content_drift_idx on devices (tenant_id, health_content_version)
    where retired_at is null;
