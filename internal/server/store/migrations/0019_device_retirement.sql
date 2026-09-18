-- Retiring a device: the answer to "a laptop was stolen".
--
-- # What already worked, and what was missing
--
-- Certificate revocation was built and is enforced. `Authenticate` refuses a
-- certificate whose row carries revoked_at, `RevokeDeviceCertificates` sets it,
-- and the agent stops rather than retrying when it is rejected. The whole
-- mechanism was complete except for a way to trigger it: no endpoint, no console
-- control, no command. A customer asking how to cut off a stolen machine had no
-- answer, in a product sold on exactly that kind of question.
--
-- # Why revoking is not enough on its own
--
-- Enrollment upserts on (tenant_id, machine_id) so that a reinstalled agent
-- lands on its existing row rather than consuming a second seat. That is right,
-- and it means anyone holding a live enrollment token can walk a revoked machine
-- straight back in with a fresh certificate. For "we think the key leaked, give
-- this machine a new one" that is the desired behaviour. For "the machine is
-- gone" it defeats the point.
--
-- So there are two operations, not one:
--
--   revoke  -- cut off the current credential. The machine may re-enroll.
--   retire  -- revoke, and refuse to enroll this machine id again.
--
-- Conflating them would mean either that a suspected key compromise blocks a
-- machine IT still owns, or that a stolen laptop can re-enroll. Both are wrong
-- in a way somebody finds out later.
alter table devices add column retired_at timestamptz;
alter table devices add column retirement_reason text;
alter table devices add column retired_by uuid;

alter table devices
    add constraint devices_retired_by_fkey
    foreign key (tenant_id, retired_by) references users (tenant_id, id)
    -- The column list matters: without it PostgreSQL nulls tenant_id too and the
    -- user delete fails instead. See 0018_composite_set_null.sql.
    on delete set null (retired_by);

-- A reason is not optional. "This device was retired" with no reason is a row an
-- auditor cannot use and an operator cannot argue with, and the one case this
-- feature exists for -- a theft -- is exactly when somebody will later need to
-- know what was believed at the time.
alter table devices
    add constraint devices_retirement_reason_present
    check (retired_at is null or (retirement_reason is not null and length(retirement_reason) between 1 and 500));

-- Retired devices are excluded from fleet health, so this index serves the
-- rollout queries that now filter on it as well as the console's own list.
create index devices_active_idx on devices (tenant_id, hostname) where retired_at is null;

-- Let the request path revoke, by column.
--
-- 0003_enrollment.sql revoked update on device_certificates from dlp_app and
-- noted that "revocation is an update to revoked_at, which the application does
-- through dlp_system". That was written when nothing revoked anything. Now that
-- an admin can, retiring a device has to set retired_at and revoke the
-- certificates in one transaction -- a device retired whose certificate still
-- works is up to thirty days of exactly the access the operator just tried to
-- stop -- and the devices update is subject to RLS.
--
-- Doing both through dlp_system would mean a request-path operation running with
-- the tenant boundary switched off, where one wrong predicate revokes another
-- customer's fleet. A column grant keeps RLS underneath it and hands over two
-- columns instead: issuance stays history, and no handler can rewrite a serial
-- number, a fingerprint or a validity window.
grant update (revoked_at, revocation_reason) on device_certificates to dlp_app;
