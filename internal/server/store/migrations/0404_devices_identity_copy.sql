-- PRD 32: an agent reports when its identity (device id and certificate)
-- was enrolled on another machine, which is what a VM clone or a disk image
-- made after enrolment carries. Both machines then report as one device.
-- identity_copy_reported_at is the last heartbeat that said so; the original
-- keeps reporting false, so it is a time and not a flag the next beat clears.
alter table devices
    add column identity_copy_reported_at timestamptz;
