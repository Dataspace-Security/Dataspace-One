-- PRD 32: a clone is given its own identity. A VM cloned (or a disk imaged)
-- after enrolment carries the original's certificate; on its first start the
-- copy proves it holds that certificate and asks for a device of its own.
-- cloned_from_device_id links the new device to the one it was copied from;
-- the console flags it, and the count per original bounds how many devices
-- one certificate can mint.
alter table devices
    add column cloned_from_device_id uuid references devices (id) on delete set null;

create index devices_cloned_from on devices (tenant_id, cloned_from_device_id, enrolled_at)
    where cloned_from_device_id is not null;
