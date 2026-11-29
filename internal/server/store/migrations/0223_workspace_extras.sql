-- 0223: workspace extras (GC12).
--
-- 1. tenants.test_data: the workspace is marked as holding test data only
--    (a sandbox for trying policies). A label, set at creation or by an
--    owner later; it changes no behaviour, and the Workspaces page shows it
--    so nobody mistakes a sandbox for production.
--
-- 2. signups gains what the in-console "Create workspace" asks for beyond
--    the public sign-up form. That form and this one share one path -- the
--    signups row, the emailed code and store.CompleteSignup -- so its limits
--    (rate limits, slug rules, the code's lifetime and guess cap) apply to
--    both. The extras:
--    * copy_policies_from: the workspace whose policy definitions are copied
--      into the new one when it is made. Copied switched off and never
--      published: no bundle is built, so nothing reaches a device.
--    * copy_requested_by: the member (in copy_policies_from) who asked, so
--      the copy is re-checked against their role at the moment it runs.
--    * test_data: the new workspace's test_data label.

alter table tenants add column if not exists test_data boolean not null default false;

alter table signups add column if not exists copy_policies_from uuid references tenants (id) on delete set null;
alter table signups add column if not exists copy_requested_by uuid;
alter table signups add column if not exists test_data boolean not null default false;
