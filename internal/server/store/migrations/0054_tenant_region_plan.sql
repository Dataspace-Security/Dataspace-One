-- Where a tenant's data lives and what it pays for, on the tenant row.
--
-- Both are facts a person needs before they open a workspace, not after: the
-- switcher and the All workspaces page list every tenant someone belongs to
-- side by side, and "which of these is the European one" and "which one is
-- still a trial" are the two questions that list exists to answer. Until now
-- neither was recorded anywhere -- the deployment knew which region it ran in
-- and the licence knew the edition, but a tenant row said nothing about
-- either.
--
-- Defaults rather than nullable columns: every existing tenant was created in
-- the deployment's home region on a trial, and a row that says so is more
-- useful than a row that says "unknown". Both are `add column if not exists`
-- because another migration in the same wave adds the same columns with the
-- same spec; whichever runs first wins and the other is a no-op.
alter table tenants add column if not exists region text not null default 'ap-south-1';
alter table tenants add column if not exists plan text not null default 'trial';
