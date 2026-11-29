-- 0241: the Windows NetBIOS domain a verified email domain's people sign in
-- under.
--
-- A policy subject names people by address (jdoe@corp.example); a Windows
-- endpoint reports CORP\jdoe. Matching them on the login alone (H4, round 1)
-- also matched LAPTOP-7\jdoe -- a local account anyone with admin on a
-- laptop can create -- and SUBSID\jdoe from another directory, which widened
-- exception carve-outs (final review 2, NEW-H2). The two forms are now the
-- same person only when an administrator has said this NetBIOS domain is
-- that verified email domain: policy.IdentityMatches reads this mapping
-- from the bundle, the directory-group "not enforceable yet" count and the
-- scoped legal hold read it here, and only verified domains count.
--
-- Stored as typed (upper-case by convention), compared lower-cased; at most
-- one email domain per NetBIOS name per workspace. A NetBIOS name is 1-15
-- characters with none of \ / : * ? " < > | or a space. Nullable with no
-- default, so adding it is a catalogue change only.

alter table tenant_domains add column if not exists netbios_name text;

alter table tenant_domains drop constraint if exists tenant_domains_netbios_shape;
alter table tenant_domains add constraint tenant_domains_netbios_shape
    check (netbios_name is null or netbios_name ~ '^[^\\/:*?"<>| ]{1,15}$') not valid;
alter table tenant_domains validate constraint tenant_domains_netbios_shape;

create unique index if not exists tenant_domains_netbios_idx
    on tenant_domains (tenant_id, lower(netbios_name)) where netbios_name is not null;
