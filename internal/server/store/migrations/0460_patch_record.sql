-- The patch record (PRD 6): what a package fixes, whether it restarts the
-- machine, and how it is undone, as the signed manifest (schema 2) declares
-- them. internal/patch/manifest/record.go defines the values.
--
-- cves      the CVE ids in the signed manifest. Operator-recorded CVEs stay in
--           patch_package_cves (0112) and CVEs named in the title still count;
--           these are the vendor's, covered by the bundle signature, so an
--           operator edit never replaces them.
-- reboot    none | may | always | unknown; '' for a schema 1 package, read as
--           unknown.
-- recovery  the declared recovery {"method": ..., "limitations": ...} as JSON
--           text; '' for a schema 1 package, whose recovery the server derives
--           from the kind and shows as not declared.
--
-- patch_packages already has row-level security (0065); new columns inherit
-- it. Existing rows keep the defaults, which is exactly "not declared".

alter table patch_packages
    add column cves     jsonb not null default '[]',
    add column reboot   text  not null default '',
    add column recovery text  not null default '';

alter table patch_packages
    add constraint patch_packages_reboot_check
        check (reboot in ('', 'none', 'may', 'always', 'unknown'));
