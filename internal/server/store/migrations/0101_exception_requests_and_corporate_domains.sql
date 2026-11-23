-- Exception requests from the device, and the tenant's corporate domains.
--
-- 1. Every block explains itself and offers a request. A person stopped by a
--    policy in the browser can ask for an exception with one click, a reason
--    and a time box (an hour, a day, a week). The request lands in the same
--    queue an approve verdict's request does -- the console's "Exception
--    requests" page -- so it rides approval_requests with a kind beside it
--    rather than a second table and a second queue for approvers to watch.
--
--    What it does not do yet: an approved exception is recorded, not pushed.
--    Nothing turns a decision here into a time-boxed policy exception on the
--    device; that is the exception system proper, and it is not built.
--
-- 2. destination.account ("personal" | "corporate") needs to know which
--    email domains are the tenant's own. One setting per tenant, compiled
--    into every bundle (policy.Bundle.CorporateDomains).

alter table approval_requests
    add column kind text not null default 'approval'
        constraint approval_requests_kind_chk check (kind in ('approval', 'exception')),
    -- The person's own words for why they need it. Free text they typed
    -- about what they were doing, so it is shown to approvers and kept out of
    -- webhooks and notifications, the same as message.
    add column reason text
        constraint approval_requests_reason_len check (reason is null or length(reason) <= 1000),
    -- The time box asked for. A closed set: anything longer is a policy
    -- change, not an exception.
    add column duration text
        constraint approval_requests_duration_chk check (duration is null or duration in ('1h', '1d', '1w')),
    -- The policy the exception would be to. No foreign key: a request
    -- outlives the policy being deleted or renamed, and still has to say
    -- which one it was about (the console shows the current name if it
    -- still exists).
    add column policy_id uuid,
    add constraint approval_requests_exception_fields_chk check (
        kind <> 'exception' or (reason is not null and duration is not null)
    );

create table tenant_account_settings (
    tenant_id         uuid primary key references tenants (id) on delete cascade,
    -- Lower-case domains, "company.com" or "*.company.com". A bare domain
    -- covers its subdomains too (eu.company.com belongs to company.com).
    corporate_domains text[] not null default '{}'
        constraint tenant_account_settings_domains_count check (cardinality(corporate_domains) <= 100),
    updated_by        uuid,
    updated_at        timestamptz not null default now()
);

alter table tenant_account_settings enable row level security;
alter table tenant_account_settings force row level security;

create policy tenant_isolation on tenant_account_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_account_settings to dlp_app, dlp_system;
