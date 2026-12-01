-- 0280: approval policy per tenant.
--
-- A tenant configures how many distinct approvers a package needs per severity,
-- whether the person who approved may not deploy it (separation of duties), and
-- per-severity deadlines from vendor release to required install (hours; null
-- means no deadline for that severity).

alter table patch_settings
    add column if not exists approval_min_approvers        integer not null default 1
        check (approval_min_approvers between 1 and 10),
    add column if not exists approval_separation_of_duties  boolean not null default false,
    add column if not exists approval_deadline_low          integer
        check (approval_deadline_low is null or approval_deadline_low between 1 and 2160),
    add column if not exists approval_deadline_medium       integer
        check (approval_deadline_medium is null or approval_deadline_medium between 1 and 2160),
    add column if not exists approval_deadline_high         integer
        check (approval_deadline_high is null or approval_deadline_high between 1 and 2160),
    add column if not exists approval_deadline_critical     integer
        check (approval_deadline_critical is null or approval_deadline_critical between 1 and 2160);
