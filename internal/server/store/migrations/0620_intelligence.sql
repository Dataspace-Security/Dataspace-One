-- PRD Part H, P3: intelligence and optimisation (internal/server/insights).
--
-- Deterministic analytics over the workspace's own records. Nothing in these
-- tables is read by enforcement: a finding is something for a person to look
-- at, and a remediation proposal is a draft that the approval engine holds
-- until someone decides it (Rule 14). The behaviour indicators kept here are
-- for human review only (Rule 23).

-- Internet-facing devices. Set by an administrator on the device; the
-- insights also treat a device as internet-facing when a cloud discovery
-- source reports a public address for the same host, without writing it
-- here (the flag is the administrator's statement, the cloud match is ours).
alter table devices
    add column internet_facing        boolean not null default false,
    add column internet_facing_set_at timestamptz;

-- EPSS over time, for the exploit-maturity trend. patch_cve_scores keeps
-- only the current score; every import now also leaves one row per CVE per
-- day here, written by a trigger so no import path can forget it.
create table patch_cve_score_history (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    cve_id     text not null check (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    day        date not null,
    epss       numeric(6,5) check (epss is null or (epss >= 0 and epss <= 1)),
    cvss_score numeric(4,1) check (cvss_score is null or (cvss_score >= 0 and cvss_score <= 10)),
    primary key (tenant_id, cve_id, day)
);

alter table patch_cve_score_history enable row level security;
alter table patch_cve_score_history force row level security;
create policy tenant_isolation on patch_cve_score_history
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_cve_score_history to dlp_app, dlp_system;

create or replace function patch_cve_score_history_record() returns trigger
language plpgsql as $$
begin
    insert into patch_cve_score_history (tenant_id, cve_id, day, epss, cvss_score)
    values (new.tenant_id, new.cve_id, (new.scored_at at time zone 'UTC')::date, new.epss, new.cvss_score)
    on conflict (tenant_id, cve_id, day)
        do update set epss = excluded.epss, cvss_score = excluded.cvss_score;
    return new;
end
$$;

create trigger patch_cve_scores_history
    after insert or update of epss, cvss_score, scored_at on patch_cve_scores
    for each row execute function patch_cve_score_history_record();

-- The scores already imported are the first point of each history.
insert into patch_cve_score_history (tenant_id, cve_id, day, epss, cvss_score)
select tenant_id, cve_id, (scored_at at time zone 'UTC')::date, epss, cvss_score
from patch_cve_scores
on conflict do nothing;

-- Findings of the analytics: behaviour indicators, platform anomalies, fleet
-- optimisation recommendations and data-at-rest observations. One row per
-- (area, dedupe_key): a re-run refreshes last_seen and the explanation and
-- keeps the person's acknowledgement or dismissal, so a dismissed finding is
-- not raised again until its key changes (a new day, a new subject).
create table insight_findings (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    area          text not null check (area in ('behaviour', 'platform', 'optimization', 'discovery')),
    kind          text not null check (char_length(kind) between 1 and 64),
    subject_kind  text not null default '' check (char_length(subject_kind) <= 32),
    subject_id    text not null default '' check (char_length(subject_id) <= 300),
    subject_label text not null default '' check (char_length(subject_label) <= 300),
    severity      text not null check (severity in ('info', 'low', 'medium', 'high')),
    score         double precision not null default 0,
    title         text not null check (char_length(title) between 1 and 300),
    -- {summary, contributors: [{name, value, detail}], ...}: the arithmetic,
    -- so a reader can check the finding rather than trust it.
    explanation   jsonb not null default '{}'::jsonb,
    dedupe_key    text not null check (char_length(dedupe_key) between 1 and 400),
    status        text not null default 'open'
        check (status in ('open', 'acknowledged', 'dismissed', 'resolved')),
    status_note   text not null default '' check (char_length(status_note) <= 1000),
    status_by     uuid,
    status_at     timestamptz,
    first_seen    timestamptz not null default now(),
    last_seen     timestamptz not null default now(),
    notified_at   timestamptz,
    unique (tenant_id, id),
    unique (tenant_id, area, dedupe_key),
    foreign key (tenant_id, status_by) references users (tenant_id, id) on delete set null (status_by)
);

create index insight_findings_list on insight_findings (tenant_id, area, status, last_seen desc);

alter table insight_findings enable row level security;
alter table insight_findings force row level security;
create policy tenant_isolation on insight_findings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on insight_findings to dlp_app, dlp_system;

-- Risk-based remediation proposals. A rule writes a draft (R1); nothing
-- runs from this table. Submitting files a request with the approval
-- engine (approval_request_id); its decision is copied back here. An
-- approved proposal is applied by a person through the action's own page,
-- which keeps that page's own permission and step-up checks.
create table remediation_proposals (
    id                  uuid primary key,
    tenant_id           uuid not null references tenants (id) on delete cascade,
    rule                text not null check (char_length(rule) between 1 and 64),
    action              text not null check (char_length(action) between 1 and 64),
    risk_level          text not null check (risk_level in ('R1', 'R2', 'R3', 'R4')),
    title               text not null check (char_length(title) between 1 and 300),
    -- The signal that fired the rule and the action's parameters.
    detail              jsonb not null default '{}'::jsonb,
    target_kind         text not null default '' check (char_length(target_kind) <= 32),
    target_id           text not null default '' check (char_length(target_id) <= 300),
    target_label        text not null default '' check (char_length(target_label) <= 300),
    recovery_plan       text not null default '' check (char_length(recovery_plan) <= 4000),
    status              text not null default 'proposed'
        check (status in ('proposed', 'submitted', 'approved', 'rejected', 'applied', 'dismissed')),
    approval_request_id uuid,
    dedupe_key          text not null check (char_length(dedupe_key) between 1 and 400),
    note                text not null default '' check (char_length(note) <= 2000),
    decided_by          uuid,
    decided_at          timestamptz,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    unique (tenant_id, id),
    unique (tenant_id, dedupe_key),
    -- An R3 or R4 proposal can only be approved or applied through a
    -- request the approval engine decided.
    constraint remediation_proposals_gated check (
        risk_level in ('R1', 'R2') or status not in ('approved', 'applied') or approval_request_id is not null),
    foreign key (tenant_id, decided_by) references users (tenant_id, id) on delete set null (decided_by)
);

create index remediation_proposals_status on remediation_proposals (tenant_id, status, created_at desc);
create index remediation_proposals_request on remediation_proposals (tenant_id, approval_request_id)
    where approval_request_id is not null;

alter table remediation_proposals enable row level security;
alter table remediation_proposals force row level security;
create policy tenant_isolation on remediation_proposals
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on remediation_proposals to dlp_app, dlp_system;

-- Duplicate detection for endpoint findings: a hash of the bytes the agent
-- read (the whole file when not truncated). Empty from older agents.
alter table discovery_findings
    add column content_sha256 text not null default ''
        constraint discovery_findings_sha256_check check (content_sha256 = '' or content_sha256 ~ '^[0-9a-f]{64}$');
create index discovery_findings_sha256 on discovery_findings (tenant_id, content_sha256)
    where content_sha256 <> '';

-- The platform-anomaly operator alert. Same list as 0520 plus the new kind.
alter table notification_preferences drop constraint if exists notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'incident.secret_match', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended', 'breakglass.requested',
    'device.coverage_gap', 'agent.tamper', 'adaptive.strict_repeat',
    'device.isolated', 'fim.changes', 'remote.unattended',
    'patch.kev', 'rollout.waiting', 'siem.delivery', 'member.joined',
    'change_approval.requested',
    'patch.lost_after_install', 'patch.package_blocked', 'patch.drifted', 'patch.drift_repair_suppressed',
    'patch.compromised_key', 'patch.signature_failure',
    'patch.install_failure', 'patch.health_check_failure', 'patch.rejected_bundle',
    'patch.out_of_support_build', 'patch.stale_acquisition', 'patch.stale_intel',
    'patch.expiring_cert', 'patch.expiring_exception', 'patch.waiting_approval',
    'patch.sign_in_flood', 'patch.recent_reset_approved',
    'dataset.dropped', 'audit.chain_broken', 'ingest.saturated',
    'enforcement.fail_open', 'enforcement.overloaded',
    'device.unmanaged_found',
    'approval.waiting', 'approval.reminder', 'approval.escalated', 'approval.emergency',
    'platform.anomaly'
));
