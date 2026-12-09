-- PRD 33: unmanaged device discovery and coverage.
--
-- Every machine a source knows about -- the directory, the MDM, the cloud
-- accounts, the DHCP server, the network as an agent sees it -- is one row
-- per (source, source_ref). Matching is live, not stored: a row whose
-- host_key (the short hostname, lower case, no domain) is a live enrolled
-- device's is that device; one that matches nothing is a machine with no
-- agent, which is the number this feature exists to show. Several sources
-- naming one machine count once (the estate groups by host_key).
--
-- state is what the workspace decided about an unmatched machine: 'new',
-- 'deploy_requested' (someone is putting the agent on it), or 'dismissed'
-- (a printer, a machine that is not ours) with a reason. Dismissed rows are
-- left out of the estate.
create table discovered_assets (
    id uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    source text not null
        check (source in ('csv', 'intune', 'jamf', 'entra', 'azure', 'aws', 'gcp', 'network')),
    source_ref text not null check (char_length(source_ref) between 1 and 300),
    hostname text not null default '' check (char_length(hostname) <= 255),
    host_key text not null default '' check (char_length(host_key) <= 255),
    os text not null default '' check (char_length(os) <= 100),
    ip_address text not null default '' check (char_length(ip_address) <= 64),
    mac_address text not null default '' check (char_length(mac_address) <= 32),
    department text not null default '' check (char_length(department) <= 200),
    location text not null default '' check (char_length(location) <= 200),
    first_seen_at timestamptz not null,
    last_seen_at timestamptz not null,
    state text not null default 'new' check (state in ('new', 'deploy_requested', 'dismissed')),
    state_reason text not null default '' check (char_length(state_reason) <= 500),
    state_by uuid,
    state_at timestamptz,
    unique (tenant_id, source, source_ref)
);

create index discovered_assets_host on discovered_assets (tenant_id, host_key);
create index discovered_assets_state on discovered_assets (tenant_id, state);

-- The other side of the match: an enrolled device's short hostname.
create index devices_host_key on devices (tenant_id, lower(split_part(hostname, '.', 1)))
    where retired_at is null;

alter table discovered_assets enable row level security;
alter table discovered_assets force row level security;

create policy tenant_isolation on discovered_assets
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on discovered_assets to dlp_app, dlp_system;

-- The notice for newly found machines with no agent.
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
    'device.unmanaged_found'
));
