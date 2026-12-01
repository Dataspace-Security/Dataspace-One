-- Migration 0325: add kind_class and acknowledgement to notifications, and
-- extend the notification_preferences kind check with the new patch alert kinds.

-- kind_class classifies each notification as 'condition' or 'event'.
-- Condition alerts auto-close when the condition clears; event alerts need
-- human acknowledgement.
alter table notifications add column if not exists kind_class text not null default 'event'
    constraint notifications_kind_class_check check (kind_class in ('condition', 'event'));

-- Event acknowledgement state.
alter table notifications add column if not exists acknowledged_at timestamptz;
alter table notifications add column if not exists acknowledged_by uuid;

create index if not exists notifications_kind_class_idx
    on notifications (tenant_id, kind_class, created_at desc)
    where kind_class = 'condition';

-- Extend the preference check to include the new patch alert kinds.
alter table notification_preferences drop constraint if exists notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended', 'breakglass.requested',
    'device.coverage_gap', 'agent.tamper', 'adaptive.strict_repeat',
    'device.isolated', 'fim.changes', 'remote.unattended',
    'patch.kev', 'rollout.waiting', 'siem.delivery', 'member.joined',
    'change_approval.requested',
    'patch.lost_after_install', 'patch.compromised_key', 'patch.signature_failure',
    'patch.install_failure', 'patch.health_check_failure', 'patch.rejected_bundle',
    'patch.out_of_support_build', 'patch.stale_acquisition', 'patch.stale_intel',
    'patch.expiring_cert', 'patch.expiring_exception', 'patch.waiting_approval',
    'patch.sign_in_flood', 'patch.recent_reset_approved'
));

-- Add SMS to the notification_routes kind check constraint.
alter table notification_routes drop constraint if exists notification_routes_kind_check;
alter table notification_routes add constraint notification_routes_kind_check check (kind in ('slack', 'teams', 'email', 'webhook', 'pagerduty', 'sms'));
