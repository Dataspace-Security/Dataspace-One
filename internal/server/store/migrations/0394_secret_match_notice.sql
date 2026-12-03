-- Let a person subscribe to the secret-shaped match notice.
-- The matched text is not stored on the notification.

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
    'enforcement.fail_open', 'enforcement.overloaded'
));
