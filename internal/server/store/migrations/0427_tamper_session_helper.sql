-- A tamper report for the Windows clipboard helper (ADR 0021): dssone-session
-- ended while its person was still signed in, or did not start when the
-- service started it. Without it the clipboard is not watched in that session.
alter table device_tamper_reports drop constraint device_tamper_reports_kind_check;
alter table device_tamper_reports add constraint device_tamper_reports_kind_check check (kind in (
    'config_tampered', 'uninstall_refused', 'uninstall_authorized', 'service_tampered',
    'session_helper_missing'));
