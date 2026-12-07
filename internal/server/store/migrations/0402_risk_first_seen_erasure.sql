-- risk_first_seen names a person and where they sent data. Subject erasure
-- (DSAR) deletes their rows, so the app roles need DELETE.
grant delete on risk_first_seen to dlp_app, dlp_system;
