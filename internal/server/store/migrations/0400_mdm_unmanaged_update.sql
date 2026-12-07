-- ReplaceMDMUnmanaged upserts (on conflict ... do update); without UPDATE every
-- MDM read with an unmatched host failed with permission denied (R1).
grant update on mdm_unmanaged to dlp_app, dlp_system;
