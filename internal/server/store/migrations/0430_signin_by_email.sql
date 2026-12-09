-- Email-first sign-in finds a person's workspace from their own address when
-- its domain is not verified to one (SignInWorkspacesForEmail,
-- PendingCodeWorkspace). users is unique on (tenant_id, email), which cannot
-- serve a look-up by address alone, and the open-invitation index is per
-- tenant; these make both one index probe.
create index if not exists users_email_lookup on users (email);
create index if not exists invitations_open_email_lookup on invitations (lower(email))
    where accepted_at is null and revoked_at is null;
