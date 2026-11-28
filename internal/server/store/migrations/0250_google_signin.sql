-- 0250: the shared "Sign in with Google" (2026-11-29).
--
-- One Google OAuth client for the whole deployment, configured by the
-- platform operator (DLP_GOOGLE_CLIENT_ID / DLP_GOOGLE_CLIENT_SECRET). A
-- workspace takes part only when an owner or admin turns it on here: the
-- default is off, so an upgrade opens no new way into any workspace.
--
-- Its own table rather than a column on tenant_identity_settings, whose
-- writer replaces every column at once: this switch is saved on its own,
-- with its own step-up and audit row (signin.google_allowed).
create table tenant_google_signin (
    tenant_id  uuid primary key references tenants (id) on delete cascade,
    allowed    boolean     not null default false,
    updated_by uuid,
    updated_at timestamptz not null default now()
);

alter table tenant_google_signin enable row level security;
alter table tenant_google_signin force row level security;

create policy tenant_isolation on tenant_google_signin
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_google_signin to dlp_app, dlp_system;
