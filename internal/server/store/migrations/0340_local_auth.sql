-- G-100: Local email+password accounts
-- Adds password_hash to users for private-install local authentication.
-- The column is nullable: SaaS tenants never use it; private installs fill
-- it in through the setup-admin bootstrap path.

alter table users add column if not exists password_hash bytea;

-- Only the dssone-app role (the app pool) needs to write hashes; the policy
-- above already allows the principal to update their own row.
grant update (password_hash) on users to dlp_app;
