-- Migration 0356: per-tenant HMAC key for redacted report packs (G-86).
--
-- A redacted pack substitutes hostnames, endpoint ids, IPs and user ids with
-- stable HMAC-SHA-256 pseudonyms. "Stable" means the same value keeps the
-- same pseudonym in every pack a tenant produces, so a regulator can join
-- rows across weekly packs without anyone able to read the names back. That
-- stability needs a long-lived secret, and it must be per-tenant (a
-- deployment-wide key would let one tenant's pseudonyms be guessed against
-- another's) and survive a restart (a key that changes with the process
-- would silently break every cross-pack join at boot).
--
-- The key is sealed under the deployment KEK, exactly like the
-- fingerprint salts (0042) and the uninstall key (0097); it appears in
-- internal/server/store/sealed.go's sealedColumns so a KEK rotation reseals
-- it rather than leaving it unopenable.

create table report_pack_redaction (
    tenant_id   uuid primary key references tenants (id) on delete cascade,
    -- The 32-byte key, sealed under the deployment key (pki.Sealer).
    key_sealed  bytea not null,
    created_at  timestamptz not null default now()
);

alter table report_pack_redaction enable row level security;
alter table report_pack_redaction force row level security;

create policy tenant_isolation on report_pack_redaction
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- The app role reads and creates; replacing a tenant's key in place is a
-- deliberate act the product does not expose, so there is no update.
grant select, insert on report_pack_redaction to dlp_app, dlp_system;
