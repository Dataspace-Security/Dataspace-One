-- 0261: share an existing report pack on demand (RP-2, 2026-11-29).
--
-- Until now a pack link came only from an emailed "link" schedule, which
-- needs a mail relay. An owner or admin can now make an expiring link for
-- any pack in History, copy it and hand it to an auditor, see the links
-- that are live, and revoke one (0224). No mail is involved.
--
-- The same table, the same token handling (only a hash is stored), the same
-- redemption, expiry and revocation, and the same audit trail as emailed
-- links. Two columns say which kind a link is and who made it, so History
-- reads "shared by meera" rather than "sent to" for a link nobody emailed.
-- Existing rows are emailed links.

alter table report_pack_links
    add column if not exists kind text not null default 'email',
    add column if not exists created_by uuid;

alter table report_pack_links drop constraint if exists report_pack_links_kind_chk;
alter table report_pack_links add constraint report_pack_links_kind_chk
    check (kind in ('email', 'shared'));

-- A shared link names who made it; the account may be removed later, and
-- the row (and its audit entries) outlive it.
alter table report_pack_links drop constraint if exists report_pack_links_created_by_fk;
alter table report_pack_links add constraint report_pack_links_created_by_fk
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by);

-- RLS (FORCE plus the tenant policy) and the dlp_app / dlp_system grants are
-- 0213's, table-wide, so they cover the new columns: insert is granted on
-- the table, and dlp_app still cannot update or delete a link except to
-- count a download (0213) or revoke it (0224).
