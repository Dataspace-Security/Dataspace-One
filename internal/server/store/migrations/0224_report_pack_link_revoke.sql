-- 0224: report-pack links can be revoked (gaps security L4).
--
-- A link sent to the wrong person used to stay live, with unlimited
-- downloads, until it expired (up to 30 days). An owner or admin can now
-- revoke it: the link stops working at once and the revocation is audited.
-- The row is kept, so the History still says whom it was sent to, how often
-- it was used, and when and by whom it was revoked.

alter table report_pack_links
    add column if not exists revoked_at timestamptz,
    add column if not exists revoked_by uuid;

grant update (revoked_at, revoked_by) on report_pack_links to dlp_app;
