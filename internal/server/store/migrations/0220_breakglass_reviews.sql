-- 0220: break-glass review sign-off (GC7, the review half).
--
-- An ended elevation grant is looked at afterwards by somebody else: an
-- owner or administrator who did not hold it records that they reviewed
-- what was done with it, with a note. One review per grant -- the first
-- reviewer's sign-off is the record; a second is refused, not stacked. The
-- review is also an audit row (break_glass.review), appended through the
-- hash-chained helper; this table is what the console lists and counts.
--
-- A separate table rather than columns on break_glass_grants: the grant row
-- is written by the activation and end paths (and their audit rows in the
-- same transaction), and the review is a later, independent act by a
-- different person.

create table if not exists break_glass_reviews (
    tenant_id    uuid not null references tenants (id) on delete cascade,
    grant_id     uuid not null,
    reviewed_by  uuid,
    reviewer_email text not null default '',
    reviewed_at  timestamptz not null default now(),
    note         text not null
        constraint break_glass_reviews_note_len check (length(btrim(note)) between 1 and 2000),

    primary key (tenant_id, grant_id),
    foreign key (tenant_id, grant_id) references break_glass_grants (tenant_id, id) on delete cascade,
    foreign key (tenant_id, reviewed_by) references users (tenant_id, id) on delete set null (reviewed_by)
);

alter table break_glass_reviews enable row level security;
alter table break_glass_reviews force row level security;

drop policy if exists tenant_isolation on break_glass_reviews;
create policy tenant_isolation on break_glass_reviews
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on break_glass_reviews to dlp_app, dlp_system;
