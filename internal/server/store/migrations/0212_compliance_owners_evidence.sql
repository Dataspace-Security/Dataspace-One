-- 0212: compliance control owners and outside evidence (gaps-p8, GB9).
--
-- Two things the Compliance page draws that the data did not carry.
--
-- 1. compliance_control_owners. One member of the workspace answers for a
--    control: the person a gap is chased with and the name an auditor is
--    given. Keyed by framework and control ref, because a ref is only
--    unique within its framework. The owner must be a user of the same
--    tenant (the composite foreign key), and leaving the workspace clears
--    the assignment rather than leaving a dangling name.
--
-- 2. compliance_evidence. Documents uploaded for the controls this product
--    cannot see (status "manual"): a board-approved policy, a signed
--    training register. Stored here, in the tenant's own rows under RLS, so
--    one workspace can never read another's files. An uploaded document
--    does not change a control's status -- nothing in the product checked
--    it -- it is listed beside the control and in the report pack as
--    outside evidence on file.

create table compliance_control_owners (
    tenant_id    uuid not null references tenants (id) on delete cascade,
    framework_id text not null
        constraint compliance_control_owners_framework_len check (char_length(framework_id) between 1 and 64),
    control_ref  text not null
        constraint compliance_control_owners_ref_len check (char_length(control_ref) between 1 and 64),
    owner_id     uuid not null,
    assigned_by  uuid,
    assigned_at  timestamptz not null default now(),

    primary key (tenant_id, framework_id, control_ref),
    foreign key (tenant_id, owner_id) references users (tenant_id, id) on delete cascade,
    foreign key (tenant_id, assigned_by) references users (tenant_id, id) on delete set null (assigned_by)
);

create index compliance_control_owners_owner_idx on compliance_control_owners (tenant_id, owner_id);

create table compliance_evidence (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    framework_id text not null
        constraint compliance_evidence_framework_len check (char_length(framework_id) between 1 and 64),
    control_ref  text not null
        constraint compliance_evidence_ref_len check (char_length(control_ref) between 1 and 64),
    filename     text not null
        constraint compliance_evidence_filename_len check (char_length(filename) between 1 and 200),
    content_type text not null
        constraint compliance_evidence_type_len check (char_length(content_type) between 1 and 100),
    -- The API caps uploads at 10 MiB; the database refuses anything larger
    -- whatever the caller.
    size_bytes   integer not null
        constraint compliance_evidence_size_chk check (size_bytes between 1 and 10485760),
    sha256       bytea not null,
    content      bytea not null,
    note         text not null default ''
        constraint compliance_evidence_note_len check (char_length(note) <= 500),
    uploaded_by  uuid,
    uploaded_at  timestamptz not null default now(),

    unique (tenant_id, id),
    foreign key (tenant_id, uploaded_by) references users (tenant_id, id) on delete set null (uploaded_by)
);

create index compliance_evidence_control_idx
    on compliance_evidence (tenant_id, framework_id, control_ref, uploaded_at desc);

do $$
declare
    t text;
begin
    foreach t in array array['compliance_control_owners', 'compliance_evidence']
        loop
            execute format('alter table %I enable row level security', t);
            execute format('alter table %I force row level security', t);
            execute format($p$
                create policy tenant_isolation on %I
                    using (tenant_id = app_current_tenant())
                    with check (tenant_id = app_current_tenant())
                $p$, t);
            execute format('grant select, insert, update, delete on %I to dlp_app, dlp_system', t);
        end loop;
end
$$;

-- A document is replaced by uploading a new one, never edited in place.
revoke update on compliance_evidence from dlp_app;
