-- 0491: the classification lifecycle (PRD 1.4).
--
--   classification_rules     label a file by who or what wrote it: users,
--                            directory groups (the workspace's departments)
--                            and processes. Compiled into the signed bundle
--                            (policy.ClassificationRule); groups are expanded
--                            into their members at publish.
--   classification_settings  one row per workspace: whether a copy keeps its
--                            source's label (label_inheritance, carried in
--                            the bundle), and how many days a label set by
--                            hand stays before it is due for review.
--   file_labels              the current label of each file the server has
--                            heard of, per device and path: from events (what
--                            the agent decided and why) and from the console
--                            (a label set by hand, with who, why and when it
--                            is due for review).
--   label_history            every change to a file's label, append-only:
--                            the event that showed it, or the person who set
--                            it with their justification and, for a
--                            downgrade that needed one, the approval.
--
-- Downgrading a label set by hand needs a justification always, and a second
-- person when the workspace puts label.downgrade behind two-person approval
-- (change_approvals; the action is added to both checks below).

create table if not exists classification_rules (
    id          uuid primary key default gen_random_uuid(),
    tenant_id   uuid not null references tenants (id) on delete cascade,
    name        text not null
        constraint classification_rules_name_len check (char_length(name) between 1 and 200),
    label       text not null
        constraint classification_rules_label_len check (char_length(label) between 1 and 64),
    users       text[] not null default '{}',
    groups      text[] not null default '{}',
    processes   text[] not null default '{}',
    enabled     boolean not null default true,
    created_by  uuid,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),
    constraint classification_rules_scope_check
        check (cardinality(users) + cardinality(groups) + cardinality(processes) > 0),
    unique (tenant_id, id),
    unique (tenant_id, name)
);

create table if not exists classification_settings (
    tenant_id         uuid primary key references tenants (id) on delete cascade,
    label_inheritance boolean not null default false,
    review_days       integer
        constraint classification_settings_review_check check (review_days is null or review_days between 1 and 1825),
    updated_by        uuid,
    updated_at        timestamptz not null default now()
);

create table if not exists file_labels (
    id             uuid primary key default gen_random_uuid(),
    tenant_id      uuid not null references tenants (id) on delete cascade,
    device_id      uuid not null,
    path           text not null
        constraint file_labels_path_len check (char_length(path) <= 4096),
    sha256         text,
    label          text not null default '',
    source         text not null
        constraint file_labels_source_check check (source in ('content', 'floor', 'rule', 'inherited', 'manual')),
    rule_id        text,
    inherited_from text,
    set_by         uuid,
    set_by_email   text,
    justification  text
        constraint file_labels_justification_len check (char_length(justification) <= 2000),
    review_due_at  timestamptz,
    reviewed_at    timestamptz,
    updated_at     timestamptz not null default now(),
    unique (tenant_id, device_id, path),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index if not exists file_labels_sha_idx on file_labels (tenant_id, sha256) where sha256 is not null;
create index if not exists file_labels_review_idx on file_labels (tenant_id, review_due_at) where review_due_at is not null;

create table if not exists label_history (
    id                 uuid primary key default gen_random_uuid(),
    tenant_id          uuid not null references tenants (id) on delete cascade,
    device_id          uuid not null,
    path               text not null,
    sha256             text,
    from_label         text,
    to_label           text not null,
    source             text not null
        constraint label_history_source_check check (source in ('content', 'floor', 'rule', 'inherited', 'manual', 'review')),
    rule_id            text,
    inherited_from     text,
    event_id           uuid,
    actor_id           uuid,
    actor              text not null default 'agent',
    justification      text
        constraint label_history_justification_len check (char_length(justification) <= 2000),
    change_approval_id uuid,
    occurred_at        timestamptz not null,
    recorded_at        timestamptz not null default now(),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index if not exists label_history_path_idx on label_history (tenant_id, device_id, path, occurred_at desc);
create index if not exists label_history_sha_idx on label_history (tenant_id, sha256, occurred_at desc) where sha256 is not null;

do $$
declare
    t text;
begin
    foreach t in array array['classification_rules', 'classification_settings', 'file_labels', 'label_history']
        loop
            execute format('alter table %I enable row level security', t);
            execute format('alter table %I force row level security', t);
            execute format('drop policy if exists tenant_isolation on %I', t);
            execute format($p$
                create policy tenant_isolation on %I
                    using (tenant_id = app_current_tenant())
                    with check (tenant_id = app_current_tenant())
                $p$, t);
            execute format('grant select, insert, update, delete on %I to dlp_app, dlp_system', t);
        end loop;
end
$$;

-- History is history: written, read, never rewritten by the application.
revoke update, delete on label_history from dlp_app;

-- label.downgrade joins the actions a workspace can put behind a second
-- person, appended to both action checks the 0217 way.
do $$
declare
    def    text;
    tbl    text;
    cname  text;
    act    constant text := 'label.downgrade';
begin
    foreach tbl in array array['change_approvals', 'change_approval_settings'] loop
        cname := tbl || '_action_check';
        select pg_get_constraintdef(c.oid) into def
        from pg_constraint c
        where c.conrelid = tbl::regclass and c.conname = cname;
        if def is null then
            raise exception '% not found', cname;
        end if;
        if position(act in def) = 0 then
            execute format('alter table %I drop constraint %I', tbl, cname);
            execute format('alter table %I add constraint %I ', tbl, cname)
                || replace(def, 'ARRAY[', 'ARRAY[' || quote_literal(act) || '::text, ');
        end if;
    end loop;
end $$;
