-- GA18: the policies that apply to me, in plain words, and the notice in
-- the languages an administrator wrote it in.
--
-- # policy_employee_explanations
--
-- One plain-language paragraph per policy, written by an administrator for
-- the people the policy affects: why it exists and what to do instead. It
-- lives beside the policy, not in its versioned document, for the same
-- reason the name and the enabled flag do (store.UpdatePolicy): rewording
-- the explanation is not a rule change, and must not publish a new bundle.
-- My activity shows it under the policy's name; with none written, the page
-- says so instead of inventing one.
--
-- # tenant_notice_translations
--
-- The employee notice in another language, as an administrator entered it.
-- No machine translation: a translated notice is a statement the company
-- makes to its staff, so a person writes it. Keyed by language code from a
-- closed list (api/notice_translations.go); English stays the shipped text
-- plus the tenant's own paragraph (tenant_notice_settings).

create table if not exists policy_employee_explanations (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    policy_id  uuid not null,
    body       text not null
        constraint policy_employee_explanations_len
            check (char_length(body) between 1 and 1000),
    updated_by uuid,
    updated_at timestamptz not null default now(),

    primary key (tenant_id, policy_id),
    foreign key (tenant_id, policy_id) references policies (tenant_id, id) on delete cascade,
    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);

create table if not exists tenant_notice_translations (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    lang       text not null
        constraint tenant_notice_translations_lang_chk check (lang ~ '^[a-z]{2,3}$'),
    body       text not null
        constraint tenant_notice_translations_len
            check (char_length(body) between 1 and 2000),
    updated_by uuid,
    updated_at timestamptz not null default now(),

    primary key (tenant_id, lang),
    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);

do $$
declare
    t text;
begin
    foreach t in array array['policy_employee_explanations', 'tenant_notice_translations']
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
