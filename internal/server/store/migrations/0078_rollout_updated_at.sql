-- A database-visible "this rollout changed" signal.
--
-- Promoting a ring makes an existing bundle visible to more devices without
-- publishing a new one, so BundleHeadsSince (which watches compiled_at) never
-- sees it. The replica that ran the promotion wakes its own long-polls in
-- process, but an ingest-role replica serving other agents would sit on the old
-- bundle until its long poll expired. The bundle poller now also asks which
-- tenants had a rollout row change since its last tick.
--
-- Why a polled column rather than LISTEN/NOTIFY: LISTEN needs a dedicated,
-- long-lived connection per replica that is outside the pool, does not survive
-- transaction-pooling PgBouncer, and loses notifications across a reconnect.
-- The poller already runs a cheap query every two seconds; one more indexed
-- query costs nothing and has none of those failure modes.
--
-- A trigger rather than application code, so the column covers every writer:
-- promote (AdvanceRollout), complete, halt and supersede on any replica.
alter table policy_rollouts
    add column updated_at timestamptz not null default now();

create function policy_rollouts_touch() returns trigger language plpgsql as $$
begin
    new.updated_at := now();
    return new;
end
$$;

create trigger policy_rollouts_touch
    before update on policy_rollouts
    for each row execute function policy_rollouts_touch();

create index policy_rollouts_updated_idx on policy_rollouts (updated_at);
