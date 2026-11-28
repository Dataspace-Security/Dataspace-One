-- events.unverified_mailbox: a sending mailbox the reporter claimed and could
-- not verify.
--
-- The Outlook add-in authenticates with one token per tenant, and that token
-- is in the manifest every mailbox loads. Any member of staff can read it and
-- post a check naming any mailbox. Until now that claimed address became the
-- event's actor_user -- and so the user an incident was opened against: a
-- forged sender put a real colleague in the incident queue.
--
-- The claim is now recorded here, beside the event, and actor_user is left
-- empty (internal/server/mailcheck). Null for every agent event.
--
-- The column is personal data like actor_user, so DSAR erasure needs to blank
-- it: the same narrow column-update grant 0038 gave actor_user, and nothing
-- else on events becomes writable.
alter table events add column unverified_mailbox text;

create index events_unverified_mailbox_idx on events (tenant_id, unverified_mailbox)
    where unverified_mailbox is not null;

grant update (unverified_mailbox) on events to dlp_app;
