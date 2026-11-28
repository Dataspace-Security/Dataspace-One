-- 0152: whether the account a destination was signed in with was personal or
-- corporate (GA15).
--
-- The endpoint has decided this since destination.account shipped: the
-- browser extension and the cloud-sync collector classify the account against
-- the tenant's corporate domains (policy.ClassifyAccount) and policies match
-- on it. It was never reported, so an analyst reading "Dropbox" could not
-- tell the company's Dropbox Business from a personal one -- the first thing
-- they ask. Agents now send it (protocol.Destination.Account); older agents
-- do not, and their events keep null, shown as nothing rather than guessed.
--
-- events is partitioned (0076): adding a column to the parent adds it to
-- every partition, and the archive (0133) takes rows by column name.

alter table events add column if not exists destination_account text
    constraint events_destination_account_check
        check (destination_account is null or destination_account in ('personal', 'corporate'));
alter table events_archive add column if not exists destination_account text;
