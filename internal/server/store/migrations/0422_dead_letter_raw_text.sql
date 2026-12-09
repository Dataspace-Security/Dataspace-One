-- jsonb refuses the \u0000 escape, so one event carrying it made the whole
-- batch's dead letters fail to store, and those refused events were lost.
-- Kept as text: the payload exactly as the agent sent it, for replay.
alter table dead_letter_events alter column raw type text using raw::text;
