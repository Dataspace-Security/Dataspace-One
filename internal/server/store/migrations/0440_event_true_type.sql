-- PRD 37: what a file really is. The agent names the type a file's bytes
-- show (internal/extract.TrueType) and whether its name claims something
-- else -- the spreadsheet renamed to holiday.jpg -- and a policy can match
-- on both (policy.FileSel). The event carries them so the incident says
-- what was moved, not what it was called.
--
-- true_type is drawn from a closed vocabulary the agent knows; the check
-- keeps it a short word so nothing an endpoint sends can turn the column
-- into free text. disguised defaults false: an older agent never says, and
-- "not known to be disguised" is what false has always meant here.

alter table events
    add column true_type text
        constraint events_true_type_shape check (true_type is null or true_type ~ '^[a-z0-9]{1,16}$'),
    add column disguised boolean not null default false;

-- The archive takes events by "select *", so it gains the same columns in
-- the same order (events_archive_columns_test).
alter table events_archive
    add column true_type text,
    add column disguised boolean not null default false;
