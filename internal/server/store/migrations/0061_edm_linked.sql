-- Whether a dataset's index also holds a token for every pair of values from
-- one row, so a match can require its values to come from the same record.
--
-- An index built before this, or too large for its pair tokens to fit, is
-- unlinked: it matches any two indexed values on a line, which is what every
-- index did until now. Existing rows default to false and keep matching that
-- way until the tenant re-uploads; nothing about them is reinterpreted.
alter table edm_datasets add column if not exists linked boolean not null default false;
