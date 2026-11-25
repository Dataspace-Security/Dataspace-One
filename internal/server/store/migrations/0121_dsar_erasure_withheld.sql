-- 0121: what a legal hold kept from a DSAR erasure.
--
-- Held data is exempt from erasure: while a legal hold (0120) is in force,
-- EraseSubjectDataBy leaves incidents, their notes, the events behind them
-- and the employee reports on those events as they are, and erases the rest.
-- The erasure record has to say so -- which rows were left and why -- or a
-- later reader takes a partial erasure for a complete one.
--
-- A column rather than keys inside counts: counts is a flat name -> number
-- object that the DSAR export reads back as one. Null when no hold applied.
-- The table's tenant isolation, RLS and grants (0110) cover the new column.

alter table dsar_erasures
    add column withheld jsonb
        constraint dsar_erasures_withheld_chk check (withheld is null or jsonb_typeof(withheld) = 'object');
