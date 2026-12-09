-- PRD 2.4 and 37: what the print gate knew about a job. print_pages is the
-- job's pages times copies (0: the endpoint could not count them, which is
-- what every older agent and every job off the print channel says);
-- print_virtual is a queue that writes a file instead of paper (Microsoft
-- Print to PDF, the XPS writer, CUPS-PDF). Ingest keeps both off every other
-- channel, and the check keeps a page count a page count.

alter table events
    add column print_pages integer not null default 0
        constraint events_print_pages_range check (print_pages between 0 and 1000000),
    add column print_virtual boolean not null default false;

-- The archive takes events by "select *", so it gains the same columns in
-- the same order (events_archive_columns_test).
alter table events_archive
    add column print_pages integer not null default 0,
    add column print_virtual boolean not null default false;
