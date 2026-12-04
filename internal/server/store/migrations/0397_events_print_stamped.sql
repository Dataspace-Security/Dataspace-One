-- events.print_stamped: a Windows print-path plugin confirmed the MarkPrint
-- line was drawn on the page (internal/agent/printstamp ACK). False means
-- the page was not stamped — the collector saw the spooler job only, or the
-- stamp failed / the DLL is not loaded. Never invent true from job observation
-- alone; that would claim ink the product cannot prove.

alter table events
    add column if not exists print_stamped boolean not null default false;

alter table events_archive
    add column if not exists print_stamped boolean not null default false;
