-- A written account after a status incident is resolved. Not a response-time promise.

alter table status_incidents
    add column postmortem text not null default '';

alter table status_incidents
    add constraint status_incidents_postmortem_len
        check (char_length(postmortem) <= 4000);
