-- LogScale's HTTP Event Collector. Same event body as Splunk HEC, a
-- different path and a bearer token. The check has to name it or a save
-- is refused by the database.

alter table siem_destinations drop constraint siem_destinations_kind_check;
alter table siem_destinations add constraint siem_destinations_kind_check
    check (kind in ('syslog_tcp', 'syslog_tls', 'webhook', 'splunk_hec', 'logscale_hec', 'sentinel'));
