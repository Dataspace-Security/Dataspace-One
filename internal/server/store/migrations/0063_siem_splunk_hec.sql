-- Splunk HTTP Event Collector as a SIEM destination kind.
--
-- Most bank and insurer SOCs run Splunk and expect a product to deliver
-- through its HEC (a URL and a token) rather than through a generic webhook
-- they would have to write a handler for. The token is stored in the
-- existing secret_sealed column, sealed the same way a webhook's signing
-- secret is. See internal/server/siem/splunk.go.
--
-- Dropping and re-adding a check constraint revalidates existing rows; every
-- existing row is one of the three kinds the new list still contains.

alter table siem_destinations drop constraint siem_destinations_kind_check;
alter table siem_destinations add constraint siem_destinations_kind_check
    check (kind in ('syslog_tcp', 'syslog_tls', 'webhook', 'splunk_hec'));
