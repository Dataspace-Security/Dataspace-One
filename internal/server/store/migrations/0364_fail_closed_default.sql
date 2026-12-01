-- Opt-in only. ADR-0004: fail closed is never the default. An owner turns
-- this on; an upgrade does not. The kernel's own timeout still allows the
-- operation: that limit is in the driver, not in this column.

alter table server_settings
    add column if not exists fail_closed_blocking boolean not null default false;
