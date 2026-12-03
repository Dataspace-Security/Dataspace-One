-- Process file names the workspace listed as MCP servers. Matching an
-- event's process to this list does not read the tool-call arguments.

create table mcp_processes (
    tenant_id uuid not null references tenants (id) on delete cascade,
    name text not null,
    primary key (tenant_id, name),
    constraint mcp_processes_name check (char_length(name) between 1 and 128 and position('/' in name) = 0)
);

alter table mcp_processes enable row level security;
alter table mcp_processes force row level security;

create policy tenant_isolation on mcp_processes
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on mcp_processes to dlp_app, dlp_system;
