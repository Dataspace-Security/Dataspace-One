-- 0631: one place to configure a vCenter or Proxmox connection.
--
-- Two branches each kept their own: connected tools (0580, tool_connections)
-- read VM inventory from vCenter and Proxmox, and infrastructure patching
-- (0600, infra_targets) stored a second address and a second sealed
-- credential for the same managers to remediate clusters. Two copies of a
-- credential to one hypervisor manager is one copy too many to rotate, and
-- an administrator who fixed one would still find the other failing.
--
-- From here a hypervisor target in infrastructure patching names the
-- connected-tool connection it uses (tool_connection_id) and holds no
-- address or credential of its own: the address and the secret are read
-- from the connection. Network devices (FortiGate, PAN-OS, IOS-XE, SSH) are
-- not connected tools and keep theirs.
--
-- Existing hypervisor targets are moved: each becomes a connection (its
-- address as the URL, its user or API token id as the connection's, its
-- sealed credential moved as is -- both tables seal under the deployment
-- key), and the target then points at it. A TLS pin stays on the target,
-- which is where the patching driver reads it.

alter table infra_targets add column tool_connection_id uuid;
alter table infra_targets add constraint infra_targets_tool_connection_fk
    foreign key (tenant_id, tool_connection_id) references tool_connections (tenant_id, id) on delete restrict;
alter table infra_targets alter column secret_sealed drop not null;

-- Migrations bind no tenant, so under FORCE ROW LEVEL SECURITY these would
-- see no rows (0426 explains). Off only inside this transaction.
alter table infra_targets disable row level security;
alter table tool_connections disable row level security;

create temporary table infra_hv_move as
select t.id as target_id, t.tenant_id, gen_random_uuid() as conn_id, t.kind, t.address, t.config,
       t.secret_sealed, t.created_at,
       'infra-' || substr(replace(t.id::text, '-', ''), 1, 12) as conn_name
from infra_targets t
where t.category = 'hypervisor' and t.tool_connection_id is null;

insert into tool_connections (id, tenant_id, kind, name, url, config, secret_sealed, enabled, created_at, updated_at)
select m.conn_id, m.tenant_id, m.kind, m.conn_name, 'https://' || m.address,
       case m.kind when 'proxmox' then jsonb_build_object('token_id', coalesce(m.config ->> 'username', ''))
                   else jsonb_build_object('username', coalesce(m.config ->> 'username', '')) end,
       m.secret_sealed, true, m.created_at, now()
from infra_hv_move m;

update infra_targets t
set tool_connection_id = m.conn_id, secret_sealed = null
from infra_hv_move m
where t.id = m.target_id;

drop table infra_hv_move;

alter table infra_targets enable row level security;
alter table tool_connections enable row level security;

-- A hypervisor target always reads its connection; a network device always
-- has its own credential.
alter table infra_targets add constraint infra_targets_hypervisor_connection_check check (
    (category = 'hypervisor' and tool_connection_id is not null and secret_sealed is null)
    or (category = 'network' and tool_connection_id is null and secret_sealed is not null));
