# Servers and infrastructure patching

Patching what a laptop patch tool does not reach: clustered servers that must stay in
service while they are patched, databases, web servers and middleware, CPU microcode,
hypervisors, and network devices such as firewalls and switches.

PRD items 13 (servers, commit e943b308, migration 0572) and 7.10, 7.11, 7.14, 7.15, 7.16
(infrastructure patching, `internal/server/infrapatch`, migration 0600). Part of the
Patcher product.

## Status

| Status | Items |
| --- | --- |
| Shipped | 8 |
| Partial | 2 |
| Not started | 0 |

## Servers

### `[x]` Server inventory and dependencies
Devices tagged as servers, their clusters and their listening ports. Dependencies are
either declared by you or observed: a server's outbound connections to an address and port
that another enrolled device listens on (servers only).

### `[x]` Clusters and rolling runs
A cluster has a member order, a minimum number of members kept in service, health checks,
and drain and undrain hooks. The hooks are library scripts below the high tier, run on the
member, for example to call HAProxy's runtime API, an NGINX upstream API or an F5 pool.
A rolling run patches one member at a time through one approved deployment, in dependency
order (a server restarts before the servers that need it): wait until enough members are
healthy, drain, install, check, return to service. It pauses on any failure.

### `[x]` Health checks
Besides the existing checks: a process is running, a local URL answers (`http_ok`), and a
database accepts a connection (`db_connect`: PostgreSQL, MySQL, Redis; no credentials).

## Infrastructure updates

### `[x]` One change model for all five kinds
Every infrastructure change names a maintenance window, a reason, and a declared recovery
with its limitations (no universal rollback is claimed). A second person, signed in,
approves it: never the requester and never an API token. It runs only inside the window,
does the first unit alone and waits for an operator before the rest, stops at a failed step
pointing at the declared recovery, and audits every step. Host steps are library scripts
pinned to the approved version and digest, sent as signed script jobs. Vendor content is
fetched by the device or appliance from the vendor; the server never holds an image.

### `[x]` Databases (7.10)
The agent inventories PostgreSQL, MySQL, MariaDB, MongoDB, Redis and SQL Server. Versions
are compared with your advisory catalogue (entered by hand or imported as a feed document)
as current, missing a security release, or not judged. A database cluster declares its
primary, replicas and order; a change runs a pre-check (recent verified backup, replication
health, disk space), the patch, a post-check and a version check per server, replicas
first, then your declared failover script, then the primary.

### `[x]` Web servers and middleware (7.11)
Nginx, Apache httpd, HAProxy, Envoy, Tomcat, Kafka, RabbitMQ and IIS. A patch script for
Nginx, httpd, HAProxy or Envoy is refused unless it runs that product's configuration test
(`nginx -t`, `apachectl configtest`, `haproxy -c`, Envoy's validate mode). Optional drain
and resume scripts, and an HTTP probe after the change.

### `[x]` CPU microcode (7.14)
The loaded microcode revision per CPU signature, the microcode package and any pending
restart. The verify step waits up to 24 hours, after the restart, for the loaded revision to
reach the target.

### `[x]` Hypervisors and network devices (7.15, 7.16)
- **VMware ESXi** through vCenter: clusters, hosts and their vLCM image versions; a change
  runs vLCM's pre-check (refused without DRS), remediates one host at a time using vLCM's own
  maintenance mode, and requires image compliance after. No licence terms are accepted for
  anyone.
- **Hyper-V**: cluster nodes drained, patched and resumed one at a time by your scripts.
- **Proxmox VE**: each node's running VMs are live-migrated away before its agent upgrades
  it; a running container stops the step.
- **Network devices**: FortiGate (REST, upgrade from FortiGuard), PAN-OS (XML API), Cisco
  IOS-XE (RESTCONF; the upgrade is a guided manual step a person confirms), and any other
  vendor over SSH with read-only commands and a manual upgrade. Every upgrade takes a
  configuration backup before and after, reads the device's version back, and shows a
  masked configuration diff. Credentials are sealed; a TLS certificate or SSH host key is
  pinned.

## Partial

### `[~]` Console forms
Requesting a change, registering a network device and editing the advisory catalogue are
API-only (`POST /api/v1/infra/changes`, `/infra/targets`, `/infra/advisories`). The console
reads, approves, rejects, continues past a gate and halts. No vendor advisory feed is
bundled: the catalogue is yours.

### `[~]` Reach and verification
Devices on private addresses cannot be reached from the multi-tenant service (no relay
through an agent yet); use a self-hosted deployment. There is no built-in HAProxy, NGINX or
F5 client (your hook scripts do it), no SQL Server or Oracle health probe, and F5 and
Juniper have no driver beyond SSH. A halt does not interrupt a step already running. Load-
balancer coordination and dependency-ordered reboots across unrelated servers are not
built. None of this has run against a live cluster, vCenter, Proxmox or network device:
it is tested against fakes of the vendors' documented APIs.

## Where in the console

- **Settings › Servers** (`/settings/servers`): inventory, clusters, dependencies, rolling
  runs and their per-member progress.
- **Devices › Infrastructure updates** (`/infrastructure/database`, `/web`, `/microcode`,
  `/hypervisor`, `/network`): one tab per kind with compliance tiles, inventory with
  fixed-in versions and CVEs, registered devices (read now, back up), and changes with
  step-by-step progress. Needs Patcher.

## API

`GET /api/v1/servers`, `/api/v1/servers/clusters`, `/api/v1/servers/dependencies`,
`/api/v1/servers/rolling-runs` (and `cancel`, `retry`);
`GET /api/v1/infra/summary|inventory|products|clusters|targets|advisories|changes`,
`POST /api/v1/infra/changes`, `POST /api/v1/infra/changes/{id}/{action}`,
`POST /api/v1/infra/targets/{id}/refresh|backups`, `GET /api/v1/infra/backups/diff`.

## Related

- [08-vulnerability-patch-management.md](08-vulnerability-patch-management.md)
- [20-containers-kubernetes-cloud.md](20-containers-kubernetes-cloud.md)
- [16-approvals-workflows.md](16-approvals-workflows.md)
