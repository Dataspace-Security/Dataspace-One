# Data model

## 1. Tenant isolation

Shared schema, shared tables, **PostgreSQL row-level security**. Every tenant-scoped table
carries `tenant_id uuid not null` and an RLS policy keyed to a session variable set by the
connection pool from the authenticated principal — never from a request parameter.

```sql
alter table incidents enable row level security;

create policy tenant_isolation on incidents
  using (tenant_id = current_setting('app.tenant_id')::uuid);
```

Why not schema-per-tenant or database-per-tenant: migrations across 500 schemas are a
recurring operational tax, and connection-pool fragmentation gets bad fast. RLS puts the
boundary in the database where a missing `WHERE` clause cannot leak data.

**Test gate:** an integration test suite runs every read path as tenant A while tenant B's
data exists, and fails the build on any cross-tenant row. This test is written before the
first API handler.

In the private edition, RLS is still on, with exactly one tenant row. Same code path, so
the multi-tenant path is the tested one.

## 2. PostgreSQL — core entities

```text
tenants ──┬── users ──── user_roles ──── roles ──── role_permissions
          │
          ├── device_groups ──── devices ──── device_health
          │                         │
          │                         └──── device_certificates
          │
          ├── labels (classification hierarchy, ranked)
          │
          ├── detectors (built-in + tenant custom)
          │      └── detector_versions
          │
          ├── policies ──── policy_versions ──── policy_exceptions
          │      └── policy_bundles (compiled, signed, per device_group)
          │
          ├── incidents ──┬── incident_events   (n events → 1 incident)
          │               ├── incident_notes
          │               └── incident_assignments
          │
          ├── discovery_jobs ──── discovery_findings ──── data_inventory
          │
          ├── compliance_frameworks ──── controls ──── control_mappings
          │                                    └──── evidence_items
          │
          └── audit_log   (append-only; see §4)
```

Key column notes:

- **IDs:** ULIDs stored as `uuid`. Sortable by creation time, no coordination, and they
  don't leak volume the way sequential integers do.
- **`devices.machine_id`** unique per tenant — the reinstall-dedupe key.
- **`policy_versions`** is immutable. Editing a policy writes a new version; incidents
  reference the exact version that produced them, forever. An auditor asking "what rule was
  in force on 12 March" must get a real answer.
- **`policy_bundles.signature`**, `.version` (monotonic per tenant), `.device_group_id`.
- **`incidents`** carries `first_seen`, `last_seen`, `event_count`, and a `dedupe_key` so
  that one user copying 400 files produces one incident, not 400. Getting this wrong makes
  the console unusable on day one of a real deployment.

## 3. OpenSearch — events

Time-based indices, one alias per tenant: `dlp-events-{tenant}-{yyyy.MM}`.

- Tenant isolation via alias + filtered role, so a query cannot span tenants.
- ILM: hot 30 d → warm 90 d → cold/searchable-snapshot to object storage → delete at the
  tenant's retention setting (default 400 d, to cover a 13-month audit window).
- Postgres holds incidents and everything a human curates; OpenSearch holds the raw event
  firehose and everything analytical. **Incidents never live only in OpenSearch** — they
  are transactional records with workflow state.

## 4. Audit log

Separate append-only table, no `UPDATE` or `DELETE` grant for the application role.
Every admin action: policy change (with a diff), exception grant, evidence view, role
change, export, agent uninstall, retention change.

Each row carries a hash chained to the previous row's hash (`prev_hash`, `row_hash`) so
that tampering is detectable. This is cheap to build now and is directly what SOC 2 and
DPDP auditors ask to see; retrofitting it later means the history before the retrofit is
worthless as evidence.

## 5. Retention and deletion

Per-tenant, per-data-class retention settings, enforced by a scheduled job:

| Class | Default | Notes |
| --- | --- | --- |
| Raw events | 400 days | Tenant-configurable, 30 d floor |
| Incidents | 7 years | Regulated customers will ask for this |
| Match evidence | 90 days | Shorter by default *on purpose* — it's the most sensitive thing we hold |
| Quarantined files | 180 days, then secure delete | |
| Audit log | 7 years | Not tenant-shortenable below the compliance floor |

A DLP product that hoards sensitive data forever is itself a breach waiting to happen, and
DPDP's storage-limitation expectations apply to us as much as to our customers. Deletion is
a feature we sell, not an afterthought.
