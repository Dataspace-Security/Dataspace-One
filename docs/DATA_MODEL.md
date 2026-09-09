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
first API handler — see `internal/server/store/isolation_test.go`, which exists and passes.

```bash
make test-isolation
```

Three things in that suite matter more than the obvious read/write checks, because each
guards a failure that is silent:

| Test | Silent failure it catches |
| --- | --- |
| `TestEveryTenantScopedTableForcesRLS` | A table added without `FORCE ROW LEVEL SECURITY`. Without FORCE the owner is exempt from its own policies, so RLS looks correct in review and does nothing wherever the app connects as the owner. The test enumerates `pg_class` rather than a hand-maintained list, so a new table with a `tenant_id` and no policy fails the build. |
| `TestAppRoleCannotBypassRLS` | The app pool pointed at a superuser or `BYPASSRLS` role. This removes the boundary entirely while every other isolation test still passes. |
| `TestSystemPoolSeesAllTenants` | The isolation tests passing vacuously because the fixture data was never written. If this one fails, none of the others prove anything. |

Two further properties the suite pins down, both of which RLS does not give you for free:

- **Composite foreign keys.** Referential integrity checks run with RLS bypassed, so a
  plain `references device_groups(id)` would let tenant A point a device at tenant B's
  group. Every FK between tenant-scoped tables carries `tenant_id` and targets a
  `UNIQUE (tenant_id, id)`.
- **Transaction-local tenant binding.** `store.DB.InTenant` binds the tenant with
  `set_config(..., is_local => true)`, so it reverts with the transaction. A session-level
  `SET` would survive a panic between `SET` and `RESET` and hand the next borrower of that
  pooled connection a live tenant binding — the boundary gone, with no error anywhere.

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

- **IDs:** UUIDv7, stored as `uuid`. Time-ordered like a ULID — so they index well and
  sort by creation — without needing a second ID format or an extra dependency, and
  without leaking row counts the way a sequential integer does. `store.NewID()`.
- **`devices.machine_id`** unique per tenant — the reinstall-dedupe key.
- **`policy_versions`** is immutable. Editing a policy writes a new version; incidents
  reference the exact version that produced them, forever. An auditor asking "what rule was
  in force on 12 March" must get a real answer.
- **`policy_bundles.signature`**, `.version` (monotonic per tenant), `.device_group_id`.
- **`incidents`** carries `first_seen`, `last_seen`, `event_count`, and a `dedupe_key` so
  that one user copying 400 files produces one incident, not 400. Getting this wrong makes
  the console unusable on day one of a real deployment.

## 3. Events

> **Implemented differently for now.** Events are in a PostgreSQL `events` table until
> volume justifies a search cluster; see [ADR-0007](adr/0007-events-in-postgres-for-now.md)
> for the reasoning and the numeric trigger to revisit. The rest of this section is the
> target design.

Three properties the implementation pinned down, which carry over either way:

- **Dedupe is on `(tenant_id, event_id)`,** with the id generated by the agent. That is what
  makes retries free: an agent with a flaky uplink can resend a batch as often as it likes
  without inflating any incident's event count, and volume-based risk scoring stays
  meaningful. Scoping to the tenant matters too — event ids are client-generated, so two
  tenants can produce the same one, and a global unique would let one customer suppress
  another's events by guessing.
- **The device comes from the client certificate, never from the event body.** An event
  naming a different device is rejected rather than reattributed.
- **Events are immutable except for two columns,** `incident_id` and `risk_score`, granted
  to the application role by name. Both are only knowable after the row exists.

### Target: OpenSearch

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

Three implementation details that the tests pinned down:

- **Chains are per tenant**, each starting from a genesis hash of 32 zero bytes. A shared
  chain would let one tenant infer another's activity rate from sequence numbers, and one
  tenant's retention deletion would invalidate everyone else's evidence.
- **Appends are serialised per tenant** with a transaction-scoped advisory lock. A hash
  chain is inherently sequential; two concurrent appends reading the same predecessor
  produce two rows claiming the same position.
- **`detail` is `text`, not `jsonb`.** `jsonb` normalises key order, number formats, and
  whitespace, so the bytes stored differ from the bytes hashed and no row ever verifies.
  The column holds the exact canonical JSON that was hashed, which also means an auditor
  can re-derive `row_hash` with nothing but a SHA-256 implementation. Cast to `jsonb` at
  query time on the rare occasions the console needs to look inside.

Verification is exposed as an endpoint (`GET /api/v1/audit/verify`) so auditors can run it
themselves rather than taking our word for it.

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
