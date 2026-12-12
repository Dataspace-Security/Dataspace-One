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
          │             └── policy_rollouts (which ring each bundle has reached)
          │
          ├── incidents ──┬── incident_events   (n events → 1 incident)
          │               └── incident_notes     (append-only; the written record)
          │
          ├── discovery_findings  (data at rest; upserted per device+path)
          │
          ├── device_software     (installed software; replaced whole on each report)
          │
          ├── siem_destinations   (outbound event forwarding; cursor + lease per row)
          │
          ├── compliance_snapshots (one stored evaluation per day; append-only)
          │
          └── audit_log   (append-only; see §4)
```

The compliance control catalogue is deliberately **not** here. Frameworks, controls and
their mappings live in Go (`internal/server/compliance/catalogue.go`): the text is the same
for every tenant and changes when a regulator publishes, which is a release rather than a
customer action, and a mapping names a probe -- a function -- so as rows those names could
drift out of step with the code silently. What is per-tenant is the finding, and findings
are recomputed on every request rather than stored, because a remembered compliance status
is the checkbox the feature exists to avoid with a timestamp on it.

Key column notes:

- **IDs:** UUIDv7, stored as `uuid`. Time-ordered like a ULID — so they index well and
  sort by creation — without needing a second ID format or an extra dependency, and
  without leaking row counts the way a sequential integer does. `store.NewID()`.
- **`devices.machine_id`** unique per tenant — the reinstall-dedupe key.
- **`policy_versions`** is immutable. Editing a policy writes a new version; incidents
  reference the exact version that produced them, forever. An auditor asking "what rule was
  in force on 12 March" must get a real answer.
- **`policy_bundles.signature`**, `.version` (monotonic per tenant), `.device_group_id`.
- **`policy_rollouts`** is how a bundle reaches a fleet: one row per publish, carrying the
  ring it has reached and why it stopped if it did. A device is served the newest bundle
  whose rollout has reached its own `devices.rollout_ring` (ADR-0004 §3). The ring is
  derived from the device id -- stable across releases, so the same machines carry the
  canary every time -- unless `ring_pinned`, which is how the pilot group is chosen by hand.
- **`devices.health_*`** are the counters the promotion gate reads: crashes, verdict
  timeouts, RSS, CPU. Stored rather than only logged, because a bad bundle has to be a
  number a promoter can compare against a threshold, not a pattern somebody notices in a log.
- **`tenants.enforcement_disabled`** is the kill switch (ADR-0004 §4). One column, read on
  every heartbeat, deliberately not dependent on policy compilation or distribution -- the
  switch exists for when those are what has gone wrong.
- **`incidents`** carries `first_seen`, `last_seen`, `event_count`, and a `dedupe_key` so
  that one user copying 400 files produces one incident, not 400. Getting this wrong makes
  the console unusable on day one of a real deployment.
- **`incidents.assigned_to` and `incidents.resolved_by`** are separate columns because they
  answer different questions. They were the same column once, and resolving an incident
  overwrote the owner — so "who was investigating this" was destroyed by the act of closing
  it, which is the one moment you most want both facts.
- **`incident_notes`** is append-only, enforced by grant rather than by trigger: `dlp_app`
  holds `select` and `insert` and nothing else. An investigation note that can be rewritten
  after the fact is worth nothing in the review it exists for. `author_email` is
  denormalised so a note still says who wrote it after the account is deleted — the foreign
  key goes to null, the name in the record does not.
- **`events.datasets`** is exact-match results, counts only: "these are our customers"
  rather than "this looks like customer data". Written with the insert and deliberately
  *not* in the `grant update` list -- it is a statement about what the endpoint saw at
  that moment, and an event whose exact-match results could be edited afterwards is not
  evidence of anything. It travelled nowhere until 0014: the agent computed it, used it
  to choose a verdict, and dropped it, so the strongest signal the product produces was
  invisible to the server, the console, the risk model, and the SIEM feed.
- **`events.risk_factors`** is why the score is what it is. `internal/server/risk` opens
  by saying an analyst has to be able to look at a score of 90 and say why, and it built
  exactly that -- then returned it through a signature that could carry only the integer.
  Persisting it is what turns the score from an assertion into something an admin can
  argue with.
- **`tenants.work_start_minute` / `work_end_minute` / `work_days` / `work_timezone`** are
  the tenant working week, stored as minutes from midnight in the tenant's own zone rather
  than as timestamps -- the comparison is a clock comparison, and a timestamptz would
  invite the timezone to be applied twice. They exist so `risk.Input.OffHours` can be set
  at all; it had been declared and weighted since the scorer was written and no code path
  ever filled it, because the server had no notion of an ordinary hour for any customer.
- **`compliance_snapshots`** is the point-in-time archive, and append-only by grant:
  `dlp_app` holds `select` and `insert` and nothing else. The live Compliance Center
  recomputes everything on request, which is what makes it honest, but it can only ever
  answer "how are we doing now" -- the evidence a probe reads has its own retention, so a
  question about March cannot be re-derived in April. The unique `(tenant_id, taken_on)`
  is what lets the daily worker run on every replica without a lease: the second write
  conflicts and does nothing.
- **`events.destination_kind` / `destination_detail` / `destination_vid` / `destination_pid`**
  are where the data went. The kind is the risk model's vocabulary — removable, external,
  personal, printer, share, internal — and the detail is the one human-readable string that
  goes with it: a hostname for an upload, a serial for a stick, a path for a copy. Which of
  those a given row holds is implied by the kind beside it and not recorded separately,
  which is a real limitation: a reader has to know the kind to know what it is looking at.
  The first two have existed since 0005 and were read back by exactly one query — the
  policy simulator's replay — so until 0025 the console's event list did not select them
  and the SIEM feed did not carry them. An analyst could see that a restricted file was
  copied and not whether it left the building.
  The vendor and product get their own columns rather than being folded into the detail,
  because the USB serial string descriptor is optional and for the devices that omit it —
  the cheap ones, which is to say the ones nobody bought through procurement — the model is
  the only identity the event has. Four lowercase hex digits, constrained in the database
  as well as normalised at ingest through `protocol.NormaliseUSBID`, so a value that did
  not come through ingest is still readable. A malformed id is dropped and the event is
  kept.
  Two questions are asked of `destination_vid`, and both go through
  `events_destination_vendor_idx`. The event list filters to one vendor — "what went to
  devices from a vendor we never approved" — and `GET /api/v1/events/removable` rolls the
  column up into the estate: every vendor in the fleet, how many events and endpoints and
  models each, plus the removable activity that reported **no vendor at all**. That last
  bucket is part of the answer rather than a rounding error; a summary that lists the
  known vendors and omits it describes a tidier estate than the one that exists.
  There is deliberately no vendor *name* anywhere. Mapping `0781` to a manufacturer needs
  a sourced table — the USB-IF list, whose licensing has to be settled before it goes into
  a commercial product — and a guessed name is worse than a hex id: a plausible, wrong
  manufacturer sitting in the evidence for an incident. Recorded as open in the roadmap.
- **`events.justification`** is the business reason a user typed when a policy demanded
  one before letting an operation through, and **`events.justification_declined`** records
  that they were asked and refused -- a different fact from never having been asked, and
  frequently the more interesting one. Deliberately *not* behind the evidence gate: a
  justification is a sentence somebody wrote about their own work, not a fragment of the
  data that triggered the policy, and hiding it would keep the field that explains why an
  incident is benign away from the analysts triaging it.
- **`events.evidence`** is redacted match evidence: masked values like `XXXXXXXX4417` with
  a count, never the identifier and never file content. It is the only column in the schema
  gated on a grant beyond tenancy (`users.may_view_evidence`), it is served by one endpoint
  that audits every read *including the refusals*, and it is never selected alongside
  ordinary event fields — loading it with the event list would mean it travelled to callers
  who never asked for it and were never checked. **It is also never forwarded to a SIEM**;
  the forwarder reads `store.Event`, which has no evidence field for it to reach.
- **`siem_destinations.secret_sealed`** is a webhook signing key under the same KEK as the
  tenant's CA keys, and it is write-only: the Go struct tags it `json:"-"`, so no API
  response has a shape that could carry it. A console that could read it back would let
  anyone with console access forge deliveries into the customer's SIEM.
- **`siem_destinations.cursor_at` / `.cursor_id`** is the delivery position, ordered on
  `(received_at, id)` because events carry no monotonic sequence. The forwarder reads no
  closer than 30 seconds behind `now()`: `received_at` defaults to the ingest transaction's
  *start* time, so a transaction that commits late would otherwise appear behind a cursor
  that had already moved past it and never be sent. Delivery is therefore at-least-once,
  which a SIEM deduplicates — the alternative, at-most-once, silently loses events.
- **`siem_destinations.leased_until` / `.leased_by`** make exactly one replica drain a
  destination at a time. A lease rather than an advisory lock because the critical section
  contains a network write to the customer's collector, and holding a database connection
  open across that is how one hung collector takes out the pool. The cursor is returned by
  the same statement that takes the lease, so a replica cannot act on a position another
  one has already moved.

### Tables with no tenant

Two, and both are properties of the *installation* rather than of anybody in it. They have
no `tenant_id`, no row-level security, and the isolation suite exempts them on that basis
rather than by name:

- **`deployment_key`** — which key encryption key sealed this database. A sealed canary and
  a truncated fingerprint; see `0020_deployment_key.sql`.
- **`deployment`** — the installation's identity, when it was installed, the highest wall
  clock it has ever observed, and which licence was last loaded. One row, enforced by a
  check constraint, because two answers to "which installation is this" is exactly the
  ambiguity the row exists to remove.

`deployment.clock_high_water` only ever moves forward, by `greatest(...)` in the UPDATE
rather than by a comparison in Go — two replicas stamp it concurrently and the one holding
the older read must not win. Licence expiry is judged against the later of it and the
current time, so a clock wound backwards stops time rather than reviving a lapsed licence.
`deployment.license_id` is diagnostic only: nothing reads it back to make a decision,
because the file on disk is the licence and a row claiming otherwise would be a second
source of truth for one question.

Neither table grants `delete` to any role. Removing the key row makes a wrong key look like
a first start; removing the identity row mints a fresh identity for a licence bound to the
old one.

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

### Searching them

`GET /api/v1/events` narrows on device, incident, channel, verdict, actor, a case-insensitive
substring of the object path, a risk floor, and a `since`/`until` window. Every filter is a
bound parameter in a single statement shaped `$n is null or ...` — not a WHERE clause built
from whichever filters are set. Two reasons: a search box that assembles SQL is how an
injection gets in, and a different statement per combination defeats the plan cache on the
busiest read in the product.

The path search is `position(lower($n) in lower(object_path))`, not `ILIKE '%' || $n || '%'`.
A path containing `%` or `_` then searches for those characters, which is what somebody
pasting a Windows path expects, and there is no pattern for input to escape into. It is a
sequential scan filtered by the `(tenant_id, occurred_at desc)` index: the right trade at a
fleet's worth of events and the wrong one at a hundred million, where the answer is a
trigram index on `object_path` that is not worth its write cost today.

**Paging is keyset, not `OFFSET`.** The response carries `next_before`, the `occurred_at` of
its last row, and the client sends it back. Agents report continuously into the head of the
list, so an offset would silently repeat rows the analyst had already read — and only a
*full* page carries a cursor, so its absence means the end rather than costing one more
round trip to discover.

The channel and verdict filters validate against the ingest allowlists
(`ingest.KnownChannel`, `ingest.KnownVerdict`) and return 400 on anything else. An unknown
value is a bound parameter that would simply match nothing; returning an empty list for a
typo is how an analyst concludes there was no USB activity.

### Target: OpenSearch

> Built today: `events` in PostgreSQL, partitioned by month, plus an optional object-store
> log lake. OpenSearch is not built. See [ADR-0014](adr/0014-storage-tiering-and-log-lake.md).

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

**Reading it is `GET /api/v1/audit`**, and for a long time it was not. Entries went in
from twenty-seven distinct actions and the only question that could be asked of them was
whether the chain verified — so the product could prove its audit trail had not been
tampered with and could not show it to the person asking, who is by definition someone
without database credentials. That gap is the difference between having an audit trail and
having one an auditor can use, and it is the whole point of the table.

The endpoint pages newest-first on `seq` rather than `occurred_at`: `seq` is unique per
tenant and the timestamp is not, so two entries in the same millisecond would make a
timestamp cursor skip one or repeat it. `unique (tenant_id, seq)` from 0001 already
provides the index, scanned backwards. `GET /api/v1/audit/actions` returns the action
names this tenant's log actually contains, read from the data rather than from a list in
the source — an action missing from a hardcoded list is one an auditor cannot search for
and will conclude never happened. Both are open to the auditor role and closed to
analysts: the log records who viewed match evidence and who was refused it, and reading
what colleagues looked at is a governance function rather than part of triage.

Two things building the reader exposed, both invisible while nothing could read the log:

- **`enrollment_token.create` had no actor.** The token row has carried `created_by` since
  0003; the audit entry carried neither an id nor an email, so the log recorded that a
  token was minted and not by whom — and that token is the credential which lets a new
  machine join the fleet. The enrolment actions that genuinely have no actor, an agent
  enrolling itself, are still recorded without one: inventing a name there would put
  somebody against an act they did not perform.
- **"No detail" had two representations.** A nil map marshals to `null`, not `{}`, and
  fourteen call sites pass nil. `canonicalJSON` treats an empty detail as `{}` and so does
  the column default, so the intended shape was always an object. Existing rows keep their
  stored bytes and still verify — the chain covers each row's own detail, not a schema.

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

### Patch distribution columns (Stage 4, UNVERIFIED)

Migration `0079_patch_two_phase.sql` adds no table, so `patch_targets` and
`patch_deployments` keep their forced RLS. `patch_targets` gains `assigned_at`, `staged_at`,
`installing_at`, `installed_at`, `deferred_until`, `defer_count`, `trigger`, `trigger_by`,
`command_id`, `ticket_id`, `ticket_not_after`, `policy_rev`, `bytes_done` and `bytes_total`,
plus the index `patch_targets_dispatch_idx (tenant_id, state, deployment_id)`. There is no
CHECK on `patch_targets.state`: legacy values exist, and the transition table lives in Go
(`allowedTransition`). `patch_deployments` gains the delivery policy: `admin_only`,
`bandwidth_kbps`, `defer_step_minutes` (5 to 10080) and `policy_rev`. Migration
`0080_patch_trusted_keys.sql` adds `patch_trusted_keys` (tenant-scoped, forced RLS) for the
bundle-signing keys a tenant trusts. See
[ADR-0015](adr/0015-patch-distribution-and-two-phase-install.md).

## 5. Retention and deletion

Per-tenant, per-data-class retention settings, enforced by a scheduled job —
`internal/server/retention`, wired into every replica of the control plane.

| Class | Default | Swept | Notes |
| --- | --- | --- | --- |
| Raw events | 400 days | yes | Tenant-configurable, 30 d floor |
| Incidents | 7 years | yes | Regulated customers will ask for this. Takes its notes by cascade |
| Match evidence | 365 days | yes | A year, the product owner's requirement that every activity and its evidence be kept for one year (docs/design/ACTIVITY_LOG.md). Still the most sensitive thing we hold: tenants can shorten it. Nulled in place; the event row survives |
| Activity log archive | 365 days | yes | Metadata-only record of every evaluated operation, in the object store (`lake/v1/activity/`), swept by whole UTC day under the legal hold. 30 d floor (0641). On whenever an object store is configured; `DLP_ACTIVITY_ARCHIVE=false` turns it off |
| Expired sessions | on expiry | yes | Not configurable: an expired session is dead by definition |
| Quarantined files | 180 days, then secure delete | **no** | There is no server-side quarantine store yet. Nothing to sweep |
| Audit log | indefinite | **no** | See below |

A DLP product that hoards sensitive data forever is itself a breach waiting to happen, and
DPDP's storage-limitation expectations apply to us as much as to our customers. Deletion is
a feature we sell, not an afterthought.

**Where the numbers live.** Floors and ceilings are check constraints in
`0017_retention.sql`; defaults are Go constants in `internal/server/retention`. A default is
a product decision that the console shows and this table states. A floor is a safety
property that has to hold when the application is wrong — a bug, a support script, an
operator with `psql`. Two homes for one number is how the two stop agreeing, so each has
exactly one.

**Evidence cannot outlive its event.** It is a column on the event row, so the row's
deletion takes it whatever the setting says. Configuring a longer evidence window is
therefore refused, and shortening the event window below the evidence window clamps the
latter rather than erroring about a field the administrator did not touch — the clamp is in
the response and in the audit entry.

**The audit log is not swept, and that is a decision rather than an omission.**
`0002_rls.sql` revokes `delete` on `audit_log` from both application roles, so no sweep
could delete a row even if one tried. Its retention is enforced by never deleting, which is
the safe direction to be wrong in; read the seven years above as a floor, not a ceiling.
Trimming a hash chain is a design problem — the surviving prefix has to be re-anchored or
verification fails for every row after the cut — and adding a `delete` here would not solve
it.

**How the sweep behaves.** Six-hourly and at startup, because a control plane redeployed
daily never reaches a daily tick. Batched at 5,000 rows and capped at 200,000 per class per
tenant per pass, so one tenant draining two years of history cannot starve the rest; a
tenant at the cap is logged. Safe on every replica with no lease: deleting a row another
replica already deleted is not an error, and batches are taken `for update skip locked` so
two sweepers do disjoint work. Every pass that deletes anything writes one audit entry with
the counts and the windows used; a pass that deletes nothing writes none.

## 6. Writing a migration

Forward-only, one file per change, applied in filename order by the binary itself and
recorded in `schema_migrations`. Two rules are not obvious and both have already cost
something.

**A migration that touches data must escape row-level security.** Migrations run as
`dlp_migrate`, which §1 puts under `FORCE ROW LEVEL SECURITY` along with everybody else —
deliberately, because a table owner is otherwise exempt and that is the commonest way RLS
ends up silently doing nothing. The migration role binds no tenant, so `app_current_tenant()`
is null and an `UPDATE` or `DELETE` against a tenant-scoped table matches **nothing**.
PostgreSQL does not treat `UPDATE 0` as an error, and the migration is recorded as applied.

That is not hypothetical. The backfill at the end of `0009_triage.sql` — moving the closer
of an already-resolved incident from `assigned_to` into the new `resolved_by` — did nothing,
in every deployment, for six migrations, until `0021_triage_backfill_redo.sql` corrected it.
The fix is to disable RLS for the table inside the migration's own transaction:

```sql
alter table incidents disable row level security;
update incidents set ... where ...;
alter table incidents enable row level security;
```

`ALTER TABLE` is transactional, so a failure rolls the disable back with everything else and
there is no window in which the table is unprotected. `TestADataMigrationEscapesRowLevelSecurity`
fails any new migration that modifies a tenant-scoped table without it.

Granting `BYPASSRLS` to `dlp_migrate` was the obvious alternative and is worse: it removes
the property `deploy/bootstrap.sql` exists to state, permanently, for the sake of a handful
of statements.

**A composite foreign key declared `on delete set null` must name its columns.** Every
cross-entity key here carries `tenant_id` so that a row in one tenant cannot reference a row
in another. Without a column list PostgreSQL nulls the whole key, `tenant_id` included, and
since that column is `not null` the parent delete fails rather than orphaning the reference:

```sql
foreign key (tenant_id, author_id) references users (tenant_id, id)
    on delete set null (author_id)   -- not just `on delete set null`
```

Twelve constraints had this wrong until `0018_composite_set_null.sql`; the symptom was a 500
from `DELETE /api/v1/policies/{id}` for any policy an incident had ever cited.
`TestNoCompositeKeyNullsItsTenant` fails the next one.

**What upgrades are tested against.** `internal/server/store/upgrade_test.go` builds a
database at an early schema, seeds it, applies everything since, and compares the result
against a freshly migrated database column by column, constraint by constraint, index by
index, grant by grant. A migration whose effect differs between the two — a default applied
on one path and not the other — fails there. So does one that only breaks when rows exist.

## Post-Nov-6 Additions (Patcher, Evidence & Security)

All tenant-scoped tables below enforce row-level security (`tenant_id = app.tenant_id()`)
and are accessed via `db.InTenant` (`dlp_app` role), while cross-tenant background sweeps
run via `db.InSystem` (`dlp_system` role, `BYPASSRLS` disabled for `dlp_app`):

- **Patch control plane & acquisition**: `patch_blocklist` (kill switch), `patch_cve_scores`
  (imported CVSS/EPSS exposure scores), `patch_distribution_points` (per-site mirror URLs),
  `patch_acq_policies`, `patch_acq_policy_pending` (two-person approval), and
  `patch_acquisition_reports` (signed auto-runner reports).
- **Compliance & WORM evidence**: `report_pack_attestations` (reviewer sign-off),
  `report_profiles` (versioned regulatory profiles), and `audit_export_checkpoints`
  (Ed25519-signed WORM export checkpoints).
- **Identity & instance settings**: `server_settings` (private-edition instance flags, HSTS,
  egress-lock, fail-closed, `updated_by`) and `mfa_lockouts` (persistent per-account
  lockout counters).

### Deliberate `InSystem` audit exceptions (outside `auditInTx`)

Three identity/admin mutations run on the `BYPASSRLS` system pool (`db.InSystem`) because
they operate across tenants or before a tenant-scoped session is active, so they cannot
join a tenant `InTenant` transaction and instead record their audit row via `auditOn`
after commit: `SetOIDCDefaultRole`, `SetOTPFallback`, and `RedeemRecoveryCode`.
