# Production go-live checklist

What to check, set and watch before the multi-tenant service takes real tenants, written
from what `cmd/dssone-server` and `internal/server` do today rather than from the target
architecture. Every claim names the file it was read from. Where the code is honest about
a gap, this document repeats the gap rather than papering over it; see "Known gaps".

The private, customer-hosted edition shares the binary and most of this list. Where the
two differ (`-tenancy single`), the difference is called out inline.
[deploy/airgap/INSTALL.md](../deploy/airgap/INSTALL.md) is that edition's install guide;
[runbooks/disaster-recovery.md](runbooks/disaster-recovery.md) is what to do after this list
has been followed and something still breaks.

## 1. Pre-deploy checks

Every gate below exists and runs today. None of them is optional for a production build.

| Check | Command | Where it runs | What it proves |
| --- | --- | --- | --- |
| Go tests, race detector, tenant isolation | `make test-ci` (`CI=1 go test -race -count=1 ./...`) | `.github/workflows/ci.yml`, job `test` | `CI=1` turns the database-backed suites' "skip without Docker" into a failure (`internal/server/storetest`), so an unverified tenant boundary cannot pass as green. Includes `gofmt -l` and `go vet`. |
| Tenant boundary, on its own | `make test-isolation` | by hand, after any schema change | The fourteen `internal/server/store/isolation_test.go` tests: every tenant-scoped table forces RLS, `dlp_app` cannot bypass it, reads and writes are scoped, foreign-tenant rows are invisible by id, the binding does not leak across pooled connections, append-only tables refuse update and delete, the system pool sees everything. |
| Populated-database upgrade | part of `make test-ci` | `internal/server/store/upgrade_test.go` | Seeds a database at `0005_events.sql` with tenants, events and an audit chain, then applies every later migration. The only run where a `NOT NULL` without a default, a check constraint existing rows violate, or a revalidated foreign key can fail. |
| Windows cross-build | `make vet-windows` | job `windows` | The agent compiles under `GOOS=windows`. |
| Detection accuracy | `make accuracy` | job `accuracy` | Precision and recall against the labelled corpus, printed into the build summary. |
| Console | `npm ci`, `npx prettier --check src/`, `npm run typecheck`, `npm run test`, `npm run build` in `web/console` | job `console` | The build that `-console-dir` will serve. |
| Extension | `npm ci`, prettier, `npm run test` in `web/extension` | job `extension` | The content script against a real DOM. |
| Reproducible build | `scripts/verify-reproducible.sh` | job `reproducible` | Two builds from two directories produce identical bytes; the published checksums mean something. |
| Dependency vulnerabilities | `make vulncheck`, `npm audit --audit-level=high` | `.github/workflows/vulnerabilities.yml`, on every push and weekly | Reachable CVEs in the Go module graph and the two npm trees. |
| Deployment manifests | `go test ./deploy` | part of `make test-ci` | Every `DLP_` variable and every flag in `deploy/docker-compose.yml` and `deploy/airgap/compose.yml` exists in `cmd/dssone-server`. |
| End-to-end smoke | `make e2e` | **by hand; not in CI** (`e2e/README.md`, "Why this is not in CI yet") | The real server, a real PostgreSQL, the real console build in a headless Chromium: every route in both colour schemes and three write-through flows, each confirmed against the API. |

Before the release is tagged:

1. CI is green on the exact commit. The release workflow re-runs `ci.yml` through
   `workflow_call`, so a tag cannot ship a commit the branch build did not pass.
2. `make e2e` has been run against the release commit and `e2e/out/result.json` has no
   failures. Read the warnings too: a 404 from the API is a page merged ahead of its
   endpoint. Note what the smoke run does **not** cover: it starts the server with no
   `DLP_CA_KEK`, no SMTP and no licence, signed in through `-dev-principal`, so enrollment,
   bundles, SSO, email codes, sign-up and webhooks are exercised only by the Go suites.
3. Migrations have been applied in order on a copy of production: restore the latest
   `pg_dump` to a staging database, run `deploy/bootstrap.sql` there if the roles do not
   exist, then `dssone-server -migrate` with `DLP_MIGRATE_DATABASE_URL` pointing at it, then
   `dssone-server -verify` with the production `DLP_CA_KEK`. `-verify` must report `schema`,
   `key manager`, `deployment key`, `sealed values`, `object store`, `patch repository`,
   `patch signing key`, `email relay` and `audit chain` OK or skipped with a reason, never FAILED
   (`internal/server/preflight`; [runbooks/restore-drill.md](runbooks/restore-drill.md) explains each). Time the
   `-migrate` run: it is the number the maintenance window is planned around. The same
   steps are scripted in [runbooks/restore-drill.md](runbooks/restore-drill.md).
4. `make test-isolation` has been run after any change under
   `internal/server/store/migrations/`.
5. `docs/RELEASES.md` has an entry for the version being shipped. The file is embedded in
   the binary and served as `GET /api/v1/releases`; `go test ./internal/server/releases/`
   fails on a malformed heading.

## 2. Configuration matrix

Everything `cmd/dssone-server/main.go` reads, with what happens when it is absent. The server
starts with almost nothing set; the cost of a missing value is a feature that is quietly off,
logged once at start-up. Read the start-up log on the first deploy and compare it to this
table.

Secrets are read from the variable or from the file named by the variable with `_FILE`
appended (`secretFrom`); setting both is an error. Prefer the file form: a container
platform presents a secret as a file, and the environment of a process is readable by
anything that can list it.

### Flags

| Flag | Required | Production value | When missing or wrong |
| --- | --- | --- | --- |
| `-role` | yes (default `combined`) | `combined` for a single box; `api` + `ingest` to split the tiers | `api` = console only (no agent listener, no ingest pipeline); `ingest` = the agent mTLS listener + event pipeline, scaled on its own; `combined` = everything in one process (the single-box default). An unknown value refuses to start naming the valid set. The `worker` role is still unimplemented. The deploy manifests ship `ingest` as an off-by-default, profiles-gated service. |
| `-tenancy` | yes (default `multi`) | `multi` for the service; `single` for the private edition | `single` makes `-license` mandatory, lets SIEM, webhook and notification routes reach private addresses and plain `http` (`siem.ReachFor`), and ignores `-signup`. `multi` refuses private and link-local destinations: a tenant's URL is input to our own network. |
| `-addr` | yes (default `:8443`) | an internal bind address behind the TLS-terminating proxy, e.g. `0.0.0.0:8080` | The console listener is plain HTTP; the binary never terminates TLS on it. The image documents 8080 (`deploy/Dockerfile` `EXPOSE`); the default `:8443` is the one to change. |
| `-agent-addr` | yes, for a fleet | `0.0.0.0:8443` | Empty disables the agent listener: no enrollment, no heartbeat, no ingest, no bundle distribution. Setting it without `DLP_CA_KEK` or without `-agent-cert`/`-agent-key` is a start-up error. |
| `-agent-cert`, `-agent-key` | with `-agent-addr` | PEM server certificate and key for the agent mTLS listener, from a CA the fleet trusts | Start-up error with `-agent-addr`. |
| `-agent-url` | yes, for a fleet | the public `https://` origin agents reach, e.g. `https://agents.dlp.example.com:8443` | Not derivable from `-agent-addr` behind NAT or a load balancer. Without it the console's install command cannot name the server. |
| `-base-url` | yes | this deployment's public console origin, e.g. `https://dlp.example.com` | Single sign-on is unavailable ("the redirect URI cannot be built"). Links in notification emails, webhook notices and SLA escalation emails have no origin. The SIEM forwarder identifies itself by the machine's hostname instead. |
| `-console-dir` | yes, for the console | the `web/console/dist` of the same release | Empty serves the API only. The status page's Console component then reports ok with a note; a configured directory with no `index.html` reports an outage. |
| `-metrics-addr` | recommended | an interface only the scraper reaches, e.g. `0.0.0.0:9100` published to loopback | Empty disables `/metrics`. The port has **no authentication**; the server logs a warning saying so. Never on the console or agent listener. |
| `-ingest-max-events-per-minute` / `DLP_INGEST_MAX_EVENTS_PER_MINUTE` | no | the per-tenant hard ingest cap; a soft backpressure threshold is derived from it | `0` (the default) keeps the ingest package's built-in hard cap, but the derived soft threshold (80% of the cap in effect) is always on: a tenant between the soft threshold and the hard cap gets its batch accepted and stored, with a `Retry-After` hint and `dssone_ingest_backpressure_total` moving where neither existed before the soft threshold. Over the hard cap the batch is refused with 429 + Retry-After (`dssone_ingest_throttled_total`). Read only on roles that run ingest (`ingest`, `combined`). |
| `-agent-enroll-rate-limit` / `DLP_AGENT_ENROLL_RATE_LIMIT`, `-agent-enroll-rate-window` / `DLP_AGENT_ENROLL_RATE_WINDOW` | no | enrolments allowed from one source address per window on the agent listener | `0` (the default) keeps 30 per 5 minutes. The count is a shared database row, so it holds across replicas. Raise it when many machines enrol through one NAT address; agents also wait out a 429 and retry for up to 30 minutes (`dssone-agent enroll -retry-for`). A negative or malformed value refuses to start. The limit exists to slow guessing of enrolment tokens, so raise it for a rollout rather than to a very large number. |
| `-license` / `DLP_LICENSE_FILE` | `single` only | the signed entitlement file | `single` without it is a start-up error that quotes the deployment id to ask for one. `multi` runs unlicensed: seat and expiry limits are not enforced and `GET /api/v1/license` says so. A present but unreadable or unverifiable file is fatal in both modes; an expired one is never fatal. |
| `-content` / `DLP_CONTENT_FILE` | no | a signed detector content pack, when one has been issued | The built-in detector set runs. A present but unverifiable pack is fatal at start, by design. |
| `-smtp-host`, `-smtp-port` (default `587`), `-smtp-from` | yes, for the service | the relay, its STARTTLS port, and a From address the relay will send for | **Without SMTP there is no email sign-in** (`email_otp: false`, the two OTP endpoints answer 503), **no self-serve sign-up** (503 "sign-up needs email configured"), **invitations are created but not sent** (the response says `mail: "not configured"`), **no notification email** (the in-console feed and bell still work), no SLA-breach email, no cancellation email, and the **account sweep does not run** (see section 5). `-smtp-host` without `-smtp-from` logs a warning and behaves as unset. Credentials are `DLP_SMTP_USERNAME` / `DLP_SMTP_PASSWORD`, never flags. `dssone-server -verify` probes the relay without sending mail (the `email relay` preflight line), so a "the code never arrived" report has an operator answer before the sign-in page is involved. |
| `-signup` | the service's choice | set, on the multi-tenant service | Exposes `POST /api/v1/signup` and its two siblings. Needs SMTP: there is no start-up check, the endpoint answers 503 at request time. Ignored under `-tenancy single`. |
| `-platform-admin-token` | yes, for the service | a long random bearer token held by the operator, not by any tenant | Empty answers 503 "platform operations are not configured". This token now guards the whole **superadmin plane** (`internal/server/api/platform.go`), not just suspend/unsuspend: catalogue and pricing (`/api/v1/platform/features`), entitlement grant/revoke and seat ceilings (`/api/v1/platform/entitlements/*`), tenant creation (`POST /api/v1/platform/tenants`), the global kill switch (`/api/v1/platform/kill-switch`) and the platform audit trail (`GET /api/v1/platform/audit`), plus the original account operations (`/api/v1/account/suspend`, `unsuspend`, `payment-failed`, `payment-recovered`). Every superadmin act is recorded on the deployment-wide `platform_audit` chain, distinct from any tenant's own log. Without the token there is no way to suspend a tenant, grant a feature, or flip the kill switch. |
| `-status-admin-token` / `DLP_STATUS_ADMIN_TOKEN` | yes, for the service | a separate long random bearer token | Empty: incidents cannot be posted to the public status page (503); logged at start. `GET /api/v1/status` works regardless. |
| `-region` | recommended | the label the status page prints, e.g. `India · ap-south-1` | The page prints no region. Informational only; it does not move data. |
| `-dev-principal` + `DLP_DEV_TOKEN` | **must be unset** | unset | Set, every request carrying `DLP_DEV_TOKEN` acts as that principal, the console shows an *Access token* tab, and the server logs "DEVELOPMENT AUTHENTICATION ENABLED" at warn. Nothing refuses it in production; only configuration does. |
| `-accept-kek-change` | never routinely | unset | Lets the process start under a key that does not open what sealed the database. Everything sealed under the old key is permanently unreadable. Refused when the key manager merely did not answer. |
| `-migrate`, `-verify`, `-rekey`, `-health-check` | operations, not serving | see sections 4 and 9 | Each runs its task and exits. |

### Environment

| Variable | Required | Role or value | When missing or wrong |
| --- | --- | --- | --- |
| `DLP_DATABASE_URL` | yes | `dlp_app` connection string | `store.Open` fails; the process does not start. |
| `DLP_SYSTEM_DATABASE_URL` | yes | `dlp_system` connection string | `store.Open` accepts its absence, but every cross-tenant operation then fails with "no system pool configured": tenant creation, enrollment token resolution, sign-in lookups, sign-up, retention, the status sampler, `-verify`'s schema check. Treat it as required. |
| `DLP_MIGRATE_DATABASE_URL` | for `-migrate` | `dlp_migrate` connection string | `-migrate` refuses to run. Never give it to the long-running process: the request path has no DDL rights by design. |
| `DLP_INGEST_MAX_EVENTS_PER_MINUTE` | no | the per-tenant hard ingest cap (see the `-ingest-max-events-per-minute` flag) | Unset or `0` keeps the built-in hard cap, but the derived soft threshold is always on: tenants between it and the cap are asked to slow with a `Retry-After` hint. Read only on roles that run ingest. |
| `DLP_CA_KEK` or `DLP_CA_KEK_FILE` | yes, unless a key manager is used | base64 of 32 random bytes (`openssl rand -base64 32`) | **Without a key**: no agent enrollment, no bundle signing or distribution, no exact data matching, no document fingerprinting, no SSO, and webhook deliveries fail "cannot sign" (`webhooks.post` fails closed). Each is logged at start. `-agent-addr` is refused. |
| `DLP_KMS_ADDR`, `_MOUNT`, `_KEY`, `_TOKEN` or `_TOKEN_FILE`, `_CA_CERT`, `_TIMEOUT` | alternative to the KEK | a Vault Transit key the process wraps data keys with (`internal/server/kms`) | Setting both `DLP_CA_KEK` and `DLP_KMS_ADDR` is a hard error: a deployment has one key. The key manager is checked for reachability before the deployment-key check, so a bad token reads as an outage, never as a key mismatch. |
| `DLP_CA_KEK_NEXT` / `DLP_KMS_NEXT_*` | `-rekey` only | the key to move to | Only read by `-rekey`. Must not be set on a serving process. |
| `DLP_SMTP_USERNAME`, `DLP_SMTP_PASSWORD` | with SMTP | relay credentials | Unauthenticated relay. |
| `DLP_STATUS_ADMIN_TOKEN` | see `-status-admin-token` | | |
| `DLP_LICENSE_FILE`, `DLP_CONTENT_FILE` | see the flags | | |
| `DLP_LICENSE_PUBKEY` | **must be unset** | | Overrides the vendor key compiled into the release build (`internal/license/vendorkey.go`). Exists for test deployments; the start-up log prints `key_source` so its use is visible. |
| `DLP_DEV_TOKEN` | **must be unset** | | See `-dev-principal`. |
| `TZ`, `ZONEINFO` | from the image | `UTC`; `/usr/share/zoneinfo.tar.gz` | The image is `FROM scratch` with no tzdata; without `ZONEINFO` a tenant's `Asia/Kolkata` working hours resolve to UTC. `deploy/Dockerfile` sets it. |

`DLP_TEST_DATABASE_URL` is read only by the test suites and `DLP_ENROLLMENT_TOKEN` only by
`cmd/dssone-agent`; neither belongs on a server.

## 3. Secrets and keys

**The key encryption key.** One key protects every secret at rest: tenant CA private keys,
bundle signing keys, EDM dataset salts, fingerprint salts, SIEM and ticketing secrets, IdP
client secrets, webhook signing secrets (`store/sealed.go` lists them, so `-rekey` carries
every one). On first start the process records a canary sealed under the key
(`internal/server/deploykey`); on every later start it refuses to run under a key that
cannot open the canary, and logs the key's fingerprint (or the key manager's mount and key
name). Generate it once, store it in the secret store the platform already has, mount it as
a file, and back it up separately from the database: a database restore without its key is
rows nobody can open, and `-verify` is how that is caught before the fleet reconnects.

**Rotation** is `dssone-server -rekey` with `DLP_CA_KEK` (current) and `DLP_CA_KEK_NEXT` (next),
or the `DLP_KMS_NEXT_*` set, **with the control plane stopped**: a running replica still
holds the old key and would keep sealing new rows under it. Then set the new key as current,
start, and confirm with `-verify`. Keep the old key until `-verify` is clean; it is the only
way back. Moving onto or off a customer-managed key manager is the same command.

**Platform tokens.** `-platform-admin-token` and `-status-admin-token` are bearer tokens
compared in constant time, each behind a per-source rate limit (20 attempts per 5 minutes
for the platform operations). They are platform-level, not tenant roles: an incident is a
message to every tenant and a suspension is something no tenant may do to itself. Hold them
in the operator's secret store, use two different values, and rotate them by redeploying.
Every platform operation is audited into the affected tenant's log with the actor
`platform` (`auditAsPlatform`); status incident writes are logged with the request id and
have no tenant audit row because there is no tenant.

**Development authentication must be off.** `-dev-principal` and `DLP_DEV_TOKEN` unset;
`DLP_LICENSE_PUBKEY` unset. Check the first start-up log for the absence of "DEVELOPMENT
AUTHENTICATION ENABLED" and for `key_source=build` on the licence line.

**The licence file** (private edition) is signed by the vendor key compiled into the release
build and bound to the deployment id recorded in the `deployment` table on first start
(`0022_deployment_identity.sql`). Rebuilding a deployment from scratch produces a new id and
needs a re-issued licence. An expired licence is reported (`GET /api/v1/license`,
`dssone_license_valid`) and never stops the process: a lapsed invoice must not stop a
deployment from protecting data.

**Database passwords.** `deploy/bootstrap.sql` creates the three roles with the passwords
passed through `psql -v migrate_password=... app_password=... system_password=...`
(`deploy/bootstrap.sh` does this from the air-gap manifest's `.env`). Run bare, each
defaults to `change-me-in-production`. Confirm none of the three roles still has it.

**Agent listener certificate.** `-agent-cert`/`-agent-key` is the server side of the mTLS
listener. Agents pin the per-tenant CA for their own client certificates
(ADR-0006); the server certificate is ordinary TLS and is renewed by redeploying the files.
`deploy/production/agent-certs.sh` mints the pair — self-signed for a pilot,
or a CSR for the CA a fleet already trusts — and its SAN must be the name
`DLP_AGENT_URL` carries.
The listener advertises no client-CA names in its CertificateRequest and verifies each
client certificate against the issuing tenant's CA alone (`docs/AGENT_PROTOCOL.md` §1), so
the tenant count does not bound how many agents can complete a handshake.

## 4. Database

**Roles** (`deploy/bootstrap.sql`, run once as a superuser before the first migration;
`store.Migrate` refuses to run until `dlp_app` and `dlp_system` exist):

| Role | Used by | Rights |
| --- | --- | --- |
| `dlp_migrate` | `-migrate`, via `DLP_MIGRATE_DATABASE_URL` | owns the schema; subject to RLS like everyone else because every tenant table is `FORCE ROW LEVEL SECURITY` |
| `dlp_app` | every request handler, via `DLP_DATABASE_URL` | select/insert/update/delete on tenant tables, bound to one tenant per transaction by `set_config('app.tenant_id', ..., true)`; no DDL; **no update or delete** on `audit_log`, `policy_versions`, `events`, `policy_bundles`, `device_certificates`; **no select** on `tenant_cas`, `tenant_signing_keys`, `tenant_oidc` |
| `dlp_system` | the second pool, via `DLP_SYSTEM_DATABASE_URL` | `BYPASSRLS`, for the handful of genuinely cross-tenant operations; still no update or delete on `audit_log`; the only role that may write the system tables below |

**Tables without row-level security**, because their rows exist before or outside any
tenant. They are the ones to think about in a backup policy and a data-residency answer:
`schema_migrations`; `deployment_key` (0020) and `deployment` (0022, exactly one row: the
installation's id, clock high-water mark and last licence); `login_rate_limits` (0030, the
shared fixed-window counter behind every throttle); `signups` (0053, sign-ups in flight,
codes stored hashed, `dlp_system` only); `status_samples`, `status_incidents`,
`status_updates` (0055, the public status page, `dlp_app` may only read them).

**Migrations** are the embedded `internal/server/store/migrations/*.sql`, applied in
filename order, each in its own transaction, recorded in `schema_migrations`
(`store/migrate.go`). The set is `0001` through `0057`; `0050` and `0052` do not exist and
`0054` is two files (`0054_billing.sql` sorts before `0054_tenant_region_plan.sql`), which
is fine because order is the sorted filename, not the number. An applied migration's
content is fixed: a correction is a new file (`0021`'s header is the precedent). Ones that
need care on a populated database:

- **Lock waits.** Every migration waits at most 5 s for any one table lock
  (`lock_timeout`, set per transaction, and per session around a `-- dssone:no-transaction`
  file). A migration refused for a lock (SQLSTATE `55P03`) is rolled back and retried up
  to 6 times with a growing pause (2 s, 4 s, ...), then `-migrate` fails with the lock
  error and records nothing; run it again when the long query has finished. This keeps a
  live deploy's DDL from queuing every events or audit query behind one long reader. It
  bounds the wait for a lock, not how long a granted lock is held: `0227` validates the
  `0152`/`0210` checks by scanning `events` and `audit_log` under `SHARE UPDATE EXCLUSIVE`,
  which lets reads and writes go on; the one thing it can hold up is partition
  maintenance's `CREATE TABLE ... PARTITION OF events`, which gives up after its own 5 s
  (`events_create_month_partition`) and leaves the month for the next hourly pass, so
  ingest never queues behind it for longer than that. `0228` builds its index
  `CONCURRENTLY` and is safe to re-run.

- **`0018_composite_set_null.sql`** re-creates every composite `on delete set null` foreign
  key, revalidating the one on `events` under `ACCESS EXCLUSIVE`. On a large event table
  this is the long step; it is why migrations are a job the operator runs and times, not
  something folded into start-up (`deploy/airgap/compose.yml` says so beside its `migrate`
  service).
- **`0009_triage.sql` and `0021_triage_backfill_redo.sql`** are the two data backfills.
  0009's `UPDATE`s matched zero rows everywhere because `dlp_migrate` is subject to forced
  RLS and binds no tenant; 0021 redoes the work by disabling RLS on `incidents` for the
  duration of its own transaction. Any future data migration has to be written the same
  way; the upgrade test is what would have caught 0009.
- **`0053`, `0054_billing`, `0054_tenant_region_plan`, `0056`** each `add column if not
  exists` on `tenants` (`region`, `plan`, `trial_ends_at`, `seat_limit`, `billing_cycle`,
  then `pending_plan`, `period_ends_at`, `cancel_at_period_end`, then the suspension,
  dunning, read-only and OTP-fallback columns). The repetition is deliberate so the files
  apply cleanly in any order; it also means an operator who sees the same `ALTER` three
  times in the log is not looking at a loop. All have defaults or are nullable, so no
  table rewrite blocks on existing rows beyond the column add itself.
- **`0055_status_incidents.sql`** adds the three status tables above and
  `users.last_seen_release`; **`0057_onboarding.sql`** adds `users.onboarding_dismissed_at`.
  Both `if not exists` on shared tables.
- **`0048`** is the only `alter column` in the set: `service_account_tokens.expires_at drop
  not null`.

**Backups** are the operator's: `pg_dump -Fc` of the one database, on whatever schedule the
retention promise to tenants needs, plus the key encryption key held somewhere the dump is
not. The restore procedure, the four `-verify` checks and the drill that was actually run
are in [runbooks/disaster-recovery.md](runbooks/disaster-recovery.md).

- [ ] Continuous WAL archiving and base backups are on, so a restore can target a point in
  time (PITR), not only the last dump. Guidance, settings and an unmeasured targets table:
  [deploy/production/POSTGRES_HA.md](../deploy/production/POSTGRES_HA.md).
- [ ] The database has a synchronous standby in a second availability zone (managed
  Multi-AZ, or three Patroni nodes), and `DLP_DATABASE_URL` names the cluster endpoint.
- [ ] The key encryption key (or key manager key) is backed up separately from the database
  backups; a PITR database without the matching key is not usable.
- [ ] The object store, if used, has versioning and replication (S3) or erasure coding
  (MinIO).
- [ ] The [restore drill](runbooks/restore-drill.md) has been run at production data
  volume, and the measured times recorded. No RTO or RPO is stated anywhere in this
  repository, and this document does not add one.

**Pool size.** `dssone_db_pool_connections{state=...}` and
`dssone_db_pool_acquire_waits_total` are exported every 15 seconds (`pollPoolStats`); a rising
wait count is the early warning that the pool is too small for the replica count.

## 5. Background workers and multi-replica behaviour

Every replica is the same process with the same flags; there is no leader election and no
special replica (`docs/features/11-platform-deployment.md`). Every loop `main.go` starts is
declared safe on every replica, and the mechanism is named below so the claim can be checked.
Each publishes `dssone_worker_runs_total`, `dssone_worker_errors_total` and
`dssone_worker_last_run_timestamp_seconds` labelled `worker=<name>` where it calls
`WorkerPass`.

| Loop | Interval | On every replica because | Metric label |
| --- | --- | --- | --- |
| Bundle poller (`bundle.Service.Run`) | 2 s | fans out only to its own long-poll waiters | — |
| Device command poller (`commands.Service.Run`) | 2 s | same | — |
| Webhook deliveries (`webhooks.Service.Run`) | 15 s, woken by `Emit` | a due row is claimed with a locked `UPDATE` and a 2-minute lease; replicas split the queue | — |
| Notification ticks (`maintenance.RunNotificationTicks`) | 5 min | each write is idempotent: a row is marked emailed once; the weekly summary is keyed | `notifications` |
| Quarantine sweep | 1 h, once at start | one idempotent `UPDATE` | `quarantine` |
| Escalation sweep (SLA breach) | 5 min, once at start | one idempotent `UPDATE`; the email on top is best-effort and nil-safe without SMTP | `escalation`, `risk_threshold` |
| Fleet gauges | 1 min, once at start | reads only; every replica reporting the same deployment-wide numbers is correct | `fleet_spool`, `fleet_siem` |
| **Account sweep** (`maintenance.RunAccountSweep`) | 5 min, once at start | three idempotent `UPDATE`s | `account` |
| Billing period sweep (`billing.RunPeriodSweep`) | 1 h | a tenant rolled by one replica is no longer due for the next | — |
| Rollout promoter (`rollout.Service.Run`) | 1 min | `AdvanceRollout` takes a row lock | — |
| Compliance snapshotter | 1 h | unique constraint on (tenant, date) refuses the second write | `compliance_snapshot` |
| Retention sweeper | 6 h | batches taken `for update skip locked`; deleting an already-deleted row is not an error | `retention` |
| SIEM forwarder | 10 s | a destination is drained only under a 5-minute lease held per process | — |
| Status sampler (`status.Service.Run`) | 5 min | a sample is keyed by the minute; replicas agree rather than duplicate; also prunes samples past 90 days and incidents past two years | `status_samples` |
| Licence clock (`licensing.Service.Run`) | 1 h | `greatest(...)` on one row | — |
| Pool stats (`pollPoolStats`) | 15 s | reads only | — |

Two things about this table matter for go-live:

- **The account sweep only runs when SMTP is configured.** In `main.go` the
  `go maintenance.RunAccountSweep(...)` line sits inside the `default:` arm of the SMTP
  switch, so a deployment without `-smtp-host` and `-smtp-from` never records dunning steps,
  `read_only_since` or a non-payment suspension. The request path derives the same state
  from the clocks on every request (`internal/server/tenancy`), so a trial still ends and a
  console still goes read-only; what is missing is the persisted record a transition
  happened once, which is what the planned per-step emails key off.
  `docs/features/14-account-lifecycle.md` describes the sweep as running "every 5 minutes on
  every replica" without this condition.
- **Nothing must run exactly once at runtime.** The operations that must run once are the
  ones that exit: `-migrate` (one job, before the new binary serves; the air-gap manifest
  gates the server on `service_completed_successfully`), `-rekey` (with every replica
  stopped), and `-verify` after a restore. Posting a status incident is a person with the
  status token, not a worker.

The agent path does not consult account state: a suspended tenant's devices keep enforcing
the last published bundle and keep delivering events (`internal/server/api/account.go`'s
header). What the state gates is the console: writes answer 423 Locked while read-only,
`POST /api/v1/enrollment-tokens` is refused while enrollment is paused, and non-owners of a
suspended workspace are refused on every request, not only at sign-in.

**Two-person approval and break-glass (migrations 0083, 0084; FEAT-004).** Not required to go
live, but decide before the first customer does:

- [ ] Opt in `two_person` for `retention.change` and `billing.change` on workspaces that
  need separation of duties (`PUT /api/v1/change-approvals/settings`). The default is
  `direct`.
- [ ] Think before enabling it on `enforcement.disable`: it puts a second person in front of
  the panic button. Re-enabling is never gated.
- [ ] Route the `breakglass.activated` webhook and notification kind to the on-call channel,
  and confirm an owner exists on every workspace (the alert goes to owners).
- [ ] Alert on a stale `dssone_worker_last_run_timestamp_seconds{worker="breakglass_expiry"}`;
  the sweeper only audits and alerts, it does not enforce expiry (see
  `docs/runbooks/break-glass.md`).

## 6. Security posture

**Console headers** (`api.ConsoleHandler` → `setSecurityHeaders`, `internal/server/api/console.go`),
set on every response the console file server makes:

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
  img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none';
  base-uri 'none'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: same-origin
X-Frame-Options: DENY
Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()
```

No inline script, no `eval`, nothing may frame the console. `style-src 'unsafe-inline'` is
the one allowance, for React's style attributes. Hashed assets under `/assets/` are served
`immutable` for a year; `index.html` is `no-cache`, so a deploy does not leave browsers
pinned to an old bundle talking to a new API. These headers are set by the console handler,
not by the JSON API; the API's responses carry `X-Request-Id`. The proxy in front should
add `Strict-Transport-Security`; the binary does not, because it never sees TLS on the
console port.

**Cookies** (`internal/server/api/session.go`, `oidc.go`, `otp.go`, `signup.go`,
`workspaces.go`, `account.go`): `HttpOnly`, `SameSite=Lax`, and `Secure` whenever the
request reached the console over HTTPS -- `requestIsHTTPS` (`helpers.go`), which checks
`X-Forwarded-Proto` as well as `r.TLS`, since the console listener is plain HTTP behind the
proxy and `r.TLS` alone is always nil there. The proxy must still redirect `http` to
`https` and set `X-Forwarded-Proto` honestly (every proxy in `deploy/` does); a deployment
whose proxy does neither gets a `Secure: false` cookie exactly as before this was fixed, and
`TestSessionCookieIsSecureBehindAReverseProxy` (`session_test.go`) is what would catch a
regression back to the `r.TLS`-only check. State-changing requests with a session cookie are
refused unless same-origin
(`sameOriginRequest` in `middleware.go`, 403 "cross-origin request refused"), which is why
`Lax` is sufficient against cross-site writes. Sessions last 24 hours
(`store.SessionLifetime`) and end sooner after the workspace's idle timeout
(Sign-in settings, 5 minutes to 24 hours, default 24 hours); `last_seen` drives both and the
session list. Service-account bearer tokens and the per-tenant OIDC flow are the other two
credentials; without `-dev-principal` the generic bearer verifier is `auth.Disabled` and
answers 401, which is correct.

**Rate limits**, all one fixed-window counter in `login_rate_limits`, all failing open on a
store error so an outage is not also a lockout (`docs/features/13-production-readiness-operations.md`):

| Surface | Key | Budget |
| --- | --- | --- |
| `POST /api/v1/session` | client IP | 20 / 5 min |
| OTP request, OTP verify | client IP | 5 / 5 min; 10 / 15 min |
| Sign-up request, verify, slug availability | client IP | 5 / 5 min; 10 / 15 min; 120 / 5 min |
| OIDC start, callback | client IP | 20 / 5 min each |
| Break-glass recovery code | client IP | 3 / 15 min |
| Platform account operations | client IP | 20 / 5 min |
| Every authenticated console request | principal id | 600 / min |
| Agent enrollment | client IP | 30 / 5 min |
| Ingest | tenant id from the client certificate | 250,000 events / min |

`clientIP` is the first `X-Forwarded-For` entry when present, else the peer address. That
header is client-controlled unless the proxy rewrites it, so every per-IP limit above is
only as good as the edge: the proxy must overwrite `X-Forwarded-For`, not append to it.
Gateway-level rate limiting is outside this repository by design (`docs/ARCHITECTURE.md`).

**Break-glass.** Saving an SSO configuration (OIDC or SAML), or an owner under Security
controls → Sign-in security, mints a recovery code shown once and stored hashed
(`tenant_signin_recovery`, 0116; before that `tenant_oidc.recovery_code_hash`, 0056). `POST /api/v1/auth/recovery` with the
tenant, an owner's email and the code opens a session flagged `break_glass`
(`sessions.break_glass`), audited as `session.break_glass` and logged at warn. From that
session an owner may open email codes for everyone (`POST /api/v1/auth/oidc/fallback`,
audited `auth.otp_fallback`, sets `tenants.otp_fallback_until`) or fix the SSO
configuration, which rotates the code and ends the fallback. Non-owners are refused.

**What is audited.** Every tenant-scoped write the console performs appends to the tenant's
hash-chained `audit_log` (`store.AppendAudit`: per-tenant advisory lock, each row hashes its
predecessor; `-verify` recomputes every chain). Actions include `tenant.create`,
`session.create/revoke/switch/break_glass`, `auth.otp_fallback`, `oidc.configure`,
`user.create/role_change/suspend/remove/reinstate/sessions_revoke`,
`invitation.create/resend/revoke`, `api_key.create/revoke`,
`service_account.create/disable`, `service_account.token.create/revoke`,
`policy.create/update/publish/enable/disable/delete`, `enforcement.enable/disable`,
`rollout.promote/halt`, `incident.assign/status/resolve/note/breach_notification_draft/ticket_created`,
`approval.decide`, `device.enroll/retire/reinstate/revoke_certificates/pin_ring/unpin_ring/label/query`,
`device_group.create`, `dataset.upload/delete`, `fingerprint.upload/delete`,
`dsar.export/erase`, `evidence.view/denied`, `retention.configure`,
`working_hours.configure`, `privileged_users.configure`, `escalation_contacts.configure`,
`risk_ticket_threshold.configure`, `siem.configure/delete/test`, `ticketing.configure/delete`,
`webhook.create/rotate/pause/resume/remove`, `notification_route.create/delete/test`,
`notification_preferences.update`, `quiet_hours.update`, `notifications.test_email`,
`label.put/delete`,
`billing.plan_change/plan_schedule/contact_sales/seats_add/cancel/keep/details_update/invoices_export`,
`onboarding.dismiss`, `compliance.snapshot`, and the four `account.*` platform operations
with actor `platform`. `audit_log` is append-only by grant for both runtime roles.
Status-page writes are not audited (no tenant).

**Not authenticated, by design:** `/healthz`, `/readyz`, `GET /api/v1/status` (no tenant
data), `GET /api/v1/releases`, the sign-in, OTP, sign-up, OIDC and recovery endpoints, and
`/metrics` on its own listener.

## 7. Monitoring

**Liveness and readiness** are different questions (`internal/server/api/handlers.go`):
`GET /healthz` is 200 whenever the process answers HTTP and never touches the database;
`GET /readyz` pings the `dlp_app` pool and answers 503 "database unavailable" on a blip. Point
the load balancer and the orchestrator's readiness probe at `/readyz` and the liveness probe
at `/healthz`: a database outage should drain traffic, not restart every replica. The image
has no shell or curl, so a container healthcheck is `dssone-server -health-check
http://127.0.0.1:8080/readyz`, which exits non-zero unless it gets a 200.

**Metrics** (`-metrics-addr`, Prometheus text format, `internal/server/metrics`):
`dssone_build_info{version,commit}`, `dssone_http_requests_total`,
`dssone_http_request_duration_seconds`, `dssone_db_pool_connections{state}`,
`dssone_db_pool_acquire_waits_total`, `dssone_events_total`, `dssone_events_rejected_total` (dropped
for good), `dssone_ingest_throttled_total` (refused with `Retry-After`, still spooled on the
endpoint), `dssone_enrollments_total`, `dssone_endpoint_events_dropped_total`,
`dssone_endpoint_spool_events` and `_max`, `dssone_fleet_devices`, `dssone_siem_backlog_seconds`,
`dssone_siem_destinations`, `dssone_license_valid`, `dssone_license_expiry_timestamp_seconds`,
`dssone_license_seats_used` / `_max`, `dssone_content_pack_version`, `dssone_kms_requests_total`,
`dssone_kms_request_duration_seconds`, and the three worker series above. The one alert worth
writing first is `time() - dssone_worker_last_run_timestamp_seconds > <interval>` per worker:
this codebase has shipped background jobs that never ran at all, and that is the shape that
catches it.

**The status page.** `GET /api/v1/status`, the console's `/status` route (reachable
signed out) and the JavaScript-free HTML page at `GET /public/status` (same data, same
cache, a tight CSP; tests assert it carries no tenant string or id) probe six components live, cached 30 seconds, with 90 days of history from
`status_samples`: Console (`index.html` readable), Agent API (database ping, degraded over
250 ms, outage over 2 s), Event ingestion (a rolled-back insert, same bands), Bundle signing
(a sealer is loaded), Webhooks & SIEM (enabled destinations whose last error is newer than
their last success, across every tenant; the public note is count-free), Sign-in (each configured OIDC issuer's discovery
document). Overall is the worst component. A day with no samples draws as unknown, never
healthy. Incidents are posted with the status token (section 2); the `curl` examples are in
`docs/features/13-production-readiness-operations.md`.

**Webhooks failing state.** A delivery gets five attempts over about four hours
(`webhooks.MaxAttempts`, backoff 5, 20, 60 and 155 minutes) and is then parked for the
console's Retry button. An endpoint is flagged `failing` after three consecutive failures
(`webhooks.FailingAfter`) and clears on the next success; the status page's Webhooks & SIEM
component reads that flag, with SIEM and ticketing destinations, as degraded (some failing)
or outage (all failing). A deployment without a key encryption key fails every delivery
with "cannot sign" rather than sending an unsigned notice.

**Logs** are JSON on stderr at Info and above. Lines to look for on a fresh deploy: the
`listening` line per listener with `version` and `commit`; `key encryption key verified`
(or `recorded for this database` on the very first start; `KEY ENCRYPTION KEY REPLACED` at
error level means someone used `-accept-kek-change`); `licence` with `key_source=build`;
`email sign-in available`; `single sign-on available`; `serving console`; and the absence
of every "is not set" line in section 2 that the deployment did not intend.

## 8. Known gaps

Stated in the code and in `docs/features/`; repeated here so go-live does not discover them.

- **There is no payment processor.** `billing.Provider` is the seam and `billing.Manual` is
  the only implementation: an invoice with an amount is recorded `open` and nothing is
  charged; a zero-amount invoice is `paid`. `PUT /api/v1/billing/details` refuses
  `payment_method_kind: card`. The console says the provider is "manual". The dunning clock
  starts only when the operator calls `POST /api/v1/account/payment-failed` by hand
  (`docs/features/14-plans-and-billing.md`, `14-account-lifecycle.md`).
- **Enterprise is contact-sales.** `POST /api/v1/billing/plan {plan: "enterprise"}` answers
  `contact_sales` and audits `billing.contact_sales`; the plan has no price
  (`billing.ErrCustomPlan`). Invoice documents (PDF) are not generated.
- **Push and Slack DM notifications are not available.** `notification_preferences` carries
  `push` and `slack_dm` columns, the API reports both `available: false, "Not available yet"`,
  and a preference asking for either is refused with 400. Email is the only personal
  channel; workspace routes (email, Slack, Teams, webhook, PagerDuty incoming webhooks) are
  separate and do work (`docs/features/14-notifications.md`).
- **Lifecycle emails are partly built.** Invitations are emailed when SMTP is configured and
  the SLA-breach email goes to an incident's assignee and escalation contacts; cancellation
  emails every owner. The trial-ending emails (7, 3 and 1 day) and the per-step dunning
  emails are **not sent**: the account sweep records each transition once so they can be,
  and nothing sends them yet. The abandoned sign-up sweep for `signups` rows past
  `expires_at` is not built either.
- **No email subscription on the status page.** The Subscribe button is rendered disabled
  and says so (`web/console/src/pages/Status.tsx`).
- **One deployment is one region.** `tenants.region` is recorded at sign-up (`ap-south-1`,
  `eu-central-1`, `us-west-2` are offered) and `-region` labels the status page, but nothing
  routes a tenant to a different deployment; data lives where the deployment runs. The
  region-degradation banner in the console is guarded on the status endpoint reporting
  `degraded`.
- **Rate limiting at the gateway, an SLA and support tiers, a third-party security audit, a
  load test on production-shaped hardware, an RTO/RPO** are the unfilled items in
  `docs/features/13-production-readiness-operations.md` and
  `runbooks/disaster-recovery.md`. `-role ingest` now runs as its own tier (off by default in
  the manifests); `-role worker` still does not exist, so the periodic workers run inside the
  console-serving roles.
- **`make e2e` is not in CI** and does not exercise the KEK-, SMTP- or licence-dependent
  paths (section 1).

## 9. Rollback

**Roll the binary back; leave the migrations in place.** There are no down migrations in
this repository (`store/migrate.go` only applies), and a `schema_migrations` row is never
removed. The question is therefore whether a previous binary runs against a newer schema,
and for this migration set the answer is yes, with the caveats below.

Every migration from `0019` onward is additive or loosening, read file by file: new tables
(`webhook_*`, `notification_*`, `notifications`, `signups`, `invoices`, `billing_details`,
`plan_changes`, `status_*`, and the earlier feature tables), new nullable or defaulted
columns on `tenants`, `users`, `sessions`, `tenant_oidc` and others, new indexes, and one
`drop not null` (`0048`). The only migrations that change an existing column's meaning or
constraints are `0009`/`0021` (the resolved-incident backfill) and `0018` (re-created foreign
keys with the same semantics the application always assumed), both long behind any binary
still deployable. An older binary neither selects nor writes the columns it does not know,
and `PendingMigrations` (`store/sealed.go`), which `-verify` uses, lists only *embedded
migrations not yet applied*, so an older binary's `-verify` reports `schema` clean against a
newer database: extra applied rows are not a failure.

What a rollback does lose, until the newer binary returns:

- Rows the newer binary wrote into tables and columns the older one ignores keep existing
  and are served again on roll-forward. Sign-ups in flight expire; parked webhook deliveries
  stay parked; `status_samples` has a gap the page draws as unknown.
- Vocabulary the older binary does not know (a channel, a notification kind, a webhook event,
  a plan name introduced in the release being rolled back) is stored in `text` columns and
  read back as an unknown value. Check the release notes for the pair of versions involved;
  this document does not claim it is harmless for every pair.
- Agents are unaffected by a control-plane rollback: they keep enforcing the last bundle and
  spool events for up to seven days (`docs/AGENT_PROTOCOL.md`), deduplicated on
  `(tenant_id, event_id)` when they reconnect.

Procedure:

1. Stop or scale down the new replicas; start the previous image with the same flags and
   environment. The process holds no durable state (`runbooks/disaster-recovery.md`).
2. Do **not** restore the database to roll the schema back. A restore discards every event,
   incident and audit row written since the dump, and the audit hash chain will say so to
   the next `-verify`. The schema is the one thing that must only move forward.
3. Run `dssone-server -verify` with the previous binary against the live database. `schema`,
   `deployment`, `sealed` and `audit` should all be clean.
4. If the release included a key rotation (`-rekey`), the rollback must run under the **new**
   key: the database is sealed under it now. The old key opens nothing after a rotation,
   which is why `-rekey` tells you to keep it only until `-verify` is clean, not as a
   rollback path.
5. Watch `/readyz`, the `listening` log line's `version`, and
   `dssone_worker_last_run_timestamp_seconds` per worker, as for a forward deploy.

Rolling the schema back is possible only by restoring a dump taken before `-migrate` ran,
and only in the window before the new binary served traffic. If the migration itself is what
failed, nothing needs undoing: each file runs in its own transaction, so a failure leaves the
database at the last recorded migration and the previous binary keeps working against it.
