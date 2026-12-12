# PostgreSQL: point-in-time restore and high availability

Everything this control plane knows lives in one PostgreSQL database (see
[docs/runbooks/disaster-recovery.md](../../docs/runbooks/disaster-recovery.md)). The
process holds no state, so the database is the thing to protect, and this page is
guidance for doing that on your own Postgres.

Status: written guidance. The settings below are standard PostgreSQL, pgBackRest and
Patroni options, but **none of this has been run against this product by its author**, and
no figure on this page was measured. Test every step with the
[restore drill](../../docs/runbooks/restore-drill.md) before you rely on it.

## Two things a database backup is not enough for

1. **The key.** A restored database is only usable with the `DLP_CA_KEK` (or the key manager
   key behind `DLP_KMS_*`) that sealed it. A point-in-time restore of a perfect database
   without the matching key is rows nobody can open. Back the key up separately from the
   database and restore it separately. `dssone-server -verify` is how you find out.
2. **The object store**, if you run one (`-objectstore-backend`). Evidence, reports and the
   log lake live there, not in Postgres. The database and the object store are restored
   independently; see "Object store durability" below.

## Point-in-time recovery (PITR)

PITR is continuous WAL archiving plus periodic base backups. It lets you restore to a chosen
moment, for example the minute before a bad migration or a mistaken bulk delete.

### On the primary

In `postgresql.conf`:

```
wal_level = replica            # the default; "minimal" cannot archive
archive_mode = on              # needs a restart to change
archive_timeout = 60           # force a segment switch at least every 60 s on a quiet system
# Pick ONE archiver. The stanza name "dssone" is a placeholder.
archive_command = 'pgbackrest --stanza=dssone archive-push %p'
# or, with WAL-G:
# archive_command = 'wal-g wal-push %p'
```

`archive_timeout` bounds how much recent activity can sit in an unarchived segment, which is
the main contributor to data loss on a total site loss. Lower values archive more small
segments.

### Base backups

pgBackRest, in `/etc/pgbackrest/pgbackrest.conf` (placeholders; the repository should be on
different storage, ideally in a different region, than the database):

```
[global]
repo1-type=s3
repo1-s3-bucket=<backup-bucket>
repo1-s3-endpoint=<s3-endpoint>
repo1-s3-region=<region>
repo1-retention-full=4          # keep four full backups
repo1-retention-diff=7
repo1-cipher-type=aes-256-cbc   # encrypt the repository; keep this passphrase with the KEK backup
repo1-cipher-pass=<passphrase>
start-fast=y

[dssone]
pg1-path=/var/lib/postgresql/18/main
```

A cadence to design around: one full backup weekly, a differential daily, continuous WAL.
Retention should cover your longest "we noticed late" window, not just the last good night.
With WAL-G the equivalents are `WALG_S3_PREFIX`, `wal-g backup-push` and
`wal-g delete retain FULL <n>`.

### Restoring to a point in time

On the replacement host, with PostgreSQL stopped and an empty data directory:

```
pgbackrest --stanza=dssone --delta \
  --type=time "--target=2026-01-31 09:41:00+00" \
  --target-action=promote restore
```

That writes the recovery settings for you. If you restore by another route, the settings are:

```
restore_command = 'pgbackrest --stanza=dssone archive-get %f "%p"'
recovery_target_time = '2026-01-31 09:41:00+00'
recovery_target_action = 'promote'
```

plus an empty `recovery.signal` file in the data directory (PostgreSQL 12 and later). Choose
a target **before** the damage, then check what you recovered before promoting traffic.

Then, before any agent or console user reconnects:

```
export DLP_DATABASE_URL=...  DLP_SYSTEM_DATABASE_URL=...
export DLP_CA_KEK_FILE=/path/to/the-matching-kek     # the key that sealed THIS database
dssone-server -verify
```

`-verify` must end with `preflight: this database is usable by this process`. Its checks are
listed in the [restore drill](../../docs/runbooks/restore-drill.md#reading-the-verify-output).

A point-in-time restore deliberately loses what happened after the target. Agents spool events
for up to seven days (`docs/AGENT_PROTOCOL.md`) and redeliver on reconnect, deduplicated on
`(tenant_id, event_id)`, so events the agents still hold come back. Console-side changes made
after the target (policies, users, incidents) do not.

## Multi-AZ and failover

### Managed Postgres (recommended unless you have a DBA team)

Use the provider's synchronous standby in a second availability zone: RDS Multi-AZ (the
instance deployment, or the Multi-AZ DB cluster), Aurora with a reader in another AZ, or
Cloud SQL / Azure Database high availability. Expect failover to take on the order of a minute
or two; **treat that as a design assumption to test, not a promise**. Existing connections
drop on failover. The server's pool reconnects, and `/readyz` returns 503 while the database
is unreachable, so a load balancer drains the replica meanwhile and recovers on its own. Use
the provider's cluster or writer **DNS name** in `DLP_DATABASE_URL`, never an instance IP.

Provider automated backups and their PITR are separate from Multi-AZ. Multi-AZ protects
against losing a zone; it replicates a bad `DELETE` just as faithfully. Turn on both.

### Self-managed: three nodes across three AZs

Run Patroni (with etcd or Consul, itself spread across three AZs) and three PostgreSQL nodes,
one per AZ. Two nodes cannot safely decide who is primary after a partition; three can.

The trade-off to decide on purpose:

| Setting | Effect |
| --- | --- |
| `synchronous_commit = on` with `synchronous_standby_names = 'ANY 1 (*)'` (or Patroni's `synchronous_mode: true`) | A commit waits for one standby. Data loss on losing the primary is expected to be zero for acknowledged commits; every write pays the round trip to a second AZ. |
| `synchronous_commit = off` / asynchronous standbys | Faster commits; a failover can lose the last moments of acknowledged writes. |

The audit log is a hash chain that tenants and auditors rely on, which is a reason to prefer
the synchronous setting here. That is a recommendation, not something this repository enforces.

Connection string for a multi-host setup, so a client finds the current primary:

```
DLP_DATABASE_URL=postgres://dlp_app:...@az-a:5432,az-b:5432,az-c:5432/dlp?target_session_attrs=read-write&sslmode=verify-full
```

Set the same on `DLP_SYSTEM_DATABASE_URL`. Alternatively, put a floating address or a
Patroni-aware load balancer in front and use a single host.

### PgBouncer

Tenant isolation binds with `select set_config('app.tenant_id', $1, true)` inside each
transaction (`internal/server/store/store.go`, `InTenant`). The third argument `true` makes
the setting local to the transaction, so it cannot outlive it. That means **transaction
pooling does not leak one tenant's binding to the next client**, which is the property you
need. Two things to check yourself, because they were not tested here:

- The driver (pgx) defaults to the extended protocol with prepared-statement caching. Under
  transaction pooling use PgBouncer 1.21 or later with `max_prepared_statements` set above
  zero, or add `default_query_exec_mode=simple_protocol` to the connection string. This
  repository does not configure a query exec mode.
- Run `-migrate` against Postgres directly, not through the pooler.

Session pooling is not a problem for the binding, since the setting is local to a
transaction in any mode.

## Object store durability

If you set `-objectstore-backend`:

- **S3:** enable bucket versioning, and cross-region replication if the data must survive a
  region. Add a lifecycle rule that expires noncurrent versions on the schedule your
  retention promise allows. Versioning also protects against a mistaken delete.
- **MinIO:** run a distributed deployment with erasure coding (several nodes with several
  drives each); a single-node single-drive MinIO has no redundancy. Configure site or bucket
  replication to a second site for region loss.
- **Filesystem backend (`fs`):** only as durable as the volume under it. Snapshot it on the
  same schedule as the database.

`dssone-server -verify` writes, reads back, opens and deletes a sealed canary object when an
object store is configured, so it tells you the store is reachable with working credentials.
It does not tell you the store is durable or that old objects are intact.

## Targets to design for, NOT measured

These are planning targets for a deployment built as described above. **They are not
measurements, not commitments, and not RTO/RPO figures for this product.** Establish real
numbers by running the restore drill at production data volume on production-like hardware.

| Failure | Mechanism | Data-loss target (RPO) | Time-to-recover target (RTO) |
| --- | --- | --- | --- |
| Process or host dies | restart or replace; no state | none | minutes |
| Primary database node dies, synchronous standby in another AZ | automatic failover | ~0 for acknowledged commits | 1 to 2 minutes, connections drop |
| Whole AZ lost | as above | ~0 with a synchronous standby | 1 to 5 minutes |
| Logical damage (bad delete, bad migration) | PITR to a time before it | up to `archive_timeout` of history before the target, plus everything after the target | hours; dominated by data volume |
| Region lost | restore from cross-region backup repository and WAL | bounded by WAL replication lag to the second region | hours; dominated by data volume |
| KEK lost with no backup | not recoverable | sealed values are permanently unreadable | not applicable |
