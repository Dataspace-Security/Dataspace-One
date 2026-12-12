# Backup and restore

How to back up a DSS ONE control plane and how to bring one back from a backup, for the
three Postgres shapes this repository deploys. The incident-time decision tree is
[disaster-recovery.md](disaster-recovery.md); the scheduled rehearsal is
[dr-drill.md](dr-drill.md); the `-verify` output is explained in
[restore-drill.md](restore-drill.md#reading-the-verify-output).

Status: the logical backup and restore path below (`pg_dump`, `pg_restore`, `-migrate`,
`-verify`, row counts, audit chain) is exercised by `scripts/restore-drill.sh`, which was run
on a local Postgres 16 with seeded data (see [dr-drill.md](dr-drill.md#drill-log)). The
physical/PITR path and anything specific to the hosted cluster has **not** been run by the
author of this page. Where a fact about the hosted cluster is not in this repository, this
page says so instead of guessing.

## What you are protecting

The `dssone-server` process holds no state. Everything is in these places, and a backup is
only complete when it covers all that apply:

| What | Where | Without it |
| --- | --- | --- |
| The database | one PostgreSQL database (`dlp`) | nothing: tenants, devices, events, policy, audit |
| The key encryption key | `DLP_CA_KEK` / `DLP_CA_KEK_FILE` (`secrets/ca_kek`), or the key manager key behind `DLP_KMS_*` | every sealed value (tenant CAs, bundle signing keys, webhook and SIEM secrets) is permanently unreadable |
| Role passwords and platform tokens | `.env` / `~/dssone/secrets.env` / Temps environment | recoverable: reset them, but the server cannot start until you do |
| Object store, if `-objectstore-backend` is set | S3 / MinIO bucket, or the `fs` directory | evidence files, reports and the log lake |
| Patch repository, if `-patch-repo-dir` is set | that directory (or the object store) | published patch packages; re-publishable from intake |
| Agent listener TLS certificate | `deploy/ingest-host` (`issue-cert.sh`) | re-issuable; devices pin the CA, not this leaf |

**Store the KEK backup apart from the database backups.** A thief with both has every
sealed secret; an operator with only the database has rows nobody can open. Two different
locations, two different access lists.

## The three shapes

| Shape | Postgres | Who runs backups |
| --- | --- | --- |
| Hosted service on Temps (`deploy/temps/deploy.sh`) | `postgres-main`, three members on the Temps mesh; the current primary is the member whose role agent answers `up` on port 6268 | the platform operator. **This repository does not record whether `postgres-main` has WAL archiving or base backups configured, where they go, or how long they are kept.** Confirm it and write the answer into the table at the end of this page. |
| Your own Postgres (`deploy/production/`) | managed (RDS, Cloud SQL, Azure) or self-managed Patroni | you; [POSTGRES_HA.md](../../deploy/production/POSTGRES_HA.md) is the guidance |
| Air-gapped bundle (`deploy/airgap/`) | one `postgres:18` container, volume `pgdata18` | you; there is no standby, so backups are the only protection |

## Backups

### 1. Logical: `pg_dump` (every shape)

A consistent snapshot of the one database, restorable anywhere with the same major version
or newer. Take it at least daily, and before every release that ships a migration.

```sh
# Run on a host that can reach the database, as a role that can read every table.
# The superuser is simplest. dlp_migrate owns the schema but every tenant table is
# FORCE ROW LEVEL SECURITY, so its pg_dump stops with "query would be affected by
# row-level security policy" (or, with --enable-row-security, dumps empty tables).
pg_dump --format=custom --file="dlp-$(date -u +%Y%m%dT%H%MZ).dump" "$SUPERUSER_URL"
```

- **On Temps**, point it at the current primary or at a standby. Find the primary the way
  `deploy/temps/deploy.sh` does: the member whose role agent on port 6268 answers `up`. A
  dump from a standby is fine and keeps load off the primary, but a long dump can be
  cancelled by replay conflicts; set `max_standby_streaming_delay` on that standby or dump
  from the primary off-peak.
- **Air-gapped**: `docker compose exec -T postgres pg_dump -U postgres --format=custom dlp > dlp.dump`
  (the `-T` matters: without it the dump is mangled by a TTY).
- Encrypt the file before it leaves the host, and copy it off the host. A dump on the same
  disk as the database is not a backup.
- Keep enough generations to cover your slowest "we noticed late" window, not only the last
  good night.

A logical dump is the right tool for: restoring into a scratch database for a drill, moving
to a new cluster, and recovering from "the cluster is gone". It is the wrong tool for "the
minute before a bad `DELETE`": that is PITR.

### 2. Physical and point-in-time: WAL archiving (HA clusters)

Continuous WAL archiving plus periodic base backups (pgBackRest or WAL-G), so a restore can
target a moment in time. Settings, a cadence and the restore command are in
[POSTGRES_HA.md](../../deploy/production/POSTGRES_HA.md#point-in-time-recovery-pitr). On a
managed database, turn on the provider's automated backups and PITR. Multi-AZ replication is
not a backup: it replicates a bad `DELETE` faithfully.

### 3. The key

```sh
# Wherever the KEK lives today (example: the production compose secret)
install -m 0400 deploy/production/secrets/ca_kek /secure/offline/location/ca_kek-$(date -u +%Y%m%d)
```

Record which KEK was current at each backup. After a rotation (`-rekey`), backups taken
before it need the **old** key; keep it until the last backup sealed under it has expired.

### 4. Check every backup, not only the first

A backup nobody has restored is a hope. Run `scripts/restore-drill.sh` against a recent
backup at least monthly ([dr-drill.md](dr-drill.md)), and the full drill quarterly.

## Restore

### A. Whole database, from a dump

Use this when the database is gone or unusable and a dump is the newest good copy.

1. **Stop writers.** Scale the console and the agent listener to zero (Temps: stop the
   `dataspace-one` project's production service; on the ingest host
   `docker compose stop ingest`). Agents keep enforcing from their cached bundle and keep
   undelivered events in their spool (capped at 500 MB per device, no age limit;
   `docs/AGENT_PROTOCOL.md` section 4), so this loses nothing that is still on endpoints
   unless a spool overflows.
2. **Create an empty database and the roles.** On a new or repaired cluster:

   ```sh
   createdb dlp_restored
   psql -d dlp_restored -v migrate_password=... -v app_password=... -v system_password=... \
     -f deploy/bootstrap.sql
   ```

   Roles are cluster-wide. If they already exist, `bootstrap.sql` leaves them and their
   passwords alone and only fixes schema ownership.
3. **Restore.**

   ```sh
   pg_restore --clean --if-exists --dbname=dlp_restored dlp-YYYYMMDDTHHMMZ.dump
   ```

   Warnings about objects that already exist are expected. The verdict is step 5.
4. **Migrate** if the running release is newer than the dump:
   `DLP_MIGRATE_DATABASE_URL=postgres://dlp_migrate:...@<primary>/dlp_restored dssone-server -migrate`.
   On Temps, use the primary found as in `deploy.sh`.
5. **Verify** with the key that sealed the dump:

   ```sh
   DLP_DATABASE_URL=postgres://dlp_app:...@<host>/dlp_restored \
   DLP_SYSTEM_DATABASE_URL=postgres://dlp_system:...@<host>/dlp_restored \
   DLP_CA_KEK_FILE=/path/to/the-kek-current-at-backup-time \
     dssone-server -verify
   ```

   It must end with `preflight: this database is usable by this process`, and `audit chain`
   must be `ok`. If `deployment key` or `sealed values` fail, you have the wrong key: see
   [restore-drill.md](restore-drill.md#wrong-key-or-corrupt-restore). Never reach for
   `-accept-kek-change` to make a restore pass.
6. **Compare row counts** against the dump's source if it is still readable (the query is
   `row_counts()` in `scripts/restore-drill.sh`). A table that is empty on the restore and
   not on the source is a partial restore.
7. **Switch over.** Either rename (`alter database dlp rename to dlp_broken; alter database
   dlp_restored rename to dlp;`, with no connections open) or point `DLP_DATABASE_URL`,
   `DLP_SYSTEM_DATABASE_URL` and `DLP_MIGRATE_DATABASE_URL` at the new name. On Temps the
   database name is also hard-coded in `deploy.sh`'s migrate URL (`/dlp`), so renaming is
   the smaller change.
8. **Start** the console, then the agent listener. Watch `dssone_events_total{outcome="accepted"}`
   climb as spooled events drain, and the devices page for check-ins.
9. **Write down** what was lost: console-side changes (policies, users, incident notes)
   made after the dump was taken are not coming back; endpoint events still spooled are.

### B. Point in time, after logical damage

The database is up but wrong (a bad migration, a bulk delete). Restore the cluster to a
time before the damage into a **new** data directory per
[POSTGRES_HA.md](../../deploy/production/POSTGRES_HA.md#restoring-to-a-point-in-time), then
continue from step 4 above. On a managed database, use the provider's "restore to point in
time" into a new instance and repoint the URLs. Record the target time you asked for and the
time recovery reports it reached.

### C. Primary lost, standby healthy

Not a restore. The cluster promotes a standby (Patroni or the provider). On Temps, the role
agent on the new primary starts answering `up` on 6268; the next `deploy.sh` run migrates
against it. The server's pool reconnects by itself; `/readyz` is 503 meanwhile. Run
`dssone-server -verify` once afterwards. If the standby was asynchronous, the audit chain
check is what tells you whether the cut left a chain inconsistent.

### D. One tenant

There is no per-tenant restore. Every tenant shares the database, and the audit chain is
per tenant but its rows sit beside everyone else's. Restoring one tenant's rows into a live
database by hand would also break that tenant's chain. If a single tenant needs data back,
restore the whole dump into a scratch database (path A, steps 2 to 5), and export what they
need from there with the console or the API.

To hand one tenant its own data (offboarding, portability, a legal hold), write a
per-tenant export. It holds only that tenant's rows, one CSV per table, read under the
tenant's own row-level security, and it is encrypted with the deployment KEK and signed
like a backup:

```
dssone-server -backup-tenant-export -backup-tenant-id <tenant uuid>   # DLP_BACKUP_DIR, DLP_CA_KEK set
dssone-server -backup-verify /var/backups/dssone/tenant-<id>.tenant.zip.enc
```

`index.json` inside lists the row count per table and any table the application role
could not read. An export is not a database dump: `-backup-restore` refuses it.

## What you need on hand during an incident

Fill this in for your deployment and keep it with the on-call notes, not in this repository.

| Question | Answer |
| --- | --- |
| Where are the nightly dumps, and who can read them? | |
| Is WAL archiving on for `postgres-main` / your cluster? Where to? Retention? | |
| Where is the KEK backup, and who holds access to it? | |
| Which KEK was current for each backup generation (rotation dates)? | |
| Who can stop and start the Temps service and the ingest host? | |
| Last successful drill (date, backup used, total time) | |
