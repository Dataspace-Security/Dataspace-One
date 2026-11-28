# Restore drill

A step-by-step drill for proving that a backup of this deployment can be restored and used.
Run it on a schedule and after any change to backups, keys or the object store. It is the
procedure behind the control called "restoration testing" (ISO 27001 A.8.13 and similar),
and it produces the evidence for it: the `dssone-server -verify` output.

`scripts/restore-drill.sh` automates the database half of this on a scratch PostgreSQL and
runs in CI as the `restore-drill` job. It dumps a source (a fresh schema, a seeded one, or an
existing database you name), restores it, runs `-verify` on both, compares every table's
row count and the audit chain, and then proves the chain check fails on an edited row. It
was run locally against Postgres 16 in all three source modes on 2026-11-24 (results in
[dr-drill.md](dr-drill.md#drill-log)); the CI job itself has not been observed running. It is
not a substitute for running these steps against a real backup.

Related procedures: [backup-restore.md](backup-restore.md) (taking and restoring backups for
each deployment shape) and [dr-drill.md](dr-drill.md) (the drill schedule and its log).

Related: [disaster-recovery.md](disaster-recovery.md) (what to do in an incident),
[deploy/production/POSTGRES_HA.md](../../deploy/production/POSTGRES_HA.md) (backups, PITR,
failover).

## Before you start

- A **scratch** PostgreSQL server, never production. You will create databases on it.
- A PostgreSQL superuser for `psql`, `pg_dump` and `pg_restore`.
- The `dssone-server` binary of the same release as the backup, or newer.
- **The key that sealed the backup**: `DLP_CA_KEK` (or `DLP_CA_KEK_FILE`), or the `DLP_KMS_*`
  settings and credentials. Fetch it from where you keep it *separately* from the database
  backups. If you cannot, that is the drill's first finding.
- If the deployment uses an object store or patch distribution, the same settings the
  production server uses (`-objectstore-*` / `DLP_OBJECTSTORE_*`, `DLP_PATCH_REPO_DIR`), pointed
  at a **scratch** bucket or directory. `-verify` writes and deletes one small canary object
  there. Do not point a drill at the production bucket.

## 1. Restore with pg_dump and pg_restore

```sh
export PGHOST=<scratch-host> PGUSER=<superuser> PGPASSWORD=<password>

# Take the backup (skip if you are restoring an existing one).
pg_dump --format=custom --file=dlp.dump <source-database>

# Empty target, roles, and schema ownership.
createdb dlp_drill
psql -d dlp_drill \
  -v migrate_password='<pw>' -v app_password='<pw>' -v system_password='<pw>' \
  -f deploy/bootstrap.sql

pg_restore --clean --if-exists --dbname=dlp_drill dlp.dump
```

`pg_restore` may print warnings about objects that already exist. Note them; the verdict is
step 4.

### The point-in-time variant

If your backups are pgBackRest or WAL-G, restore to a chosen time instead, following
[POSTGRES_HA.md](../../deploy/production/POSTGRES_HA.md#restoring-to-a-point-in-time). Pick a
target time, restore onto a scratch host, let it promote, and continue from step 2. Record the
target time you chose and the time recovery reported it reached.

## 2. Apply migrations

A restore from an older release is missing newer migrations. Apply them with the migrate
role, which is the only one with DDL rights:

```sh
export DLP_MIGRATE_DATABASE_URL='postgres://dlp_migrate:<pw>@<host>:5432/dlp_drill'
dssone-server -migrate
```

Note how long it took. On a copy of production it is the number a maintenance window is
planned around. Already-applied migrations are no-ops.

## 3. Provide the key and the connection strings

```sh
export DLP_DATABASE_URL='postgres://dlp_app:<pw>@<host>:5432/dlp_drill'
export DLP_SYSTEM_DATABASE_URL='postgres://dlp_system:<pw>@<host>:5432/dlp_drill'
export DLP_CA_KEK_FILE=/path/to/the-kek-that-sealed-this-backup
# plus the object store / patch settings, if the deployment has them
```

## 4. Verify

```sh
dssone-server -verify
```

It exits non-zero if any check fails. Capture the output as the drill's evidence.

### Reading the verify output

A healthy run looks like this (details and timings vary):

```
  ok       schema                 up to date
  skipped  key manager            the key is held locally; there is nothing to reach
  ok       deployment key         matches this process
  ok       sealed values          all 7 in use open (...)
  ok       object store           objectstore:s3: sealed canary round-tripped (...); presign ok; 41ms
  ok       patch repository       objectstore:s3: canary published and re-hashed; presign ok; 55ms
  ok       patch signing key      the active key loads
  skipped  email relay            no SMTP relay configured; email sign-in is off by design
  ok       audit chain            1204 row(s) across 3 tenant(s) verify

preflight: this database is usable by this process
```

What each line means, and what to do when it says `FAILED`:

| Check | What it checks | If it fails |
| --- | --- | --- |
| `schema` | every embedded migration is applied | Run `-migrate` (step 2). |
| `key manager` | a configured key manager (Vault Transit) can wrap and unwrap a probe value; skipped for a local `DLP_CA_KEK` | Credentials or network from this host to the key manager. This is not a database problem. |
| `deployment key` | the canary recorded when the key was first established opens under this key | Wrong key or a corrupt restore: see the decision tree below. |
| `sealed values` | every sealed value in the database opens; names the first few rows that do not | Same decision tree. The rows named tell you what is affected. |
| `object store` | a sealed canary object is written, read back, opened, presigned if the backend supports it, and deleted | The store is unreachable, credentials are wrong, a bucket policy forbids a write, or the key cannot open what it sealed. Plain `skipped` means no object store is configured here. |
| `patch repository` | a canary is published through the same code path an approved package uses, re-hashed, and deleted | The same causes as the object store, or the `-patch-repo-dir` directory is not writable. |
| `patch signing key` | the active `patch_signing_key` row loads under this key; skipped if no key has been minted yet | Same decision tree as `sealed values`. |
| `email relay` | the SMTP relay the server would use answers, authenticates, and accepts the From address a sign-in code would send from; no mail is sent; skipped when no relay is configured | Not a database problem: the relay is unreachable, mis-credentialled, or refusing the From address. This is the check a "the sign-in code never arrived" report asks for, so a drill run has no relay and the line is `skipped`. |
| `audit chain` | every tenant's hash chain verifies | A dump taken mid-write or edited rows. Restore from a different backup. |

`skipped` is not a pass for that area: it means the check could not run here, and the line
says why. A report never contains plaintext, a canary's contents, or a presigned URL.

### Wrong key, or corrupt restore?

1. `key manager` failed: fix access to the key manager first. Nothing below is meaningful
   until it passes.
2. `deployment key` failed, or `sealed values` lists many rows across all tenants: almost
   certainly the **wrong key** (another environment's key, or a key from before a rotation).
   Find the key that was current when the backup was taken and re-run step 4. Do not use
   `-accept-kek-change` to make the error go away: it makes everything sealed under the old
   key permanently unreadable.
3. `deployment key` is ok but `sealed values` lists a few specific rows: those rows were
   sealed under an older key (a rotation, or `-accept-kek-change` earlier in the deployment's
   life), or the restore is partial. Compare against the backup source.
4. `schema` fails: run step 2.
5. `audit chain` fails with the key checks ok: the dump is inconsistent. Try another backup.
6. Everything but `object store` or `patch repository` is ok: the database is fine; fix the
   store's configuration. Restore the object store separately, as its own step.

## 5. Record the result

Keep: the date, the backup used (and the PITR target if any), the `-migrate` duration, the
full `-verify` output, and the total wall-clock time from "start restore" to "verify clean".
That last number, measured on production-sized data and production-like hardware, is the
only honest basis for stating a recovery time. Until you have it, the targets in
POSTGRES_HA.md are unmeasured.

## 6. Clean up

```sh
dropdb dlp_drill
unset DLP_CA_KEK DLP_CA_KEK_FILE DLP_DATABASE_URL DLP_SYSTEM_DATABASE_URL DLP_MIGRATE_DATABASE_URL
rm -f dlp.dump
```

Delete the scratch bucket or directory, and shred any copy of the key you fetched for the
drill. The drill must never have been pointed at production data stores.

## The scripted version

```sh
go build -o dssone-server ./cmd/dssone-server
PGHOST=... PGUSER=... PGPASSWORD=... bash scripts/restore-drill.sh
```

`scripts/restore-drill.sh` creates the scratch databases it needs, fills the source
(`DRILL_SOURCE=fresh` migrates an empty schema, `seed` runs `e2e/cmd/seed`, any other value
is an existing database it only reads), verifies it, dumps and restores into a fresh
database, verifies that too, compares row counts and the audit chain, runs the tamper
negative control, and drops what it created. Its header lists every variable; the
[DR drill](dr-drill.md#the-scripted-drill) page shows the common invocations. CI runs it as the
`restore-drill` job in `.github/workflows/ci.yml`, and `deploy/runbook_test.go` checks that
this document, the script, the CI job and the server's check names stay consistent.
