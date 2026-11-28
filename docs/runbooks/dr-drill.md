# Disaster recovery drill

A scheduled rehearsal of [backup-restore.md](backup-restore.md), producing evidence an
auditor or a customer's security reviewer can read: what was restored, how long each step
took, and the `-verify` output. The incident-time procedure is
[disaster-recovery.md](disaster-recovery.md); the line-by-line `-verify` guide is
[restore-drill.md](restore-drill.md).

**Never point a drill at production.** It creates and drops databases. Run it on a scratch
Postgres, or on a scratch database on the same cluster with a superuser who cannot touch
anything else. The script only drops the `drill_*_<pid>` databases it created itself.

## Cadence

| Drill | How often | What it proves |
| --- | --- | --- |
| Scripted, seeded | every CI run (`restore-drill` job), and locally before a release that ships a migration | dump/restore mechanics and every `-verify` check work on the current schema; real rows, a sealed signing key and an audit chain survive; the chain check catches an edited row |
| Scripted, against a real backup | monthly | the backups you actually have restore and open under the key you actually hold |
| Full, timed | quarterly, and after any change to backups, keys, the database host or the object store | the whole recovery, people included, and a measured recovery time |

## The scripted drill

```sh
go build -o dssone-server ./cmd/dssone-server

# Seeded: a tenant, users, policies, a bundle, devices, events, incidents and an
# audit chain from e2e/cmd/seed, dumped and restored.
PGHOST=<scratch-host> PGPORT=5432 PGUSER=postgres PGPASSWORD=<superuser-password> \
DRILL_SOURCE=seed DRILL_OUT=./drill-evidence \
  bash scripts/restore-drill.sh

# Against a restored copy of a real backup (load the backup into a scratch
# database first; the script only reads the source).
PGHOST=... PGUSER=... PGPASSWORD=... \
DRILL_SOURCE=dlp_from_backup DLP_CA_KEK_FILE=/path/to/kek DRILL_ROLE_PASSWORD=<role-password> \
DRILL_OUT=./drill-evidence \
  bash scripts/restore-drill.sh
```

What it does, in order, and fails on the first thing that is wrong:

1. Creates the source (`fresh` or `seed`) or uses the database you named, read only.
2. Runs `dssone-server -verify` on the source. Every check must be `ok` or deliberately
   `skipped`, and `audit chain` must be `ok`.
3. Counts the rows of every table on the source, as the superuser (no row-level security).
4. `pg_dump --format=custom`, then a fresh database, `deploy/bootstrap.sql`, `pg_restore`.
5. `-verify` on the restored copy, with the same requirements.
6. Counts every table on the copy and requires the two lists to be identical.
7. Requires the audit chain's verified row count to equal `audit_log`'s row count on both
   sides, so the chain covered every row.
8. **Negative control**: edits one audit row in the restored copy and requires `-verify` to
   fail on `audit chain`. A check that cannot fail proves nothing. Off with
   `DRILL_TAMPER_CHECK=0`.
9. Prints the timings and drops what it created. `DRILL_OUT` keeps the evidence:
   `verify-*.txt`, `rows-*.txt`, `summary.txt`, `pg_restore.log`, `seed.json`.

No `psql`, `pg_dump` or `pg_restore` on the host? Set `PSQL`, `PG_DUMP` and `PG_RESTORE` to
wrappers that run them in a container next to the database (the script uses stdin and
stdout for the dump, so a `docker exec -i` wrapper works).

## The full drill (quarterly)

Run as a timed exercise with a scribe. The point is the clock and the gaps you find, not a
green run.

1. **Pick the backup** you would use in a real incident: the newest nightly dump, or a PITR
   target (record which). Do not take a fresh one for the drill.
2. **Fetch the key** from where it is kept, as the on-call person would. If that needs a
   person who is not on call, that is the first finding.
3. **Stand up the target**: a scratch Postgres of the same major version, sized like
   production if you want a recovery time worth quoting.
4. **Restore** following [backup-restore.md](backup-restore.md), path A (dump) or B (PITR).
   Start the clock at "start restore".
5. **Migrate, verify, count**: `-migrate`, `-verify`, and the row counts. Or run
   `scripts/restore-drill.sh` with `DRILL_SOURCE=<the restored database>`.
6. **Serve it**: start a server against the copy on a scratch port with
   `-dev-principal` off, sign in as a platform operator, and open one tenant's devices,
   events and audit log. Stop the clock at "a console page renders restored data".
7. **Agent check** (optional, recommended): enrol a test VM against the scratch server, or
   point a lab device at it, and confirm a heartbeat and an event land.
8. **Object store**: if one is configured, restore one evidence object from versioning or
   replication and open it through the console.
9. **Tear down**: drop the scratch databases, delete the scratch bucket, shred the key copy.
10. **Record** the result in the drill log below and file the findings.

## Pass criteria

- `-verify` ends `this database is usable by this process` on the restored copy, with
  `audit chain` `ok`.
- Row counts are identical between the backup source and the copy (or, for a PITR target,
  explained).
- The negative control fails as expected.
- A console page shows restored tenant data.
- The total time is recorded. Not compared against a target: there is no RTO in this
  repository until a full drill at production scale sets one.

## Drill log

Append one row per drill. Never edit an old row; add a correction row instead.

| Date (UTC) | Kind | Source | Tables / rows / audit rows | Dump size | Restore time | Total | Result | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-11-24 | scripted, seeded | `e2e/cmd/seed` into a scratch database, local Postgres 16 (docker, 127.0.0.1:5433) | 101 / 207 / 5 | 445 KiB | 4.0 s (bootstrap + restore) | 7.8 s | pass; negative control caught the edit | Local sandbox, toy data. Says nothing about production restore time. `deployment key` and `patch signing key` were `skipped` because no server had ever started against the source. |
| 2026-11-24 | scripted, existing database | a separately seeded scratch database, read only | 101 / 207 / 5 | 445 KiB | 3.7 s | 4.8 s | pass; negative control caught the edit | Same sandbox. Proves the "existing source" path and that the key must be supplied. |
| 2026-11-24 | scripted, fresh | migrated empty schema | 101 / 122 / 0 | 436 KiB | 3.9 s | 7.0 s | pass | 122 rows are migration-seeded static data. |

Not yet done, and needed before any recovery time is quoted to a customer: a full drill
against a production-sized backup of `postgres-main` on production-like hardware.
