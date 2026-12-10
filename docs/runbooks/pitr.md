# Point-in-time recovery

Restoring the database to a moment -- "just before 14:02, when the wrong
retention policy deleted a quarter of the incidents" -- rather than to last
night's backup. Needs WAL archiving to have been on since a base backup older
than that moment.

## Turning it on

1. PostgreSQL settings: `deploy/pitr/postgresql.pitr.conf` (`wal_level`,
   `archive_mode`, `archive_command`, `archive_timeout = 60`).
2. `deploy/pitr/archive-wal.sh` and `restore-wal.sh` at `/usr/local/bin` on the
   database host, and `DSSONE_WAL_ARCHIVE` in PostgreSQL's environment:
   `s3://bucket/prefix` (with `DSSONE_WAL_S3_ENDPOINT` for MinIO or Ceph),
   `gs://bucket/prefix`, or `file:///mnt/wal-archive` on a separate disk.
   Turn on bucket versioning or object lock: the archive is what you restore
   from after the database host is compromised.
3. A nightly base backup: `pg_basebackup -D <dir> -Ft -z -X fetch`. The
   appliance installs a timer for it; keep at least as many as the recovery
   window you promise.
4. Check `select * from pg_stat_archiver`: `failed_count` stays 0 and
   `last_archived_time` is within a minute.

The appliance (`deploy/appliance`) does all four. Managed PostgreSQL services
(RDS, Cloud SQL, Azure Flexible Server) have their own PITR; use theirs.

## Restoring

```
scripts/pitr-restore.sh -base /var/lib/dssone/basebackup/20261210T013000Z \
  -data /var/lib/postgresql/16/restore -target '2026-12-10 14:01:30+05:30'
```

Pick a target just before the mistake; recovery applies everything up to it
and nothing after. Restore into a NEW directory, never over the damaged one,
and start a second PostgreSQL on it (another port, or another container). Add
`-pause` to stop read-only at the target and look before promoting.

Then: run `dssone-server -verify` against the copy (schema, keys, sealed
values, audit chain); stop the server; point `DLP_DATABASE_URL`,
`DLP_SYSTEM_DATABASE_URL` and `DLP_MIGRATE_DATABASE_URL` at the copy (or swap
data directories); start the server; turn archiving back on with a NEW archive
prefix, because the copy is on a new timeline.

## What it costs and what CI proves

`scripts/pitr-drill.sh` runs in CI's restore-drill job: a primary with this
archiving, a base backup, a restore to a point in time (it must hold exactly the
rows written before the target), then a crash and a restore to the latest WAL
with `-verify`. It prints the measured RPO (crash to newest recovered commit)
and RTO (restore start to a verified copy) to the job summary and fails above
the SLO in `docs/SLO.md`. The drill's database is small: its RTO is a floor.
Real RTO is dominated by copying the base backup and replaying a day of WAL --
measure yours with `DRILL_OUT` against a production-sized copy, and expect
roughly the base backup size at disk speed plus WAL at about 100-300 MB/s
replay.
