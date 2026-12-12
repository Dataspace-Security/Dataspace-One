# Moving an install from PostgreSQL 16 to 18

The appliance (`deploy/appliance/`) and air-gapped (`deploy/airgap/`) stacks now run PostgreSQL 18. A new install needs nothing from this page.

**An existing install cannot just be restarted on the new image.** PostgreSQL does not open a data directory written by another major version, and the 18 image keeps its cluster in a versioned folder under `/var/lib/postgresql` instead of `/var/lib/postgresql/data`. For both reasons the stacks now use a new volume, `pgdata18`. The old `pgdata` volume is not touched and not removed: it is your way back until you have checked the move.

The method is a logical dump of the old cluster and a restore into the new one. It needs a maintenance window of roughly the time a dump and restore of your database takes; measure it on a copy first (see [restore-drill.md](restore-drill.md)).

## Before you start

1. Take a fresh backup and confirm it restores ([backup-restore.md](backup-restore.md)).
2. Stop the control plane so nothing writes: `docker compose stop server migrate` (service names as in your compose file). Leave `postgres` running.
3. Keep the old image tag you were running (`postgres:16`, or `postgres:16.4-alpine` for the air-gapped bundle) available; the dump is taken by the old server.

## Dump from the old cluster

```sh
docker compose exec -T -u postgres postgres \
  pg_dumpall -U postgres --clean --if-exists > pg16-dumpall.sql
```

`pg_dumpall` keeps the roles (the application, migrate and system roles and their grants) as well as the data. Check that the file is not empty and ends with `PostgreSQL database cluster dump complete`.

## Switch to 18 and restore

1. `docker compose down` (without `-v`: the old `pgdata` volume must survive).
2. Pull the new bundle or compose file. It points at `postgres:18` (appliance) or `postgres:18.7-alpine` pinned by digest (air-gapped) and at the `pgdata18` volume.
3. Start only the database: `docker compose up -d postgres`. On an empty `pgdata18` the image runs its first-start bootstrap (roles and row-level-security grants).
4. Load the dump: `docker compose exec -T -u postgres postgres psql -U postgres -v ON_ERROR_STOP=0 < pg16-dumpall.sql`. Errors saying a role or database already exists are expected for the objects the bootstrap created; any other error is not.
5. Start the rest: `docker compose up -d`. The migrate step runs and the server comes up.

## Check

- Sign in, open the audit log and run the audit-chain check; it must pass.
- `docker compose exec postgres psql -U postgres -c 'select version()'` reports 18.
- Row counts of the largest tables match the old cluster (`pgdata` can be started read-only on a spare host for comparison).

## Go back

Until you remove `pgdata`, going back is: stop the stack, restore the previous compose file and image tag, start. Anything written after the switch stays only in `pgdata18`.

When you are satisfied, remove the old volume yourself (`docker volume rm <project>_pgdata`). Nothing here deletes it.
