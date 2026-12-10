# Upgrading a self-hosted deployment, and rolling back

For the appliance, the compose stacks and the Helm chart. The rule behind every
step: **migrations only go forward**. A migration that dropped a column cannot
be reversed by another migration, so the rollback is always a restore of the
backup taken minutes before the upgrade. `dssonectl upgrade` will not migrate
without one.

Use the `dssonectl` of the release you are upgrading **to**: it carries that
release's migrations.

## 1. Plan

```
export DLP_MIGRATE_DATABASE_URL='postgres://dlp_migrate:...@db:5432/dlp?sslmode=require'
dssonectl upgrade plan
```

It prints what the database has, what this release would apply, and rehearses
every pending migration inside one transaction that is then rolled back, so a
migration that would fail on your data fails here instead. The rehearsal takes
the same locks the upgrade will, with a 5 second lock timeout: run it in a quiet
hour, or point it at a copy restored from last night's backup. `ready: NO` stops
here; the reason is printed. A database migrated by a NEWER release is refused
as a downgrade: that is a rollback (section 4), not an upgrade.

## 2. Apply

Compose or the appliance:

```
dssonectl upgrade apply \
  -backup-cmd 'docker compose -f /opt/dssone/compose.yml exec -T server /dssone-server -backup' \
  -backup-dir /var/lib/dssone/backups \
  -compose-file /opt/dssone/compose.yml \
  -from-version 2026.11.1 -to-version 2026.12.2
```

In order: the plan again (and refuse if not ready); the pre-upgrade backup with
the server's own encrypted, signed backup (`internal/server/backup`) -- if it
fails, nothing has changed; a record in `/var/lib/dssone/upgrades`
(`-state-dir`) naming the backup; the migrations; then, with `-compose-file`,
`docker compose up -d` with `TAG` set to the new version.

Helm: take the backup, then `helm upgrade`; the chart's migrate Job is a
pre-upgrade hook, so the new pods start only after it succeeds and the old ones
keep serving until then.

## 3. Check

`/readyz` answers 200; `dssonectl upgrade plan -dry-run=false` shows
`pending: 0`; the console's footer shows the new version; agents keep checking
in (Devices > Coverage).

## 4. Roll back

```
dssonectl upgrade rollback                    # prints the steps, runs nothing
dssonectl upgrade rollback -execute \
  -recreate-cmd 'psql "$DLP_ADMIN_DATABASE_URL" -c "drop database dlp" -c "create database dlp owner dlp_migrate"'
```

From the newest upgrade record: stop the server; recreate the database empty
(roles are cluster-wide and stay); restore the pre-upgrade backup with
`dssone-server -backup-restore`, which verifies its signature first; start the
previous `TAG`. Anything written between the backup and the rollback is lost --
if that window matters, restore to a point in time from the WAL archive instead
(`docs/runbooks/pitr.md`).

Helm: `helm rollback` alone puts old code on a newer schema and is never the
answer. Scale the Deployments to zero, restore as above, then `helm rollback`.

## When migrations change in a hosted deploy

The `deploy-temps` workflow posts every new migration -- its own explanation
and any drop, type change or bulk update -- as the run's summary, and the deploy
waits in the `production-migrations` environment for a second person's approval
(`docs/runbooks/release-approval.md`).
