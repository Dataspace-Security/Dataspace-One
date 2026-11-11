# Deploying the multi-tenant service against your own Postgres

This is the SaaS shape (`-tenancy multi`), run with Postgres and SMTP you
already operate rather than the bundled, air-gapped single-tenant edition
under `deploy/airgap/`. Read
[docs/PRODUCTION_CHECKLIST.md](../../docs/PRODUCTION_CHECKLIST.md) alongside
this for the full reasoning; this file is the sequence of commands.

## 1. Bootstrap your Postgres (once)

On the Postgres server itself, as a superuser, create the database and run
the role bootstrap. `deploy/bootstrap.sql`'s own header explains what each
of the three roles it creates can and can't do.

```sh
createdb dlp
psql -d dlp \
  -v migrate_password='<pick one, openssl rand -base64 24>' \
  -v app_password='<pick another>' \
  -v system_password='<and another>' \
  -f deploy/bootstrap.sql
```

Keep those three passwords; they go in `.env` next, not back in this
database.

## 2. Configure

```sh
cd deploy/production
cp .env.example .env
```

Fill in `.env`: your Postgres host and the three passwords from step 1,
your ZeptoMail SMTP host/from-address/username/password, and generate the
two platform tokens (`openssl rand -base64 32`, twice). Both are now read by
the binary: `DLP_PLATFORM_ADMIN_TOKEN` (tenant suspend/payment ops) and
`DLP_STATUS_ADMIN_TOKEN` (status-page incidents) each back their respective
flag, so what you set here actually takes effect. Leave `DOMAIN` and
`DLP_BASE_URL` as the defaults for now if you don't have a domain pointed
here yet — see the comments in `.env.example` and in `Caddyfile` for
exactly what changes when you do.

```sh
mkdir -p secrets
openssl rand -base64 32 > secrets/ca_kek
```

That file is the single most important secret in this deployment —
everything sealed at rest (tenant certificate authorities, bundle signing
keys, webhook secrets) is permanently unreadable without it. Back it up
somewhere that is not beside your database backups.

## 3. Build

```sh
./build.sh
```

Builds the server binary deterministically, builds the console, and
produces a local `dssone:local` image. Re-run this whenever you pull
a new commit.

## 4. Run migrations and start

```sh
docker compose up -d
docker compose logs -f migrate   # watch it finish before checking the server
docker compose logs -f server    # look for "DEVELOPMENT AUTHENTICATION ENABLED" -- there should be none
```

The console is on `https://<DOMAIN>/` (port 443, via Caddy). Metrics are on
`127.0.0.1:9100` on the host only — that port has no authentication.

## 5. Verify

```sh
docker compose exec server /dssone-server -verify
```

Must end with `preflight: this database is usable by this process` before you
consider this live. No line may say `FAILED`; the object store and patch
repository lines are `skipped` unless you configured them.

## 6. What's deliberately not on yet

**Device enrollment** (the agent mTLS listener) is commented out in
`docker-compose.yml`. Turning it on needs a TLS certificate for devices to
connect to, which is a separate decision from the console's own
certificate — uncomment the `-agent-addr`/`-agent-cert`/`-agent-key`
lines and the `8443` port once you have one, and set `DLP_AGENT_URL`.

**A real domain.** Self-serve sign-up and single sign-on both build links
and redirect URIs from `DLP_BASE_URL`; until that's a real, publicly
resolvable domain matching `DOMAIN`, treat this as a working build to test
against, not something to send a customer a link to.

**The Patcher.** The patch control plane is the platform's second product,
and it rides this same `dssone:local` image and the same `dssone-agent` —
there is no separate `pmserver`, `pmagent` or `pmctl` (patch packaging is
`dssonectl patch keygen|build|inspect|send`). It is off here by default;
turn it on with the commented `patch-repo` volume and
`DLP_PATCH_REPO_DIR: /var/lib/dssone/patch-repo` block in
`docker-compose.yml`. Patch content is sealed with the `DLP_CA_KEK` you
already hold (`secrets/ca_kek`), so there is no extra secret to manage.

## Updating later

```sh
git pull
./build.sh
docker compose up -d
```

A schema change ships as a new file under
`internal/server/store/migrations/`; `docker compose up -d` always runs
`migrate` again first, and an already-applied migration is a no-op.

## Backups, point-in-time restore and high availability

[POSTGRES_HA.md](POSTGRES_HA.md) covers WAL archiving and point-in-time restore, multi-AZ
failover (managed and Patroni), PgBouncer, and object store durability. Prove a restore
works with the [restore drill](../../docs/runbooks/restore-drill.md) rather than assuming
it. The key in `secrets/ca_kek` must be restorable separately from any database backup.
