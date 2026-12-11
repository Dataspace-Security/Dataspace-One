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
consider this live. No line may say `FAILED`; the object store, patch
repository and email relay lines are `skipped` unless you configured them.

The `email relay` line is the answer to "the sign-in code never arrived":
it reaches the relay the server would use and authenticates it, without
sending anything. A relay that is down, mis-credentialled, or refusing the
From address fails this line — the sign-in attempt itself cannot say that,
because a code request that matched no account answers "sent" on purpose.
When a sign-in report says "no code came", run this and read that line.

## 6. What's deliberately not on yet

**Device enrollment** (the agent mTLS listener) is commented out in
`docker-compose.yml`. Turning it on needs a certificate for devices to
connect to, which is a separate decision from the console's own
certificate. `agent-certs.sh` in this directory is the recipe;
concretely:

```sh
# a pilot (self-signed; endpoints not allowed -insecure will not trust it):
./agent-certs.sh self-signed agents.dlp.example.com
# a stand-up (a CSR for the CA your fleet already trusts):
./agent-certs.sh csr agents.dlp.example.com
```

The pair lands in `./secrets/agent_cert.pem` / `agent_key.pem` — the paths
the compose file's `agent_cert`/`agent_key` secrets already declare — and
then:

1. In `docker-compose.yml`, on the `server` service, uncomment the four
   `-agent-*` lines in its command and add `agent_cert` and `agent_key` to
   its `secrets:` list.
2. In `docker-compose.yml`, on the `caddy` service, uncomment the
   `"8443:8443"` port line.
3. In `.env`, set `DLP_AGENT_URL` to the public name endpoints will reach
   the listener on (the same `<host>` you passed `agent-certs.sh`). It must
   match the certificate's subjectAltName, or the agents will reject the
   handshake — that is the one thing that produces an enrolment failure
   that reads "certificate invalid".
4. `docker compose up -d`. The console's install command now carries the
   real address instead of a placeholder, and a machine that runs it can
   enrol.

A renewal is `agent-certs.sh` again and a restart; nothing on a device is
pinned to the server certificate, so re-issuing it is not a re-enrolment.

**A real domain.** Self-serve sign-up and single sign-on both build links
and redirect URIs from `DLP_BASE_URL`; until that's a real, publicly
resolvable domain matching `DOMAIN`, treat this as a working build to test
against, not something to send a customer a link to.

**The Patcher.** The patch control plane is the platform's second product,
and it rides this same `dssone:local` image and the same `dssone-agent` —
there is no separate `pmserver`, `pmagent` or `pmctl` (patch packaging is
`dssonectl patch keygen|build|inspect|send`). It is on here by default
(`DLP_PATCH_ENABLED: "true"`, with approved packages in the `patch-repo` volume);
set `DLP_PATCH_ENABLED` to `"false"` for a DLP-only install. Patch content is sealed with the `DLP_CA_KEK` you
already hold (`secrets/ca_kek`), so there is no extra secret to manage.

**The ingest tier.** `docker-compose.yml` ships an `ingest` service behind
`profiles: [ingest]`, off in a plain `docker compose up` — the combined
server above runs console, agent intake, ingest and workers in one process
until you outgrow that. When you do, start replicas with
`docker compose --profile ingest up -d --scale ingest=N`; each replica takes
the next free metrics port from `127.0.0.1:9101-9199`, so a second one
collides with nothing. Three more things to wire up, because a replica
serves only the agent listener and the event pipeline, not the console:

- The replicas' agent mTLS port (8443 in the container, `expose`d, not
  published) needs the same load balancer as the combined server's — in
  front of Caddy, or a second frontend pointing at the replicas — and the
  fleet's `-agent-url`/`DLP_AGENT_URL` must name that origin, not a single
  replica. The console keeps being served by the combined server; the
  replicas are stateless event intake.
- They present `agent_cert`/`agent_key`, declared as `file:` secrets under
  `./secrets/` (`agent_cert.pem`, `agent_key.pem`). Create those files the
  same way §6 describes for the combined server's enrollment, before
  starting the profile; a plain `up` without `--profile ingest` does not
  read them, so their absence does not break a non-ingest stack — only the
  profile-gated service does.
- Sweeps that used to run on any replica now run only where the console
  runs: with ingest replicas but no `combined`/`api` process you get no
  retention, no SIEM export and no escalation. Keep at least one
  console-serving process (the combined server or `server` with
  `-role=combined`).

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

## The website on the same address

Caddy also serves the marketing site from `web/site` (mounted read-only at `/site`). A
visitor with no session sees the website at `/`; a signed-in one sees the console there.
The site's own pages (`/dlp/`, `/pricing/` and the rest) always come from `web/site`, and
"Log in" goes to `/login`, which the console answers. Run
`web/site/set-domains.sh https://<your DOMAIN>` once so its canonical URLs and sitemap
match. To run without the website, remove the two site blocks from `Caddyfile`.
