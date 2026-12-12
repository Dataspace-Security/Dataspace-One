# Installing Dataspace One on a disconnected host

Everything needed is in this bundle. Nothing here reaches the internet, and the
stack is configured so that an attempt to would be an error rather than a hang.

One install, three modules. This bundle delivers **Endpoint** (the agent,
inventory and device identity), endpoint **DLP**, and the **Patcher**
(OS/application patch control plane) from a single `dssone-server` image and a
single `dssone-agent`. There is no separate server, agent or CLI per module.
Patch stays off until its repo directory is set. See *The patch (Patcher)
control plane* below for how it is wired and how to ship DLP-only if that is
all you want.

## Before you start

- A Linux host with Docker and the compose plugin.
- The licence file for **this** deployment. If it is bound to a deployment id you
  will not have one yet — see *Binding a licence* below.
- Somewhere to keep the key encryption key that is **not** where the database
  backups go.

## 1. Verify the bundle

```bash
shasum -a 256 -c dssone-<version>-airgap.tar.gz.sha256
tar -xzf dssone-<version>-airgap.tar.gz
cd dssone-<version>
shasum -a 256 -c SHA256SUMS
```

The second check covers every file inside, so a bundle that was repacked in
transit fails here rather than at start.

## 2. Load the images

```bash
docker load < images.tar.gz
docker image inspect --format '{{.Id}}' ghcr.io/dataspace-security/dssone-server:<version>
```

Compare that digest against `IMAGES.txt` and against the one pinned in
`compose.yml`. They are pinned rather than tagged because this host has no
registry to resolve a tag against.

## 3. Create the secrets

```bash
openssl rand -base64 32 > secrets/ca_kek
cp /path/to/your.lic          secrets/license
cp /path/to/agent-cert.pem    secrets/agent_cert.pem
cp /path/to/agent-key.pem     secrets/agent_key.pem
openssl rand -base64 24       > secrets/postgres_password
chmod 600 secrets/*
```

> **`secrets/ca_kek` is the deployment.** Every tenant certificate authority,
> every bundle signing key, every dataset salt and every SIEM secret is encrypted
> with it. Lose it and none of them can be recovered — tenant CAs have to be
> re-minted, which means **every endpoint re-enrols**. Back it up somewhere that
> is not where the database dumps live: a dump beside the key that opens it is one
> artefact, not two.

If your organisation keeps keys in HashiCorp Vault, set `DLP_KMS_*` in
`compose.yml` instead and do not create this file. Setting both is refused.

## 4. Fill in .env

```bash
cp .env.example .env
$EDITOR .env
```

## 5. Start

```bash
docker compose up -d
```

Migrations run first as their own container and must exit `0` before the server
starts. Watch them:

```bash
docker compose logs migrate
docker compose ps
```

## 6. Confirm

```bash
docker compose exec server /dssone-server -verify
```

This is the check worth running before anyone connects. `pg_restore` and
`docker compose ps` can both tell you the rows and the containers are there;
neither can tell you the encrypted values are **openable**. `-verify` opens every
one of them, checks the schema is current, and re-verifies each tenant's audit
chain.

The console is on `:8080` and the agent listener on `:8443`. Metrics are on
`127.0.0.1:9100` and are deliberately not published anywhere else — that port has
no authentication.

## The patch (Patcher) control plane

The Patcher is the second product this one install delivers, and in this private
edition it is **on**. It rides the same `dssone-server` image and the same
`dssone-agent` as the DLP control plane — there is no `pmserver`, no `pmagent`
and no `pmctl`. Patch packaging is done with `dssonectl patch keygen|build|inspect|send`,
and the OS install engine is folded into `dssone-agent`.

What turns it on is already in `compose.yml` (added for this edition): the
`patch-repo` named volume mounted at `/var/lib/dssone/patch-repo`, and
`DLP_PATCH_REPO_DIR: /var/lib/dssone/patch-repo` in the server's environment.
Patch content is stored content-addressed in that repo and sealed with the same
`secrets/ca_kek` (`DLP_CA_KEK`/`DLP_CA_KEK_FILE`) the deployment already holds —
the same key described in §3 — so there is no second secret to manage.

To ship **DLP-only**, set `DLP_PATCH_ENABLED: "false"` in `compose.yml` (the
server logs `patch control plane disabled` and nothing else about the deployment
changes). The `patch-repo` volume is then simply unused.

**Where patch content is stored.** When an object store is configured (see
below), approved packages are kept in it under `tenants/<tenant>/patch/<aa>/<sha256>`;
`DLP_PATCH_REPO_DIR` is then only the fallback for an install with no object store.
Content is immutable and verified against its SHA-256 on publish.

**How devices download approved patches.** A device asks the agent port for a
download grant; the server checks that the device is a target of an active
deployment and that the package is still approved, then answers with either a
presigned object-store URL or a stream over the agent mTLS port. Two settings
(flags or environment, both optional):

| Variable | Flag | Values | Default |
| --- | --- | --- | --- |
| `DLP_PATCH_DOWNLOAD_MODE` | `-patch-download-mode` | `auto` (presigned when the object store can presign, else stream), `presigned` (never streams; fails the download request on a plain `fs` store), `stream` | `auto` |
| `DLP_PATCH_PRESIGN_TTL` | `-patch-presign-ttl` | Go duration from `30s` to `15m` | `5m` |

An invalid value stops the server at start. The local `fs` object store cannot
presign, so on-premises installs stream through the agent port. A presigned URL
is a bearer capability for its lifetime; each assignment may be granted at most
six of them until an administrator re-dispatches it, and every grant is audited
with the device's address (see ADR-0015).

**Rotating the patch signing key.** `dssone-server -rotate-patch-key
-rotate-patch-key-reason "<why>"` (optionally `-rotate-patch-key-revoke-old`)
mints a new key and publishes a rotation document signed by the old one, which
devices pick up on their next patch sync. Run it with the same database and
`DLP_CA_KEK` environment as the server, then restart the API replicas. It cannot
recover from theft of the current private key (devices must re-enroll then). See
`docs/runbooks/patch-key-rotation.md`.

**How signed bundles get in.** An owner or admin (or an admin API key with the
`patch:intake` scope, which is how a connected acquisition host pushes bundles)
uploads a `.pmb` to `POST /api/v1/patch/bundles`; on premises,
`dssonectl patch send -bundle b.pmb -via api -to https://<console> -token-file <file>`
does that. The bundle's Ed25519 signature must come from a key registered for the
tenant (`POST /api/v1/patch/keys` with the `.pub` from `dssonectl patch keygen`).
Intake re-verifies every payload's vendor signature (Authenticode for EXE; MSIX
structurally only, recorded `unverified`; MSI, MSU and others `unverified`) and
records the verified signer for approval, never the bundle's own claim. Packages
wait in quarantine on the object store until approved. Revocation of vendor
certificates is not checked. Settings (flags or environment, all optional):

| Variable | Flag | Values | Default |
| --- | --- | --- | --- |
| `DLP_PATCH_MAX_BUNDLE_BYTES` | `-patch-max-bundle-bytes` | largest accepted upload, positive integer bytes | `2147483648` (2 GiB) |
| `DLP_PATCH_QUARANTINE_DIR` | `-patch-quarantine-dir` | writable local scratch directory uploads are extracted into; never served | `<temp dir>/dssone-patch-quarantine` |
| `DLP_PATCH_VENDOR_ROOTS_FILE` | `-patch-vendor-roots-file` | PEM file of code-signing roots added to the system roots for vendor-signature checks | empty (system roots) |
| `DLP_PATCH_REQUIRE_VENDOR_SIGNATURE` | `-patch-require-vendor-signature` | `true` rejects a bundle with an invalid or unsigned payload | off |

The server image has no `/tmp`, so point `DLP_PATCH_QUARANTINE_DIR` at a writable
volume before uploading bundles. The Linux image's system roots do not include
Microsoft's code-signing roots: without `DLP_PATCH_VENDOR_ROOTS_FILE`, EXE
signatures chained to them are recorded `invalid` (or `unverified` when the host
has no system roots at all). No roots are built into the binary.

## Object storage and the optional log lake

`compose.yml` mounts a named `objects` volume at `/var/lib/dssone/objects` and sets
`DLP_OBJECTSTORE_DIR` to it. That is the whole default: a local directory for
evidence, reports and exports, no extra service, nothing leaving the host. Back
the `objects` volume up alongside `pgdata18`.

The **log lake** (a compressed copy of events in the object store, with a
tenant-scoped query/export API) is off. To turn it on, uncomment the
`DLP_LAKE_*` lines in the server's `environment` and set `DLP_OBJECTSTORE_BACKEND`
(`fs` for the volume above, or `s3` with the `DLP_OBJECTSTORE_S3_*` settings and
the access key and secret as files, `DLP_OBJECTSTORE_S3_ACCESS_KEY_ID_FILE` and
`DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY_FILE`). `DLP_LAKE_MODE` is `mirror` (the
default: Postgres is unchanged and the lake is an extra copy) or `tiered`
(allow/log events go only to the lake, so counts derived from Postgres omit
them). If you also run the optional `ingest` service, give it the same settings
and a shared S3 store, because the lake sink runs there. Per-tenant lake retention
is `lake_days` (default 365). See ADR-0014.

Event partitions need no operator action: a worker creates the next three months
and retention drops a monthly partition once nothing in it is inside any tenant's
retention window. Replicas coordinate with a Postgres advisory lock.

**First start after an upgrade** migration 0076 turns `events` into a partitioned
table and attaches the old table as `events_legacy`. Rows are not copied, but
building the new indexes scans the old table once and takes a brief
`ACCESS EXCLUSIVE` lock, so size the window by your `events` table as in
*Upgrading*. `events_legacy` holds the current month's rows; retention drops it
once its window has passed.

Dedupe note: an event is now identified by `(tenant_id, event_id, occurred_at)`.
Agents resend the same spooled event with the same timestamp, so retries are still
de-duplicated; the same `event_id` sent with a different `occurred_at` is stored
as a second row.

None of this has been run on real infrastructure (UNVERIFIED).

## Binding a licence

A licence may be bound to one installation, which is what stops one agreement
covering two. The deployment prints its id on every start:

```bash
docker compose logs server | grep '"msg":"deployment"'
```

Quote that id to your vendor contact. Until the licence arrives, `-tenancy single`
refuses to start and says so with the id in the message.

## Updating detection without updating the product

New payment providers, new document terms and new token formats arrive as a
signed content pack rather than a release:

```bash
cp pack.dscon secrets/content
# add  -content=/run/secrets/content  to the server command, and the secret
docker compose up -d server
```

The pack is verified by the server and again by every agent, against a key
compiled into the agent binary. See the README's *Detector content updates*.

## Upgrading

1. Load the new images.
2. Update the pinned digests in `compose.yml`.
3. `docker compose run --rm migrate`
4. `docker compose up -d server`

Migrations are forward-only and each runs in its own transaction, so a failure
leaves the database at a known version. **Size the window by your `events`
table**: one migration revalidates a foreign key under `ACCESS EXCLUSIVE`, at
roughly 200 ms per 2 million rows. Agents spool and retry, so nothing is lost
while ingest pauses.

## Running more than one

The control plane is stateless and every background worker is safe on every
replica — there is no leader election and no special node. Scale `server` and
point them all at the same database. The README's *Running more than one* lists
what makes each concurrent operation safe and what is tested.

The exception is `-rekey`, which requires the stack stopped: a replica left
running holds the old key and keeps sealing new rows with it.
