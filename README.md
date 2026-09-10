# Dataspace DLP

Endpoint data-loss-prevention and data-security platform. One endpoint agent, one
control plane, two deployment models (multi-tenant SaaS and customer-hosted private).

**Status:** pre-alpha, monitor only. The control plane, the agent, and the console work end
to end — enrol a device, publish signed policy, and watch scored incidents arrive. Nothing
is blocked yet: enforcement needs the kernel filter in M2, and the agent's Windows-native
collectors have not yet run on Windows.

## Start here

| Document | What it answers |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Component map, deployment models, trust boundaries, scaling targets |
| [docs/DETECTION.md](docs/DETECTION.md) | How sensitive data is found and scored; the Indian-identifier detector set |
| [docs/POLICY_MODEL.md](docs/POLICY_MODEL.md) | Policy schema, evaluation order, conflict resolution |
| [docs/AGENT_PROTOCOL.md](docs/AGENT_PROTOCOL.md) | Agent ↔ control-plane wire contract, enrollment, offline behaviour |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Postgres schema, tenant isolation, event store |
| [docs/AGENT.md](docs/AGENT.md) | Endpoint agent structure, Windows APIs used, and what is verified |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Build order and what ships in each milestone |
| [docs/adr/](docs/adr/) | Decisions that are expensive to reverse, and why we made them |

## Repository layout

```text
cmd/
  dlp-server/        Control plane: serves the API role                        partial
  dlp-agent/         Endpoint agent: enroll, run, status                       working
  dsctl/             Operator/developer CLI                                    working
internal/agent/
  collector/         Observation types and the Collector interface
  collectors/        Per-platform watchers (Windows native + portable)
  decision/          Inspect -> classify -> evaluate -> verdict
  policycache/       Signed bundle verification and atomic swap
  spool/             Encrypted, bounded, disk-backed event queue
  client/            Agent side of the control-plane protocol
internal/
  detection/         Shared detection + classification engine (agent AND server)
  policy/            Policy model and evaluator
  protocol/          Wire types shared by agent and server
  server/store/      PostgreSQL layer, migrations, RLS tenant boundary
  server/tenancy/    Authenticated principal (user or device) → tenant
  server/api/        Console HTTP surface, auth middleware, read endpoints
  server/agentapi/   Agent mTLS surface: enroll, renew, heartbeat, policy
  server/enrollment/ Token redemption, certificate issuance, device auth
  server/bundle/     Policy compilation, signing, long-poll distribution
  server/ingest/     Event validation, dedupe, incident correlation
  server/risk/       Explainable additive risk scoring
  server/pki/        Per-tenant issuing CAs and signing keys, sealed at rest
  server/maintenance/ Background sweeps (device quarantine)
  server/oidc/       Per-tenant OpenID Connect sign-in
  server/simulate/   Replay stored events through a candidate policy
  server/auth/       Bearer credential → principal (dev shim for scripts)
  server/storetest/  Throwaway PostgreSQL for tests
web/console/         Admin console (React + TypeScript)                        working
deploy/              bootstrap.sql, compose; Helm charts                       M5
docs/                Specification
```

Everything marked M1/M5 is scheduled, not written. The server binary runs the API role
with read endpoints and no identity provider yet. The agent runs end to end in monitor
mode; its Windows-native collectors compile and vet for `windows/amd64` and `windows/386`
on every `make lint` but have not been executed on Windows — see
[docs/AGENT.md](docs/AGENT.md#verification-status).

## Build and test

```bash
make build && make test
```

The tenant isolation suite needs a real PostgreSQL — RLS is a database feature and a mock
would prove nothing. Docker supplies one automatically (the Makefile finds the socket from
your Docker context), or point `DLP_TEST_DATABASE_URL` at a superuser database. Without
either, those tests **skip locally and fail in CI**: a tenant boundary that goes unverified
must not pass as a green build.

```bash
make test-isolation
```

Try the detection engine against a file:

```bash
go run ./cmd/dsctl scan path/to/file.txt
```

## Running the control plane locally

```bash
make db-up
```

Then bootstrap the roles, migrate, and start the API. `bootstrap.sql` needs a superuser and
is a one-time step per database:

```bash
psql "postgres://postgres:postgres@127.0.0.1:5433/dlp" -f deploy/bootstrap.sql
```

```bash
DLP_MIGRATE_DATABASE_URL="postgres://dlp_migrate:change-me-in-production@127.0.0.1:5433/dlp?sslmode=disable" go run ./cmd/dlp-server -migrate
```

```bash
DLP_DATABASE_URL="postgres://dlp_app:change-me-in-production@127.0.0.1:5433/dlp?sslmode=disable" DLP_SYSTEM_DATABASE_URL="postgres://dlp_system:change-me-in-production@127.0.0.1:5433/dlp?sslmode=disable" go run ./cmd/dlp-server -addr :8080
```

Started this way the server has no identity provider, so it serves `/healthz` and `/readyz`
and returns 401 everywhere else — deliberately, rather than serving tenant data to whoever
asks. `-dev-principal tenant-slug:email` with `DLP_DEV_TOKEN` set enables a single-token
development shim.

## Console

```bash
make console
```

Then start the server with `-console-dir web/console/dist`. It serves the built
single-page app with a content security policy that allows no inline script and no eval —
this origin holds a session cookie and renders file paths that come off an endpoint.

Sign-in exchanges a verified credential for an **httpOnly session cookie**; the console
never holds a token in JavaScript. Cookie-authenticated writes additionally require a
same-origin `Sec-Fetch-Site` or a matching `Origin`, so `SameSite=Lax` can stay (deep links
from email keep working) without leaving a CSRF hole. Bearer tokens skip that check — they
are never sent automatically, so there is nothing to forge.

### Single sign-on

Each tenant configures its own identity provider. Authorization Code with PKCE, `state`,
and `nonce`; the ID token is verified against the issuer's JWKS and must carry our client ID
as its audience.

```bash
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"issuer":"https://login.microsoftonline.com/<tenant>/v2.0","client_id":"...","client_secret":"...","allowed_domains":["bank.example"]}' \
  https://dlp.example.com/api/v1/auth/oidc/config
```

Register `https://<your-host>/api/v1/auth/oidc/callback` as the redirect URI at the IdP, and
start the server with `-base-url https://<your-host>` so it builds the same URI.

The tenant is fixed **before** the redirect and carried in a sealed cookie, so nothing the
IdP returns can move a sign-in between tenants — see
[ADR-0008](docs/adr/0008-per-tenant-oidc.md). Roles come from our records, never from a
claim; an unknown user is refused unless the tenant enables just-in-time provisioning.

Two colour decisions in the dashboard came out of running the palette validator rather than
eyeballing:

- **Risk bands use an ordinal single-hue ramp**, not the four status colours. Adjacent in
  one bar, `warning` and `serious` measure ΔE 13.6 — below the 15 normal-vision floor, so a
  fully sighted reader cannot reliably separate them.
- **Status colours are for badges**, where each one is paired with its text label. Colour
  never carries the meaning alone.

## Agent enrollment

The agent listener is a second port with its own TLS configuration, enabled by
`-agent-addr` plus a listener certificate. It needs `DLP_CA_KEK` — a base64 32-byte key
encryption key used to seal each tenant's CA private key at rest. Without it, enrollment
stays off: there is nowhere safe to keep a signing key, and sealing under a default would
be worse than not offering the feature.

```bash
DLP_CA_KEK="$(openssl rand -base64 32)" DLP_DATABASE_URL=... DLP_SYSTEM_DATABASE_URL=... go run ./cmd/dlp-server -addr :8080 -agent-addr :8443 -agent-cert agent.pem -agent-key agent-key.pem
```

The flow, all of it covered by tests in `internal/server/agentapi`:

```text
console admin ──POST /api/v1/enrollment-tokens──► token (shown once)
                                                    │
installer ──POST /api/agent/v1/enroll {token, csr}──┘   no client cert
          ◄── device certificate + CA chain + bundle signing key to pin
                    │
agent ──mTLS──► /api/agent/v1/heartbeat        server answers renew_certificate
      ──mTLS──► /api/agent/v1/certificate/renew   at half life, on its own clock
      ──mTLS──► /api/agent/v1/policy?since=N    held open 5 min; 204 if current
      ──mTLS──► /api/agent/v1/events            batched; per-event acknowledgement
```

## Policy distribution

An admin publishes; every waiting agent in the group has the new bundle within seconds.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/bundles/publish
```

Bundles are Ed25519-signed and verified against the key the agent pinned at enrollment, so
trust does not depend on the transport after that point. Versions are monotonic per tenant
and agents refuse anything not strictly newer than what they hold — see
[POLICY_MODEL.md §5](docs/POLICY_MODEL.md) for why the counter is tenant-wide rather than
per group, which is the non-obvious part.

## The one-paragraph version

Detection, classification, and policy evaluation all happen **on the endpoint**, against a
locally cached policy bundle. The control plane distributes policy and receives event
metadata — it is never in the path of an allow/block decision. That gives us offline
enforcement, low latency, and a story for customers who will not let file contents leave
their network. The same engine (`internal/detection`, `internal/policy`) is compiled into
the agent, the server-side discovery scanner, and the policy-testing tooling, so a rule
behaves identically wherever it runs.
