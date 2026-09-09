# Dataspace DLP

Endpoint data-loss-prevention and data-security platform. One endpoint agent, one
control plane, two deployment models (multi-tenant SaaS and customer-hosted private).

**Status:** pre-alpha. Spec + scaffold only. Nothing here enforces anything yet.

## Start here

| Document | What it answers |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Component map, deployment models, trust boundaries, scaling targets |
| [docs/DETECTION.md](docs/DETECTION.md) | How sensitive data is found and scored; the Indian-identifier detector set |
| [docs/POLICY_MODEL.md](docs/POLICY_MODEL.md) | Policy schema, evaluation order, conflict resolution |
| [docs/AGENT_PROTOCOL.md](docs/AGENT_PROTOCOL.md) | Agent ↔ control-plane wire contract, enrollment, offline behaviour |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Postgres schema, tenant isolation, event store |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Build order and what ships in each milestone |
| [docs/adr/](docs/adr/) | Decisions that are expensive to reverse, and why we made them |

## Repository layout

```text
cmd/
  dlp-server/        Control-plane binary (API, ingest, policy distribution)   stub
  dlp-agent/         Endpoint agent binary                                     stub
  dsctl/             Operator/developer CLI                                    working
internal/
  detection/         Shared detection + classification engine (agent AND server)
  policy/            Policy model and evaluator
  protocol/          Wire types shared by agent and server
  agent/             Agent core: collectors, decision loop, spool, sync        M1
  server/            Control-plane services: tenancy, devices, policy          M1
web/console/         Admin console (React + TypeScript)                        M1
deploy/              Container/compose/helm manifests                          M1
docs/                Specification
```

`detection`, `policy`, and `protocol` are real and tested. Everything marked M1 is
scheduled, not written; the two binaries are stubs that print what they will be.

## Build

```bash
go build ./... && go test ./...
```

Try the detection engine against a file:

```bash
go run ./cmd/dsctl scan path/to/file.txt
```

## The one-paragraph version

Detection, classification, and policy evaluation all happen **on the endpoint**, against a
locally cached policy bundle. The control plane distributes policy and receives event
metadata — it is never in the path of an allow/block decision. That gives us offline
enforcement, low latency, and a story for customers who will not let file contents leave
their network. The same engine (`internal/detection`, `internal/policy`) is compiled into
the agent, the server-side discovery scanner, and the policy-testing tooling, so a rule
behaves identically wherever it runs.
