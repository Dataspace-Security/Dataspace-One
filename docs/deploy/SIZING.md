# Sizing the self-hosted control plane

How big the DSS One control plane and its PostgreSQL need to be, by the number
of endpoints (devices running the agent). Pick the row for the fleet you will
have in a year, not the one you have today: moving up a row is a values file
change, but moving PostgreSQL to bigger disks is a maintenance window.

These are **planning figures**. They come from the load model below and the
one measurement the project has (about 4,000 events/s through one ingest
process on a laptop-class sandbox, `docs/ENTERPRISE_READINESS.md` row 8), with
the ingest capacity taken at a quarter of that for headroom. They are not yet
confirmed by a load test at 50,000 or 100,000 endpoints. Run `pilot/` against
your own hardware before committing to the large rows, and watch the queue and
latency alerts (`deploy/monitoring/alert-rules.yml`) during the first month.

## The rows

| Endpoints | Shape | Console (api) | Ingest | PostgreSQL | Object storage | Helm values |
|---|---|---|---|---|---|---|
| up to 1,000 | one VM or one pod, `combined` | 1 x 1 vCPU / 1 GB (shared with ingest) | in the same process | 2 vCPU, 4 GB RAM, 100 GB SSD | local disk 20 GB | `values-small.yaml` (or the appliance) |
| 1,000 to 10,000 | `split`, two of each | 2 x 1 vCPU / 2 GB | 2 to 4 x 1 vCPU / 1 GB | 4 vCPU, 16 GB, 500 GB SSD, 1 streaming replica | S3-compatible, 200 GB | `values-medium.yaml` |
| 10,000 to 50,000 | `split`, autoscaled, zone-spread | 3 to 8 x 2 vCPU / 4 GB | 4 to 12 x 2 vCPU / 2 GB | 16 vCPU, 64 GB, 2 TB NVMe, 1 replica, PgBouncer | S3, 2 TB, log lake `mirror` | `values-large.yaml` |
| 100,000 and more | `split`, autoscaled, zone-spread | 4 to 12 x 4 vCPU / 8 GB | 10 to 30 x 2 vCPU / 4 GB | 32 vCPU, 128 GB, 4 TB+ NVMe, 2 replicas (one per zone), PgBouncer | S3, 10 TB+, log lake `tiered` | `values-100k.yaml` |

Between 50,000 and 100,000, start from `values-100k.yaml` with the ingest
minimum at one replica per 10,000 endpoints.

## The load model

What an endpoint costs the control plane, from the agent's own schedule:

| Per endpoint | Rate | At 10,000 | At 100,000 |
|---|---|---|---|
| Heartbeat (5 min, +/-20% jitter, `agentapi.HeartbeatInterval`) | 1 / 300 s | 33 /s | 333 /s |
| Policy long-poll (held open, woken on publish) | 1 open connection | 10,000 conns | 100,000 conns, spread over the ingest replicas |
| Events (planning average: 200 per endpoint per day, most of them "nothing found" telemetry) | 0.0023 /s | 23 /s average, about 120 /s at the 09:00 peak (5x) | 230 /s average, about 1,200 /s peak |
| Patch check-ins and downloads | bursty around a deployment; payloads come from distribution points and peers, not the control plane | | |

One ingest replica is planned at 1,000 events/s and 10,000 open agent
connections, so the 100,000 row's peak needs about 2 replicas for events and
10 for connections: connections are what sizes ingest. Each open connection
costs about 40 KB of memory in the listener (TLS state plus buffers), hence
2-4 GB per ingest replica.

## PostgreSQL

Storage is mostly events. A stored event is about 1.5 KB with its indexes;
200 per endpoint per day is about 300 KB per endpoint per day. PostgreSQL keeps
the hot window (30 days by default in the large rows, the tenant's retention
setting otherwise) and the log lake keeps the rest in object storage:

| Endpoints | 30 days hot | WAL per day (about 2x the writes) |
|---|---|---|
| 1,000 | 9 GB | 0.6 GB |
| 10,000 | 90 GB | 6 GB |
| 50,000 | 450 GB | 30 GB |
| 100,000 | 900 GB | 60 GB |

The disk sizes in the table are about twice the hot data, for indexes, bloat
between vacuums and a margin for retention changes. Size the WAL archive bucket
(`deploy/pitr/`) for the PITR window you want: seven days of WAL at 100,000
endpoints is about 420 GB before compression (WAL compresses about 3x).

Connections: each server process opens up to 20 to the database by default.
At the large rows, put PgBouncer in transaction mode in front of PostgreSQL
and keep `max_connections` at 300; the server holds no session state in the
database that transaction pooling would break.

## Availability and recovery

| Row | Control plane | Database | Recovery |
|---|---|---|---|
| small | one pod/VM; restarts in seconds | one instance | nightly backup + WAL archive; RPO about 1 min, RTO under an hour |
| medium and up | two or more replicas behind a PodDisruptionBudget | streaming replica, manual or Patroni failover (`deploy/production/POSTGRES_HA.md`) | WAL archive; the CI drill measures RPO and RTO (`scripts/pitr-drill.sh`) |

The SLOs these serve are in `docs/SLO.md`: 99.9% availability, RPO 15 minutes,
RTO 4 hours.

## The appliance

For a site of up to 1,000 endpoints that does not run Kubernetes, the
appliance (`deploy/appliance/`) is the small row on one VM: 4 vCPU, 8 GB RAM,
200 GB disk, PostgreSQL included, WAL archived to a second disk or an S3
bucket.
