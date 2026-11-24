# Pilot measurement report

**LOCAL SANDBOX, not a pilot: 50 simulated agents at 60x the assumed event rate (3,600 events per agent-hour) for 2 minutes, one dssone-server and Postgres 16 (docker) on a developer laptop**

Window: 2026-11-24T04:03:35Z to 2026-11-24T04:05:40Z (2m5s).

## Server process

| | mean | p95 | max |
|---|---|---|---|
| CPU (% of one core) | 2.3 | 3.5 | 12.5 |
| Resident memory (MiB) | 50 | 54 | 54 |

64 samples of pid 772613. Start RSS 46 MiB, end RSS 52 MiB.

## Request latency at the server

From `dssone_http_request_duration_seconds`, the difference between the first and last scrape; quantiles are interpolated within histogram buckets (edges 5, 10, 25, 50, 100, 250, 500 ms, 1, 2.5, 5, 10 s), so they are bucket-accurate, not exact.

| listener | route | requests | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|
| agent | `/api/agent/v1/commands` (long-poll: the server holds it open, so this is hold time) | 200 | > 10000 | > 10000 | > 10000 |
| agent | `/api/agent/v1/enroll` | 50 | 18.0 | 37.5 | 87.5 |
| agent | `/api/agent/v1/events` | 198 | 158.4 | 439.6 | 487.9 |
| agent | `/api/agent/v1/heartbeat` | 109 | 8.0 | 21.6 | 47.7 |
| agent | `/api/agent/v1/policy` (long-poll: the server holds it open, so this is hold time) | 50 | > 10000 | > 10000 | > 10000 |

## Errors and event outcomes

| listener | requests | 2xx | 4xx | 5xx | 5xx rate |
|---|---|---|---|---|---|
| agent | 607 | 607 | 0 | 0 | 0.000% |

Events: 5399 accepted (43.2/s), 0 duplicate, 0 rejected. Throttled batches: 0. Backpressured batches: 0. Enrolments: 50.

## Database

Size: 14.7 MiB to 19.2 MiB (+4.5 MiB, +130.7 MiB/hour at this rate).

Events stored in the window: 5399. Devices that checked in during it: 50.

Growth per stored event: 882 bytes (all tables and indexes, so it includes incidents and audit rows the events caused; short windows are noisy because Postgres grows files in steps).

Ingest delay (`received_at - occurred_at` of events stored in the window): p50 13.9 s, p95 28.4 s, p99 29.7 s, max 30.0 s. This includes the agent's own batching (up to 30 s by protocol) and is the number the SLO's ingest-delay target is measured on.

## Client view (pilot/loadsim)

loadsim: synthetic agents, not a pilot measurement. 50 of 50 agents enrolled (0 enrolment 429s), 3600 events per agent-hour, 5399 events accepted, 0 rejected.

| call | requests | p50 ms | p95 ms | p99 ms | non-2xx | transport errors |
|---|---|---|---|---|---|---|
| commands | 150 | 30002.8 | 30007.0 | 30018.3 | 0 | 0 |
| enroll | 50 | 17.0 | 50.8 | 65.5 | 0 | 0 |
| events | 198 | 114.4 | 432.9 | 471.2 | 0 | 0 |
| heartbeat | 109 | 8.8 | 22.8 | 34.1 | 0 | 0 |

Long-polls (`policy`, `commands`) are held open by the server by design; their latency is the hold time, not slowness.

