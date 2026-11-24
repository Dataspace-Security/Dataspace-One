# Pilot measurement report

**LOCAL SANDBOX, not a pilot: 50 simulated agents for 2 minutes against one dssone-server and Postgres 16 (docker) on a developer laptop**

Window: 2026-11-24T04:00:38Z to 2026-11-24T04:02:43Z (2m5s).

## Server process

| | mean | p95 | max |
|---|---|---|---|
| CPU (% of one core) | 0.8 | 2.0 | 3.0 |
| Resident memory (MiB) | 44 | 47 | 47 |

64 samples of pid 772613. Start RSS 36 MiB, end RSS 46 MiB.

## Request latency at the server

From `dssone_http_request_duration_seconds`, the difference between the first and last scrape; quantiles are interpolated within histogram buckets (edges 5, 10, 25, 50, 100, 250, 500 ms, 1, 2.5, 5, 10 s), so they are bucket-accurate, not exact.

| listener | route | requests | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|
| agent | `/api/agent/v1/commands` | 200 | > 10000 | > 10000 | > 10000 |
| agent | `/api/agent/v1/enroll` | 50 | 17.8 | 24.8 | 175.0 |
| agent | `/api/agent/v1/events` | 66 | 11.1 | 38.2 | 47.6 |
| agent | `/api/agent/v1/heartbeat` | 109 | 7.9 | 19.2 | 23.8 |
| agent | `/api/agent/v1/policy` | 50 | > 10000 | > 10000 | > 10000 |

## Errors and event outcomes

| listener | requests | 2xx | 4xx | 5xx | 5xx rate |
|---|---|---|---|---|---|
| agent | 475 | 475 | 0 | 0 | 0.000% |
| console | 0 | 0 | 0 | 0 | 0.000% |

Events: 80 accepted (0.6/s), 0 duplicate, 0 rejected. Throttled batches: 0. Backpressured batches: 0. Enrolments: 50.

Database pool: 6 acquires had to wait for a connection.

## Database

Size: 14.5 MiB to 14.7 MiB (+0.2 MiB, +5.6 MiB/hour at this rate).

Events stored in the window: 80. Devices that checked in during it: 50.

Growth per stored event: 2560 bytes (all tables and indexes, so it includes incidents and audit rows the events caused; short windows are noisy because Postgres grows files in steps).

Ingest delay (`received_at - occurred_at` of events stored in the window): p50 12.8 s, p95 28.1 s, p99 28.5 s, max 29.0 s. This includes the agent's own batching (up to 30 s by protocol) and is the number the SLO's ingest-delay target is measured on.

## Client view (pilot/loadsim)

loadsim: synthetic agents, not a pilot measurement. 50 of 50 agents enrolled (0 enrolment 429s), 60 events per agent-hour, 80 events accepted, 0 rejected.

| call | requests | p50 ms | p95 ms | p99 ms | non-2xx | transport errors |
|---|---|---|---|---|---|---|
| commands | 150 | 30002.5 | 30004.6 | 30006.4 | 0 | 0 |
| enroll | 50 | 15.8 | 29.2 | 123.1 | 0 | 0 |
| events | 66 | 10.7 | 37.9 | 42.2 | 0 | 0 |
| heartbeat | 109 | 8.9 | 11.6 | 20.8 | 0 | 0 |

Long-polls (`policy`, `commands`) are held open by the server by design; their latency is the hold time, not slowness.

