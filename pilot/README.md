# Pilot measurement kit

Tools for the 500-device pilot: what the control plane does under a fleet's traffic, and
what the agent costs on a device. The targets these measure against are in
[docs/SLO.md](../docs/SLO.md).

| Tool | What it does |
| --- | --- |
| `pilot/loadsim` | Simulates N agents on the real protocol: enrols each with its own key and CSR, then heartbeats (60 s, jittered), uploads event batches (every 30 s or 100 events), and holds the policy and commands long-polls open, over mTLS and HTTP/1.1 as the agent does. Prints client-side latency and outcomes. |
| `pilot/report` | Watches a server for a window: process CPU and memory (`/proc`), request latency from the server's own histograms, error rates, event outcomes, database growth, and event ingest delay from the `events` table. Writes a one-page Markdown report. |
| `pilot/agentprobe` | Agent CPU and memory over time. **Fleet mode** reads the `cpu_percent` and `rss_bytes` every agent sends in its heartbeat, from the `devices` table, one row per real heartbeat. **Local mode** (`-pid`) samples one process from `/proc` on a Linux device, to cross-check what the agent says about itself. |

Run any of them with `-h` for every flag. Credentials are environment variables, never
flags: `LOADSIM_ENROLL_TOKEN` for loadsim, `PILOT_DB_URL` (a read-only connection that sees
every tenant's rows: the superuser, `dlp_system`, or a replica) for report and agentprobe.

## On the pilot

The pilot runs real agents, so loadsim is for rehearsing it, not for the pilot itself.

1. **Before devices go out**, rehearse on a staging deployment of the same size as the
   pilot's: `loadsim -agents 500 -duration 4h` with `report` beside it. Use a dedicated tenant
   and an enrolment token with 500 uses; the simulated devices are called
   `loadsim-<run-id>-NNNN` and should be retired afterwards. Never point loadsim at a
   customer's tenant.
2. **Enrolment pacing.** The agent listener allows 30 enrolments per 5 minutes per source
   address by default (`internal/server/agentapi/ratelimit.go`). `dssone-agent enroll` and
   `install` wait out a 429 (honouring `Retry-After`, with jitter) for up to 30 minutes
   (`-retry-for`), logging each wait, so a few dozen machines behind one NAT all get in
   within one or two windows. A site pushing the installer to hundreds of machines at once
   should still stage the rollout (about 25 machines every 5 minutes per site), or raise the
   limit for the pilot with `-agent-enroll-rate-limit` / `DLP_AGENT_ENROLL_RATE_LIMIT` (and
   `-agent-enroll-rate-window`) on the server that runs the agent listener.
3. **During the pilot**, keep `agentprobe` running in fleet mode at `-interval 30s` for the
   whole pilot (one query on `devices` per interval), and run `report` for a one-hour window
   each business day. On a few Linux devices, run `agentprobe -pid <agent pid>` beside it
   for a day to check the heartbeat figures against the OS.
4. **Policy propagation** is not measured by these tools: poll `GET /api/v1/rollouts` once a
   minute after each ring is entered and record when `on_version` reaches 95% of `reporting`
   (see SLO.md). Do it by hand for the first rollouts.
5. **Write up** each day's report into the pilot log, and the whole pilot against SLO.md.

Agent figures need agents built from commit `2d3ed6f` or later: before it, the heartbeat
always reported 0% CPU and the Go runtime's memory total instead of resident memory.

## Where the "~4k events/s" figure comes from

From `BenchmarkIngestThroughput` (`internal/server/ingest/loadtest_test.go`, `make loadtest`):
concurrent 100-event batches straight into `ingest.Service`, in process, with no HTTP, no
TLS and no network, against a local Postgres. Two runs on a 4-vCPU sandbox gave 3,755 and
4,150 events/s ([features/13](../docs/features/13-production-readiness-operations.md)).
It is a floor for the database path, not a capacity figure. loadsim measures the whole path
an agent uses instead.

## Local sandbox run, 2026-11-24

**This is a local sandbox, not the pilot, and not evidence of production capacity.** One
`dssone-server` (combined role) and Postgres 16 in Docker on one developer workstation,
seeded with `e2e/cmd/seed`, on its own scratch database and ports. Simulated agents send
synthetic events, and their heartbeat health figures are synthetic too. The full reports
and JSON are in [results/2026-11-24-local-sandbox](results/2026-11-24-local-sandbox/).

**50 agents for 2 minutes at an assumed realistic rate (60 events per agent-hour):**

| | |
| --- | --- |
| Agents enrolled | 50 of 50 (enrol p50 16 ms, p95 29 ms at the client) |
| Events | 80 generated, 80 accepted, 0 rejected |
| Heartbeat latency (server histogram) | p50 7.9 ms, p95 19.2 ms |
| Event batch latency (server histogram) | p50 11.1 ms, p95 38.2 ms |
| Errors | 0 non-2xx of 475 agent requests |
| Server process | CPU mean 0.8%, max 3.0% of one core; RSS 36 to 47 MiB |
| Database | +0.2 MiB in the window |
| Ingest delay (`received_at - occurred_at`) | p50 12.8 s, p95 28.1 s, max 29.0 s: the 30 s batching |

**Same 50 agents at 60 times that rate (3,600 events per agent-hour, about 45 events/s):**

| | |
| --- | --- |
| Events | 5,399 generated, 5,399 accepted, 0 rejected, 43 accepted/s at the server |
| Heartbeat latency (server) | p50 8.0 ms, p95 21.6 ms |
| Event batch latency (server) | p50 158 ms, p95 440 ms, p99 488 ms (batches of about 25 events) |
| Errors | 0 non-2xx of 607 agent requests |
| Server process | CPU mean 2.3%, max 12.5% of one core; RSS 46 to 54 MiB |
| Database | +4.5 MiB in 2 minutes, about 880 bytes per stored event (all tables and indexes) |
| Ingest delay | p50 13.9 s, p95 28.4 s, max 30.0 s |

At 45 events/s the server process was nearly idle while batch latency rose about tenfold,
so the time is in the database path. Worth looking at on pilot hardware before the fleet
grows; on this sandbox it stays well inside the 1 s target in SLO.md.

**One real agent** (`dssone-agent run -watch`, user mode, monitor mode, on Linux), with a
file carrying PAN, Aadhaar and card numbers dropped into its watch folder every 10 s:

| Source | CPU | Resident memory |
| --- | --- | --- |
| Heartbeat health, read by `agentprobe` (4 beats) | 1.6 to 2.0% of one core per minute | 26 to 27 MiB |
| `/proc`, read by `agentprobe -pid` every 5 s (50 samples) | p50 0%, p95 4.4%, max 6.2% | 25 to 27 MiB |

The heartbeat figure is the per-minute average of the bursty `/proc` one, and the two agree
on memory. (The saved heartbeat summary includes one earlier beat from the previous binary,
which reported 0%.)

### What the runs found

- **The agent never reported CPU.** Before `2d3ed6f` every heartbeat said 0% and reported the
  Go runtime's memory total as RSS, so the rollout health gate's CPU limit could never trip
  and any pilot measurement from heartbeats would have been empty. Fixed; the figures above
  are from the fixed agent.
- **Policy long-polls failed after 60 seconds.** The agent listener's 60 s write timeout cut
  every 5-minute policy poll on HTTP/1.1, which the agent speaks: the client saw
  `tls: bad record MAC` instead of a 204, or instead of a bundle promoted during the hold.
  Reproduced with two agents over 400 s (both polls ended in that error); fixed in
  `53b76ce` with a regression test. The same 400 s run against the fixed server ended both
  polls with a clean 204 at 300 s.
- **Enrolment is limited per source address.** 40 agents from one address: 30 enrolled,
  10 refused with 429 and a 5-minute `Retry-After`. See step 2 above.

### Not measured here

Policy propagation; anything on Windows or macOS agents; anything at 500 devices; long
soak (hours); a tuned or replicated Postgres; the network between devices and the listener.
Those are what the pilot is for.

## Reproducing the local run

Follows `e2e/run.sh`: a scratch database seeded by `e2e/cmd/seed`, the server with
`DLP_CA_KEK` and `-dev-principal`, on its own ports. Never point any of this at `dlp_local`,
production or Temps.

```sh
go build -o /tmp/pilot/ ./cmd/dssone-server ./e2e/cmd/seed ./pilot/...
createdb p6_pilot_sandbox            # on a scratch Postgres
export DLP_CA_KEK="$(openssl rand -base64 32)" DLP_DEV_TOKEN="$(openssl rand -hex 16)"
DLP_E2E_DATABASE_URL=postgres://postgres:...@127.0.0.1:5432/p6_pilot_sandbox?sslmode=disable \
  /tmp/pilot/seed > /dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=loadsim -addext subjectAltName=IP:127.0.0.1 -keyout agent.key -out agent.pem
DLP_DATABASE_URL=postgres://dlp_app:...@127.0.0.1:5432/p6_pilot_sandbox \
DLP_SYSTEM_DATABASE_URL=postgres://dlp_system:...@127.0.0.1:5432/p6_pilot_sandbox \
  /tmp/pilot/dssone-server -addr 127.0.0.1:18480 -agent-addr 127.0.0.1:18443 \
    -agent-cert agent.pem -agent-key agent.key -metrics-addr 127.0.0.1:19090 \
    -dev-principal acme-india:samiran@acme.in &

# An enrolment token with enough uses, kept out of the terminal.
curl -s -H "Authorization: Bearer $DLP_DEV_TOKEN" -d '{"label":"loadsim","max_uses":1000,"expires_in_days":1}' \
  http://127.0.0.1:18480/api/v1/enrollment-tokens | jq -r .token > token

export PILOT_DB_URL=postgres://postgres:...@127.0.0.1:5432/p6_pilot_sandbox
/tmp/pilot/report -metrics http://127.0.0.1:19090/metrics -pid <server pid> -duration 125s \
  -loadsim run.json -label "LOCAL SANDBOX: ..." -out report.md &
LOADSIM_ENROLL_TOKEN="$(cat token)" /tmp/pilot/loadsim -server https://127.0.0.1:18443 -ca agent.pem \
  -agents 50 -duration 2m -source-ips 127.0.0.2-127.0.0.254 -out run.json
```

`-source-ips` spreads the simulated agents over loopback addresses so the per-address
enrolment limit does not decide the run; it accepts loopback ranges only. Drop it to see
the limit.
