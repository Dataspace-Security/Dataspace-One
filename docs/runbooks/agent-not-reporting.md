# Runbook: a device, or a fleet, stopped reporting

Status: written from the code (2026-11-24); not yet exercised in a live incident.

## When to use this

A device's "Last seen" on the Devices page stopped moving, a customer says machines vanished
from the console, a new install never appeared, or `DLPFleetGoneQuiet` fired. Agents keep
enforcing their last bundle while they cannot report, and keep events on disk (encrypted
spool, 500 MB cap, no age limit; `internal/agent/config/config.go`, `internal/agent/spool`),
so a silent device is a visibility problem first and a data-loss problem only once
`dssone_endpoint_events_dropped_total` moves.

## Severity (docs/SLO.md)

| Situation | Severity |
| --- | --- |
| Most of a fleet, or devices of several tenants, not reporting; or endpoints dropping events | Sev1 |
| One tenant's fleet, or one site, not reporting; new installs failing for a tenant | Sev2 |
| One device, or a handful with an obvious local cause | Sev3 |
| "Why is this laptop shown as silent?" with nothing broken | Sev4 |

## First five minutes

1. **Status page** `/public/status`: "Agent API" and "Event ingestion". Both only probe the
   database (`internal/server/status/status.go`). Green does not prove devices can reach the
   listener; red means the database is the incident.
2. **The listener from outside** (the name and port in `DLP_AGENT_URL`):
   ```bash
   openssl s_client -connect <agent-host>:<port> -servername <agent-host> </dev/null 2>/dev/null \
     | grep -E 'subject=|issuer=|Verification|NotAfter'
   curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://<agent-host>[:<port>]/api/agent/v1/heartbeat
   ```
   The curl answer should be `401` (no client certificate): network, TLS and the listener are
   fine. A timeout or a TLS error is the incident. On Windows use `curl.exe` and `-o NUL`.
3. **Metrics** on the ingest process (`-metrics-addr`; on the ingest host `127.0.0.1:9100`):
   - `rate(dssone_http_requests_total{listener="agent",route="/api/agent/v1/heartbeat"}[5m])`
     by `status`. Healthy is roughly one `2xx` per device per minute (heartbeat 60 s, jittered).
     `4xx` rising means devices arrive and are refused (401).
   - `dssone_events_total{outcome=...}`, `dssone_events_rejected_total`,
     `dssone_ingest_throttled_total`, `dssone_enrollments_total{outcome=...}`.
   - Alerts in `deploy/monitoring/alert-rules.yml`: `DLPFleetGoneQuiet`,
     `DLPEndpointSpoolBackingUp`, `DLPEndpointsDroppingEvents`, `DLPControlPlaneRejectingEvents`.
   - `dssone_fleet_devices` and `dssone_endpoint_spool_events(_max)` are published only by a
     process that serves the console (api or combined) and has `-metrics-addr`; the Temps CMD in
     `.github/workflows/deploy-temps.yml` passes none. `dssone_fleet_devices` counts every
     enrolled, non-retired, non-quarantined device whether or not it reports, so it does not fall
     when devices go quiet.
4. **Console, Devices page**: the "Last seen" column, the "Coverage gaps" chip (a device is
   "silent" after the tenant's silent hours, default 24, `internal/server/coverage/gaps.go`).
   "Needs attention" does not include silence until the 60-day quarantine.
5. **Server log** on the ingest host: `docker compose logs --tail 200 ingest` (from
   `deploy/ingest-host`). Look for `agent authentication failed` (with the reason in `err`),
   `certificate recovery refused`, `rate limited`, `ingest failed`, `heartbeat failed`.

There is no per-device heartbeat history: `devices.last_seen_at` and the `health_*` columns hold
only the latest beat.

## Read-only queries

Run as `dlp_system` or the superuser (`dlp_app` sees only a bound tenant under RLS).

```sql
-- Which tenants have devices that stopped checking in.
select t.slug,
       count(*) filter (where d.last_seen_at > now() - interval '10 minutes') as seen_10m,
       count(*) filter (where d.last_seen_at <= now() - interval '10 minutes') as older,
       count(*) filter (where d.last_seen_at is null) as never,
       max(d.last_seen_at) as latest
from devices d join tenants t on t.id = d.tenant_id
where d.retired_at is null
group by t.slug order by older desc;

-- One device, and its certificates.
select d.id, d.os, d.agent_version, d.enrolled_at, d.last_seen_at, d.quarantined_at, d.retired_at,
       d.health_spool_depth, d.health_events_dropped, d.health_user_mode, d.health_reported_at
from devices d join tenants t on t.id = d.tenant_id
where t.slug = '<tenant-slug>' and d.hostname = '<hostname>';
select serial_number, not_after, revoked_at from device_certificates
where device_id = '<device-id>' order by not_after desc limit 3;

-- Enrolment and recovery throttle buckets (keyed by source address).
select key, window_start, attempts from login_rate_limits
where key like 'enroll:%' or key like 'recover:%' order by attempts desc limit 20;
```

## Diagnosis

| Symptom | Likely cause | How to confirm | Fix |
| --- | --- | --- | --- |
| Every device of every tenant at once; heartbeat `2xx` and `4xx` both near zero | Listener down or unreachable: container stopped, ingest host cannot reach Postgres, DNS or the Temps TLS route changed | Step 2 fails; `docker compose ps`; the container's healthcheck (`/readyz` on 8080) | Restore the listener (`deploy/ingest-host/README.md`). Devices retry with backoff up to 5 min and drain their spools; nothing to do on them |
| Step 2 shows an expired certificate | Listener certificate not renewed | `NotAfter` in the openssl output; `sudo certbot renew --dry-run` | Renew; `renew-hook.sh` copies it and restarts the listener |
| Devices reach us but every call is 401; enrolment may still succeed | Something ends TLS between device and listener, so the client certificate never arrives: Cloudflare proxy turned on (must be DNS only), an HTTP rather than TLS route in Temps, a TLS-inspecting corporate proxy | Server log `agent authentication failed` with `no client certificate presented`; the issuer in step 2, run from the customer network, is not the listener's | DNS only, a TLS (SNI passthrough) route, a proxy bypass for the agent host. Do not re-enrol: it will not help. (Derived from the code, `agentapi/handlers.go` `requireDevice`; not yet seen in the field) |
| Devices connect but all are refused after an ingest redeploy | `DLP_CA_KEK` on the ingest host differs from the console's | Per `deploy/ingest-host/README.md` | Put the console's key in `secrets/ca_kek` |
| One device: agent logs `control plane rejected our certificate; re-enrollment may be required` every 15 min | Its certificate was revoked, or superseded by a re-enrolment of the same machine id elsewhere | Server log reason `certificate has been revoked` or `certificate is not recognised`; `revoked_at` above | Re-enrol: `dssone-agent uninstall -purge` (with `-code` if tamper protection is on), then `dssone-agent install <enrolment-code>`. `-purge` discards undelivered events. A retired device must be reinstated first |
| Device was off longer than its 30-day certificate | Expected: the agent recovers by itself (`/api/agent/v1/certificate/recover`) | Audit `device.certificate.recover` | None. If refused (403), the agent logs `will not renew our expired certificate` and retries hourly: the certificate was revoked or replaced; re-enrol |
| Agent logs `the system clock is far ahead of the control plane's` | Device clock wrong | Device time | Fix the clock |
| New installs fail with `enroll rejected: 403` | Token expired, used up or revoked; machine retired; licence seats (private edition) | `dssone_enrollments_total{outcome="rejected"}`; audit `device.enroll.rejected` (written only when the token itself was valid) | New token from the Enrollment page; reinstate a retired machine |
| New installs fail with `429 ... too many attempts` | Enrolment throttle: 30 per 5 minutes per source address (`agentapi/ratelimit.go`). A whole office behind one NAT shares it | `enroll:` rows above; `rate limited` in the server log | `enroll` and `install` try once and exit non-zero, they do not retry a 429 (`client.Enroll`). Re-run after 5 minutes, or stagger the rollout |
| Device checks in but its spool grows | Uploads refused: tenant ingest cap (429), events rejected, or 5xx | `dssone_ingest_throttled_total`, `dssone_events_rejected_total`, `ingest failed` in the log; agent log `event rejected by control plane` | Throttled batches stay spooled and drain; rejected events are lost, so find the reason label |
| One device silent, nothing in any log | Agent not running, machine off, or a per-user install whose user is signed out (`health_user_mode`) | Service status below | Start the service; prefer a system install |
| Many devices of one site silent | The site needs a proxy, or lost egress to the agent host and port | Step 2 from that site | `install -proxy <host:port>`, or `HTTPS_PROXY` / the WinHTTP setting |
| Devices dark after the listener moved | Each device keeps the address it enrolled with (`server_url` in `config.json`) | `config.json` on a device | Publish the old address again during the move (`deploy/ingest-host/docker-compose.yml`) |

Quarantine (60 days of silence, `internal/server/maintenance/quarantine.go`) is only a flag and a
`device.offline` webhook. It clears on the next heartbeat; nothing needs to be undone.

## On the device

- `dssone-agent status` prints the device id, machine id, enrolment time and data directory.
  It does not test the connection.
- Service: Windows `sc query DSSOneAgent` (shown as DSS One Agent); Linux `systemctl status dssone-agent` and
  `journalctl -u dssone-agent`; macOS `sudo launchctl print system/com.dataspace.dssone.agent`. An agent upgraded from before the DSS One name had its `DataspaceDLPAgent` service removed, and its old `Dataspace\DLP` (or `dataspace-dlp`) folder moved to the data directory below, by the upgrade.
- Data directory: `C:\ProgramData\DSSONE`, `/Library/Application Support/DSSONE`,
  `/var/lib/dssone` (per-user installs use the user's profile).
- Logs: `agent.log` in the data directory on macOS and for per-user installs on Windows; the
  journal on Linux. **The Windows system service writes no log file**: its stderr is discarded.
- The agent logs at Info. A failed heartbeat, upload or policy poll is logged at Debug and so
  never appears: a log that is silent while the device is dark points at the network, not at
  the agent. To see more, stop the service and run `dssone-agent run` from an elevated prompt
  (it refuses to start while the service holds the data directory).

## What to tell the customer

> We are looking into devices not reporting to the console since <time>. Your agents keep
> enforcing their current policy and hold their events locally; they will send them when the
> connection is back. We will update you by <time>.

For a single device, ask for the hostname, whether it is switched on and online, and the
output of the curl check in step 2 run from that machine.

## Escalate when

- More than one tenant is affected, or `dssone_endpoint_events_dropped_total` is rising.
- The listener is down and the ingest host is not yours to restart.
- Devices are refused with a reason you cannot match to the table above.

## After the incident

Record: start and end of silence (from `last_seen_at`), tenants and device counts, the cause,
whether any events were dropped (`health_events_dropped` per device), and anything changed on
the ingest host, DNS or certificates.
