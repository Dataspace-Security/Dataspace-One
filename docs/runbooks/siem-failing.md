# Runbook: SIEM forwarding is failing or falling behind

Status: written from the code (2026-11-24); not yet exercised in a live incident.

## When to use this

A customer's SOC stopped receiving DSS ONE events, a destination shows "Failing" on the SIEM
page, `DLPSIEMBacklogGrowing` or `DLPSIEMNoDestinations` fired, or the Compliance page reports
the SIEM finding as a gap. Outbound event webhooks (the Developers page, `/developers`) are a different
delivery path (`internal/server/webhooks`) and are not covered here.

## How forwarding works

`internal/server/siem/forwarder.go`, run only by processes that serve the console (`-role=api`
or `combined`). Every 10 seconds it walks every enabled destination of every tenant, one after
another. For each it takes a 5-minute lease (so replicas never double-send), reads events up to
30 seconds old in `(received_at, id)` order, at most 8 batches of 250 per pass, drops those below
the destination's minimum risk (default 40), sends the rest, and moves the cursor past
everything it read. A failed send records `last_error` and leaves the cursor where it was: the
next pass retries the same events. Nothing is dropped; delivery is at least once.

Kinds: `syslog_tcp`, `syslog_tls` (RFC 5424 header, CEF body, octet-counted frames),
`webhook` (JSON POST, `X-Dataspace-Signature: sha256=<HMAC of "<timestamp>.<body>">` with
`X-Dataspace-Timestamp`), `splunk_hec` (`/services/collector/event`). Secrets are sealed under
`DLP_CA_KEK`.

## Severity (docs/SLO.md)

| Situation | Severity |
| --- | --- |
| Forwarding stopped for several tenants, or the forwarder is not running | Sev1 |
| One tenant's SOC feed down or hours behind, with our side at fault | Sev2 |
| One destination failing for a cause on the customer's side (their collector, firewall, token) | Sev3 |
| Format or field questions | Sev4 |

## First five minutes

1. **Console, SIEM page** (`/siem`; changes and tests need an admin): the Health column shows
   "Failing" with the last error and when, or "Delivering" with the last success; "Sent" is the
   running total. "Send test" (`POST /api/v1/siem/{name}/test`) sends one synthetic event,
   ignores the minimum risk, waits up to 20 seconds and shows the error at once.
2. **Status page** `/public/status`, "Webhooks & SIEM". Despite the name it counts SIEM and
   ticketing destinations, not outbound webhooks (`store.OutboundSinkHealth`). It turns
   "degraded" only when destinations of two or more tenants are failing; one tenant's failing
   collector leaves it green by design (`internal/server/status/status.go`).
3. **Metrics**: `dssone_siem_backlog_seconds` (age of the oldest undelivered cursor across all
   enabled destinations, one number for the deployment) and `dssone_siem_destinations`.
   Both are published only by a console-serving process started with `-metrics-addr`, and the
   Temps CMD in `.github/workflows/deploy-temps.yml` passes none, so on the hosted service these
   alerts cannot fire until it does. There is no per-destination or delivery-error metric.
4. **Logs** of the console process: `siem delivery failed` (Warn, with tenant, destination,
   kind and error), `siem forwarder pass failed`, `could not record siem failure`.
5. **The per-destination backlog** (query below). The Compliance page's
   `siem_forwarding` finding reads the same numbers for one tenant (gap past 15 minutes).

## Read-only queries

Run as `dlp_system` or the superuser.

```sql
select t.slug, s.name, s.kind, s.enabled, s.min_risk, now() - s.cursor_at as behind,
       s.last_ok_at, s.last_error_at, s.last_error, s.leased_by, s.leased_until, s.sent_total
from siem_destinations s join tenants t on t.id = s.tenant_id
order by s.cursor_at;

-- Is anything actually owed to one destination? Bounded to a day to keep it cheap.
select count(*) from events e
where e.tenant_id = (select id from tenants where slug = '<tenant-slug>')
  and e.received_at > (select s.cursor_at from siem_destinations s join tenants t on t.id = s.tenant_id
                       where t.slug = '<tenant-slug>' and s.name = '<destination>')
  and e.received_at > now() - interval '1 day';
```

**Read "behind" with care.** It is `now() - cursor_at`, and the cursor moves only when there are
events to read (`store.AdvanceSIEMCursor`). A tenant that produced no events for an hour reads
as an hour behind with nothing owed, which is enough to fire `DLPSIEMBacklogGrowing` and the
compliance gap. If the second query returns 0, nothing is late.

## Diagnosis

| Symptom (`last_error` or behaviour) | Likely cause | How to confirm | Fix |
| --- | --- | --- | --- |
| `siem: <ip> is a private address, which this deployment does not allow`; also loopback, link-local, carrier-grade NAT, reserved | Address policy (`siem/guard.go`). The multi-tenant service refuses all of these; the private edition (`-tenancy single`) allows private and loopback. Checked on the address actually dialled, so a hostname resolving privately is refused too | The error text | The collector needs a public address, or the customer runs the private edition |
| `... must be https`, `... must be host:port` on save | Validation (`api/siem.go`); plain `http` is allowed only in the private edition | Save response | Correct the URL |
| `i/o timeout`, `connection refused`, `no such host` | Collector down, a firewall not allowing our egress, a DNS name that does not resolve from our side | "Send test"; resolve and connect from the API host | Customer side, usually. Dial timeout is 5 s, write 10 s |
| `x509: certificate signed by unknown authority` or a name mismatch | `syslog_tls`, webhook and HEC verify against the system roots in the server image; the name checked is the host in the URL | "Send test" | A publicly trusted certificate on the collector. There is no per-destination CA setting |
| `siem: webhook returned 401 ...` or `403` | The receiver rejected the signature or the request | Receiver logs; header names above | Re-save the destination with the secret the receiver expects |
| `siem: webhook returned 30x` | Redirects are not followed | Status in the error | Use the final URL |
| `siem: Splunk HEC refused the batch: Invalid token ...` (or index errors) | HEC token or index wrong | The error carries HEC's own text | Re-save with the right token |
| `Paused: SIEM export is on the Team plan...` | Hosted workspace's plan lacks SIEM export | The message | Events are held at the cursor and delivered after an upgrade |
| `siem: unseal webhook secret: ...` | `DLP_CA_KEK` cannot open the stored secret (key changed under `-accept-kek-change`) | The error | Re-save the destination with its secret |
| Our side says Delivering; collector shows garbled or merged syslog | Framing: we send octet-counted frames (`<length> <message>`) over TCP and TLS | Collector input settings | Set the collector input to octet counting |
| Delivering, but the SOC sees few events | Minimum risk (default 40) filters them; filtered events still move the cursor | `min_risk` above | Lower `min_risk` and save. Events already passed are not re-sent |
| Backlog grows with no errors anywhere | Throughput: at most 2,000 events per destination per 10-second pass, and passes are sequential across the deployment, each destination bounded at 90 s, so one slow collector delays every other tenant's feed | `siem delivery failed` timings; several destinations behind together | Escalate; the limits are constants in `forwarder.go` |
| Nothing delivered anywhere, no log lines | Forwarder not running: no console-serving process up | `/readyz` on that process; `leased_until` stale (a dead holder's lease lapses after 5 min) | Restore the api/combined process. The forwarder has no worker-heartbeat metric |
| `enabled` is false | Disabled through the API (`PUT /api/v1/siem` with `"enabled": false`); the console has no toggle, and saving from the console form re-enables | Query above | Re-save |
| `dssone_siem_destinations == 0` | No enabled destination anywhere in the deployment | Query above | Expected on a deployment where no tenant uses SIEM export |

Do not delete and re-create a destination to "reset" it: a new destination's cursor starts at
`now()`, so every event not yet sent is skipped for good. Fix the cause and let it drain; it
catches up at the rate above, and the SIEM may see a batch twice (dedupe on `event_id`).

## What to tell the customer

> Since <time>, DSS ONE events are not reaching your <SIEM> destination "<name>". The error we
> see is: <last_error>. Events are held, not lost: once <fix> is in place they will be delivered
> in order from where delivery stopped. Your SIEM may receive a few duplicates; `event_id` is
> unique per event.

If the cause is theirs (collector, firewall, token, certificate), say so and what to change.

## Escalate when

- Destinations of more than one tenant are failing, or the forwarder is not running.
- A backlog grows with no error and the second query shows events owed.
- `unseal webhook secret` errors appear for more than one destination (a key problem, not a
  destination problem).

## After the incident

Record: tenant, destination name and kind, first and last failure time (`last_error_at`,
`last_ok_at`), the error text, the cause, how long the backlog took to drain, and whether any
destination was deleted and re-created (which skips events).
