# Service level objectives and support

What the hosted DSS ONE service aims for, and how each target is measured from signals the
product already emits. Self-hosted and air-gapped deployments run on the customer's
infrastructure; these targets do not apply to them, though the same measurements do.

**Status: targets, not track record.** None of these has been measured over a month of
production traffic yet. The only numbers in this repository are a local sandbox run
(`pilot/README.md`) and two in-process benchmarks
([features/13](features/13-production-readiness-operations.md#documented-capacity-and-load-test-results)),
which say nothing about the hosted service. The 500-device pilot is where these targets
get their first real measurement. Until then, quote them to customers as objectives, not as
commitments with credits attached. A contract that needs an SLA should reference this page
only after the pilot report says the targets were met.

## Summary

| Objective | Target (per calendar month unless stated) | Measured from |
| --- | --- | --- |
| Console and API availability | 99.5% | external probe of `/readyz`; `dssone_http_requests_total` 5xx ratio |
| Device listener availability | 99.5% | external TLS probe of the agent listener; agent-listener 5xx ratio |
| Console API latency | p95 under 500 ms, p99 under 2 s | `dssone_http_request_duration_seconds{listener="console"}` |
| Agent API latency | heartbeat p95 under 250 ms; event batch p95 under 1 s | `dssone_http_request_duration_seconds{listener="agent"}` |
| Event ingest delay | 95% of events stored within 60 s of occurring, 99% within 5 min | `events.received_at - events.occurred_at` |
| SIEM forwarding delay | backlog under 15 min | `dssone_siem_backlog_seconds` |
| Policy propagation | 95% of reporting devices in a released ring on the new bundle within 15 min | `GET /api/v1/rollouts` sampled each minute |
| Kill switch propagation | 95% of online devices within 3 min | heartbeat cadence; devices' `mode` |
| Support first response | Sev1 1 h (24x7), Sev2 4 business hours, Sev3 1 business day, Sev4 3 business days | support tracker timestamps |

Why 99.5% and not more: the hosted service runs in one region, on one Temps cluster, with a
three-member Postgres whose failover time has not been measured
([backup-restore.md](runbooks/backup-restore.md)). 99.5% allows 3 h 39 min of downtime a
month. Promising 99.9% (44 min) would be a guess. Raise the target when a quarter of
measurements supports it.

What an outage does not do: agents keep enforcing their last signed policy and keep events
in their encrypted spool (500 MB per device; [AGENT_PROTOCOL.md](AGENT_PROTOCOL.md) section 4),
so protection on endpoints continues through any outage counted here. The availability
targets are about seeing and managing the fleet, not about whether it is protected.

## Availability

**Definition.** A minute is *bad* for the console if an external probe of `GET /readyz` on
the console origin fails or takes over 10 s, or if over 5% of that minute's console requests
answered 5xx. Likewise for the device listener, with a TLS handshake to the listener
(no client certificate; a `401` from `POST /api/agent/v1/heartbeat` is a healthy answer)
and the agent-listener 5xx ratio. Availability is good minutes over all minutes.

**Measurement.**

- External probe: **not built in this repository.** Run one from outside the hosting
  provider (an uptime service, or a small VM elsewhere) every minute against `/readyz` and
  the listener. This is the authoritative number, because a dead process cannot report its
  own death.
- Server side, per listener:

  ```promql
  sum by (listener) (rate(dssone_http_requests_total{status="5xx"}[5m]))
    / sum by (listener) (rate(dssone_http_requests_total[5m]))
  ```

- The public status page (`/public/status`) shows each component's 90-day uptime from
  `status_samples`. Those samples are written every 5 minutes by the server itself, so a
  process that is down writes nothing (the day shows "no data", not "outage"). It is the
  page customers read; it is not the SLO measurement.

**Excluded:** maintenance announced on the status page at least 48 hours ahead, at most 4
hours a month, inside 22:00 to 06:00 IST. Cloudflare and other sub-processor outages are
**not** excluded: they are ours to choose and to answer for.

## API latency

Measured at the server, so it excludes the customer's network. Quantiles come from
histogram buckets (edges 5 ms to 10 s, `metrics.DefaultBuckets`), which is accurate to the
bucket, not to the millisecond.

```promql
histogram_quantile(0.95, sum by (le) (rate(
  dssone_http_request_duration_seconds_bucket{listener="console"}[5m])))
histogram_quantile(0.95, sum by (le, route) (rate(
  dssone_http_request_duration_seconds_bucket{listener="agent",
    route=~"/api/agent/v1/(heartbeat|events)"}[5m])))
```

**Excluded:** the long-polls `GET /api/agent/v1/policy` (held up to 5 minutes) and
`GET /api/agent/v1/commands` (held 30 s), whose duration is the hold, not slowness; export
routes (`route=~".*export.*"`: compliance CSV and PDF, usage, lake, DSAR and policy
exports), which scale with the data asked for. Track those separately if a customer cares.

Reference, not evidence: in the local sandbox run (`pilot/README.md`) heartbeat p95 was
about 20 ms and an event batch p95 about 440 ms at 45 events/s on a laptop.

## Event ingest delay

How long from an event happening on a device to it being stored and visible. Agents batch
uploads (every 30 s or 100 events, [AGENT_PROTOCOL.md](AGENT_PROTOCOL.md) section 2), so
about 30 s of the budget is the protocol itself.

```sql
-- As a role that sees every tenant's rows (superuser, dlp_system, or a replica).
select percentile_cont(array[0.5, 0.95, 0.99]) within group
         (order by extract(epoch from received_at - occurred_at))
from events
where received_at >= date_trunc('month', now());
```

`pilot/report` computes the same for any window. Events delivered from a device that was
offline count against the target; they are a small share in a healthy fleet, and excluding
them would need per-device heartbeat history, which the product does not keep. If offline
laptops make the number misleading for a customer, say so in the monthly report rather
than redefining the target.

Downstream: **SIEM forwarding** (`dssone_siem_backlog_seconds`, the age of the oldest
event not yet forwarded across enabled destinations) stays under 15 minutes; the
`DLPSIEMBacklogGrowing` alert in `deploy/monitoring/alert-rules.yml` fires at 900 s. Known
gap: the backlog is measured from the last forwarded event, so a quiet tenant can look
behind when nothing is owed ([runbooks/siem-failing.md](runbooks/siem-failing.md)).

## Policy and kill-switch propagation

Staged rollout is deliberate: each ring soaks (30 minutes by default) before the next one
gets a bundle, so "published" to "everywhere" is hours by design and is not the target.
The target starts when a ring is released (`policy_rollouts.ring_entered_at`).

- **Policy:** 95% of the ring's *reporting* devices (heartbeat in the last 15 minutes) report
  the new `bundle_version` within 15 minutes. The agent long-polls `GET /api/agent/v1/policy`
  and is woken when a bundle is promoted, so most devices should take it within seconds.
- **Kill switch:** when enforcement is disabled for a tenant, 95% of online devices stop
  enforcing within 3 minutes. Delivery is on the heartbeat response (60 s, jittered by 20%).

**Measurement.** The product keeps only each device's latest bundle version, not its
history, so propagation has to be sampled: poll `GET /api/v1/rollouts` once a minute
(`on_version` against `reporting` per ring) from the time a ring is entered, and record when
it crosses 95%. No tool in this repository does that polling yet; until one does, measure it
by hand on the pilot's first few rollouts and record the result in the pilot report.

## Support

| Severity | Examples | First response | Updates | Hours |
| --- | --- | --- | --- | --- |
| Sev1 | console or device listener down for several tenants; suspected data exposure or tenant isolation break; most of a fleet not reporting; endpoints dropping events | 1 hour | every hour until mitigated; status page incident within 30 minutes if more than one tenant is affected | 24x7 |
| Sev2 | one tenant badly affected (sign-in broken, rollout stuck, SIEM feed down); a major feature failing with no workaround | 4 business hours | every business day | business hours |
| Sev3 | one device or user; a feature failing with a workaround | 1 business day | as progress is made | business hours |
| Sev4 | questions, requests | 3 business days | | business hours |

Business hours are 09:00 to 18:00 IST, Monday to Friday, excluding Indian national public
holidays. The customer sets the initial severity; we may change it, and say why.
A first response is a person who has read the report replying with what happens next, not
an automatic acknowledgement.

**Measurement.** From the support tracker's created and first-reply timestamps. There is
no support tracker in this repository; until one is chosen, keep the timestamps in the
incident record by hand.

**Runbooks** for the most common incidents:

- [Agent not reporting](runbooks/agent-not-reporting.md)
- [Bundle stuck in rollout](runbooks/bundle-stuck-in-rollout.md)
- [SIEM failing](runbooks/siem-failing.md)
- [Sign-in broken](runbooks/sign-in-broken.md)
- [Disaster recovery](runbooks/disaster-recovery.md), [backup and restore](runbooks/backup-restore.md)

## Reporting

Once a month: the availability and latency numbers per listener, ingest delay percentiles,
SIEM backlog maximum, propagation for each rollout that month, support response times by
severity, and every bad minute with its cause. Publish the availability figure on the
status page. When a target is missed, say so in the report, with what changes as a result.
