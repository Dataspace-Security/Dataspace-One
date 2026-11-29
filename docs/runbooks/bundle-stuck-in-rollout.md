# Runbook: a published bundle is not reaching devices

Status: written from the code (2026-11-24); not yet exercised in a live incident.

## When to use this

Someone published policy and devices still run the old version, or the Rollout page shows a
rollout that has not moved for longer than expected. If the bundle itself is hurting endpoints
(blocking the wrong thing, agents crashing), go straight to "Stop the damage" below.

## Severity (docs/SLO.md)

| Situation | Severity |
| --- | --- |
| A bundle is blocking work across tenants, or publishing fails for every tenant | Sev1 |
| One tenant cannot get an urgent policy out, or its rollout is halted on agent health | Sev2 |
| A rollout waiting on soak, a window or a person; a few devices behind | Sev3 |
| "How long until v12 reaches everyone?" | Sev4 |

## How a rollout moves

Rings are pilot (hand-picked), canary (1%), early (10%), broad (50%), general (100%); a device's
ring comes from a hash of its id unless pinned (`internal/server/store/rollout.go`). A device is
offered the newest bundle whose rollout has reached its ring; a device holding no policy at all
gets the newest bundle of any ring. The promoter runs every minute, only on processes that
serve the console (`-role=api` or `combined`), and per ring (`internal/server/rollout/rollout.go`):

- **Soak**: 30 minutes per ring for standard and cautious, none for emergency. An empty ring is
  skipped. With fewer than 3 devices on the version it promotes on soak time alone.
- **Health gate** (fail = **halt**): over 5% of devices on the bundle crashed, over 2 verdict
  timeouts per device, under 80% of enforce-mode devices with a shim attached, an agent over
  250 MB, or average CPU over 5%.
- **Impact gate** (fail = **hold** for a person): blocks, warnings, overrides or new incidents at
  over 3 times the ring's rate on earlier versions, above a floor. Skipped for emergency.
- **Speed**: cautious never widens on its own. Emergency always needs a second person.
- **Window and freeze** (`rollout_windows`): automatic promotion waits outside the window
  (only when enabled) and during a freeze.

## First five minutes

1. **Console, Rollout page** (`/rollout`): each rolling bundle with its ring, the assessment
   reason, the health tiles, the Rings table, the promotion window and the Emergency stop card.
   The same data is `GET /api/v1/rollouts` (`rolling[].assessment` has `promote`, `soaked`,
   `hold`, `awaiting_approval`, `outside_window`, `frozen`, `reason`).
2. **Change approvals** (`/change-approvals`): an emergency publish, or any publish when the
   tenant put `bundle.publish` behind two people, answers 202 and creates no rollout until a
   different person approves. Requests expire after 24 hours.
3. **Status page** `/public/status`, "Bundle signing": "Outage, no signing key loaded" means the
   console process has no `DLP_CA_KEK`, and every publish answers 503 "policy distribution is not
   configured".
4. **Devices page**, "All columns": the bundle each device reports on its heartbeat.
5. **Logs** of the console process: `rollout promoted`, `rollout halted`, `promotion failed`,
   `could not read rollouts`. On an ingest process: `bundle poll failed`, `rollout poll failed`.

There is no rollout metric, and the promoter does not report to
`dssone_worker_last_run_timestamp_seconds`, so `DLPBackgroundWorkerStalled` cannot see it stop.

## Read-only queries

Run as `dlp_system` or the superuser.

```sql
select b.version, b.device_group_id, r.status, r.ring, r.speed, r.auto_promote,
       r.ring_entered_at, r.held_at, r.held_reason, r.halt_reason, r.updated_at
from policy_rollouts r
join policy_bundles b on b.id = r.bundle_id
join tenants t on t.id = r.tenant_id
where t.slug = '<tenant-slug>' order by b.version desc limit 5;

-- Which bundle each ring is actually running.
select d.rollout_ring, d.bundle_version, count(*), max(d.last_seen_at)
from devices d join tenants t on t.id = d.tenant_id
where t.slug = '<tenant-slug>' and d.retired_at is null and d.quarantined_at is null
group by 1, 2 order by 1, 2;

select w.enabled, w.start_minute, w.end_minute, w.days, w.timezone, w.freeze_until, w.freeze_reason
from rollout_windows w join tenants t on t.id = w.tenant_id where t.slug = '<tenant-slug>';
```

## Diagnosis

| Symptom | Likely cause | How to confirm | Fix |
| --- | --- | --- | --- |
| Reason "soaking for another N" | Normal: 30 min per ring, about 2.5 hours pilot to complete | Assessment | Wait, or "Promote to the next ring" (a manual promote overrides an unelapsed soak, audited `rollout.promote`) |
| Reason ends "waiting for someone to widen it" | Cautious speed | `speed = 'cautious'` | Promote each ring by hand |
| Reason "held for review: ..."; `held_at` set | Impact gate: the bundle changes behaviour much more than earlier versions | Impact table on the page | If intended, "Promote anyway" (force, recorded as an override); if not, Halt or Roll back |
| Reason "ready to widen (...), but ..." the window is closed or promotion is frozen | `rollout_windows` | Window card; query above | Wait for `window_opens_at`. A manual promote is allowed outside the window; during a freeze it needs force |
| Status `halted`, `halt_reason` set | Health gate, or a person pressed Halt | Rollout page; `rollout.halted` webhook; audit `rollout.halt` | Halted is final: promote answers 404 "no such rollout is in progress". Fix the cause, then Roll back or publish a new bundle |
| Status `superseded` | A newer publish for the same scope replaced it | Recent table | Follow the newer rollout |
| No new version at all | Publish waiting for approval (step 2), or refused: 503 no signing key, 422 bundle too large, a plan-required message | Publish response; audit `bundle.publish` absent | Approve, or fix the refusal and publish again |
| Assessment says it would promote, but rings never move | Promoter not running: no console-serving process up, or it cannot read the database | No `rollout promoted` lines; `could not read rollouts`; `/readyz` on that process | Restore the api/combined process |
| Rollout at general or complete, some devices on the old version | Those devices are not checking in | `last_seen_at` in the second query | [agent-not-reporting.md](agent-not-reporting.md) |
| As above, devices check in but `bundle_version` stays | The agent refused the bundle: bad signature, an older version, or failed self-test | Agent log `refused policy bundle` (on the device only; the server is not told) | Publish a corrected bundle; escalate a signature failure |
| As above, agent logged at enrolment `the control plane did not supply a bundle signing key` | Device has no pinned key and installs no policy | Agent log; `dssone-agent status` shows `pinned_key: false` | Re-enrol the device |
| A device group never gets the tenant-wide bundle | A group that has bundles of its own is served only its own (`bundle.Service.LatestForRing`) | `device_group_id` on the bundles | Publish for that group too |
| One device stays behind its ring | It is pinned to the pilot ring, or hashed into a later ring | `rollout_ring` | Expected; pin or unpin on the Devices page |

In the split topology (console on Temps, listener on the ingest host) a promotion reaches
waiting agents within seconds: the ingest process polls for publishes and rollout changes every
2 seconds (`internal/server/bundle/notifier.go`), and a policy long poll lasts up to 5 minutes.

## Stop the damage

- **Pause** (Rollout page or the Policies rollout card, or `POST /api/v1/rollouts/{id}/pause`
  with a reason): the temporary stop. The rollout stops widening and its soak clock stops; the
  rings it reached keep being served the bundle. **Resume** (`.../resume`, with a reason)
  continues from the same ring with the soak time it had left. Resuming on the pilot ring needs a
  second person where widening past the pilot ring does. Both are audited and in the history.
- **Halt** (Rollout page, or `POST /api/v1/rollouts/{id}/halt`): one-way; a halted rollout is
  never resumed. No device that does not already hold the bundle will get it, even in rings it
  reached. Devices that installed it keep
  it: agents never accept an older version.
- **Roll back** (`POST /api/v1/rollouts/{id}/rollback`): publishes the previous content as a
  new version, starting at the pilot ring like any publish, so devices move off the bad one as it
  reaches them. Not available for the first bundle in a scope.
- **Emergency stop**, the kill switch (Overview, `PUT /api/v1/enforcement`): every agent stops
  blocking within one heartbeat and keeps reporting what it would have done. It may need a second
  person if `enforcement.disable` is two-person for the tenant.

## What to tell the customer

> Policy version <n> is rolling out in stages and is currently at the <ring> ring. <It is
> waiting for: soak time / your approval / your promotion window / review of a rise in blocks.>
> Devices already on it keep working; we will update you by <time>.

If it was halted on agent health, say so plainly and what is being done before it is retried.

## Escalate when

- A bundle is blocking legitimate work and the customer cannot reach someone with
  `rollout.manage` or `enforcement.kill_switch` permission (see [break-glass.md](break-glass.md)).
- Agents refuse a bundle for its signature, or "Bundle signing" is in outage.
- The promoter is not running and the console process is not yours to restart.

## After the incident

Record: bundle version, scope (tenant-wide or group), speed, the ring it stopped at and why
(assessment reason, `halt_reason` or `held_reason`), who promoted, halted or forced what (audit
`rollout.promote`, `rollout.halt`), and how many devices took the bundle.
