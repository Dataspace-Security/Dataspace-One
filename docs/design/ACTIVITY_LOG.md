# Full activity log: analysis and design

Status: draft for product review, 2026-12-11. Analysis and design only; nothing here is implemented.

**The ask.** Make every activity on a watched channel visible for audit, so that someone can
catch detector false negatives ("this left the machine and nothing fired") and false
positives. Rule and detector hits are then picked out of that log into Events and Incidents.

**Decision (product owner, 2026-12-11).** Keep **all activity and all evidence for one year**,
in three places:

- **On the laptop.** A year of every activity record, as a local copy.
- **In the cloud, searchable.** ClickHouse, deployed as its own Temps project with its own
  volume, credentials and backups.
- **In the cloud, archived.** The company's existing **Contabo S3** object storage.

Postgres keeps doing what it does today: events, incidents, evidence and case data.

**The design in one paragraph.** Add an *activity record*: metadata only, never content, one
per observation the agent evaluates. The agent writes every record to a one-year local store
and uploads every record as a separate, gzip-compressed, low-priority stream. On the server:

1. **Contabo S3 is the system of record.** The ingest service writes each batch to an
   NDJSON+gzip archive, one object per device per day after compaction, with signed daily
   manifests. It acknowledges the batch to the agent only after that write succeeds.
2. **ClickHouse is the search index over the same records**, kept for 365 days. It serves
   the Events page's "All activity" view, every device's timeline and fleet-wide search. It
   can be rebuilt from S3, so its loss is an outage, not data loss.
3. **Postgres** keeps events (400 days), incidents (7 years), evidence (raised from 90 to
   365 days), false-positive and false-negative marks, and the agents' daily receipts.
4. **Dragonfly** caches first pages and holds live counters only.

On-prem deployments without ClickHouse use a 14-day Postgres 18 activity table behind the
same storage interface. The rule-level "why didn't this match" is recomputed on the server
on demand by the existing `simulate` package.

**Size for 1,000 devices over a year** (about 1,000 records per device per day; the rate is
an estimate until Phase 0 measures it):

| Where | Size | Basis |
| --- | --- | --- |
| Each laptop | about 45–55 MB | Measured bytes per record |
| ClickHouse | about 29 GB | Estimated bytes per record |
| Contabo S3 archive | about 45 GB | Measured bytes per record |

---

## 1. Today's pipeline: what is recorded, what is dropped, and where

```
collectors ──Observation──▶ decision.Loop.Evaluate ──Result──▶ Agent.handle
                                                               │ worthReporting?  no ─▶ dropped (counted only)
                                                               ▼ yes
                                                        spool (on disk, 500 MB, priority eviction)
                                                               │ batches: 30 s / 100 events / 1 MB
                                                               ▼
                                         POST /api/agent/v1/events ─▶ ingest.Service.Ingest
                                                               │ validate, risk, incident choice
                                                 ┌─────────────┴─────────────┐
                                     Postgres events (monthly partitions)   lake (off by default;
                                                 │                          mirror | tiered)
                                     incidents (verdict rule / create_incident)
                                                 ▼
                                   console Events page, Incidents, triage/FP
```

| Stage | Code | What happens |
| --- | --- | --- |
| Collectors | `internal/agent/collector/collector.go:17-63` (19 channels) | Dumb watchers emit `collector.Observation`. On Linux the file collector *polls* Desktop, Documents and Downloads every 2 s (`collectors/portable.go:30`, `collectors/profiles.go:42-56`), skipping noise such as temp files, dotfiles, `.git` and `node_modules` (`collectors/collectors.go:147-182`). Wiring is at `internal/agent/agent.go:341` and nearby. |
| Monitoring scope | `decision/loop.go:371-381` | Excluded paths, domains and times return `Excluded: true` with an **empty event**. Never recorded, by design (PRD 38). |
| Cheap filters | `decision/loop.go:386-407` | Skipped files (by extension or size) get `Allow` with label `INTERNAL`; they are never inspected (`Inspected=false`). |
| Classification and policy | `decision/loop.go:356` `Evaluate`, `:759` `evaluate`, `internal/policy/eval.go:231` | Detectors produce `detection.Result`; policy is **strictest-wins** across all matching rules (`policy/eval.go:215-230`). Only the deciding policy is kept (`Explanation.PolicyID`, `loop.go:317-347`). Misses, near-misses and non-matching rules are **not kept anywhere**. |
| Report gate | `internal/agent/agent.go:780-830` `handle`; `:841` `worthReporting`; `:860` `sensitiveLabel` | Sent: any non-allow verdict (`log`, `warn`, `block`, …), and `allow` when the label is above `INTERNAL`. Dropped: `Excluded`, and `allow` with label `""`, `PUBLIC` or `INTERNAL`. The comment at `agent.go:805-807` gives the reason: "an idle laptop still ships tens of thousands of events a day", against the 100 MB/day uplink target (`docs/ARCHITECTURE.md:274`). |
| Counters | `agent.go:178-179`, `:800-802` | `verdicts` and `inspects` are incremented for every evaluated observation but **never read or sent**: they are not on the heartbeat (`protocol/event.go` `Health`). Today the fleet cannot say how many observations each device makes. Only `eval_errors`, drops and spool depth are reported. |
| Spool | `internal/agent/spool/spool.go:39` (500 MB), `:46-58`, `:63-75` `PriorityOf` | When full, evicts Low (allowed, nothing found) first, then Normal, then High; Critical (block, quarantine) is never evicted. Losses are reported as `events_dropped` and `drops`. |
| Upload | `docs/AGENT_PROTOCOL.md:148` | Batches of 30 s, 100 events or 1 MB. The server caps batches at 200 (`ingest/service.go:41`). **No compression on the wire** (no gzip in `internal/agent/client`). |
| Ingest | `ingest/service.go:395` `Ingest`, `:656` `validate`; tenant cap 250,000 events/min (`:84-85`) | Validates, scores risk, decides `CreateIncident` (`:128` `incidentWorthy`, `incident_rule.go:115`). |
| Lake | `internal/server/lake/format.go:1-30`; flags `cmd/dssone-server/main.go:542-548`; `ingest/service.go:536-548`, `:643-646` | **Off by default** (`-lake-enabled`). `mirror` copies every event; `tiered` sends events that open no incident *only* to the lake, durably, before the acknowledgement. Never stores evidence bytes. Retention `lake_days` defaults to 365 (`store/retention.go:53`). |
| Postgres events | `migrations/0076_events_partitioning.sql`, `0090_events_past_partitions.sql` | Monthly partitions under FORCE RLS; late events accepted up to 400 days. |
| Retention | `internal/server/retention/retention.go:87-95`; checks in `migrations/0017_retention.sql` | Events 400 d (floor 30), evidence 90 d, incidents 7 y, lake 365 d. |
| False positives | agent: `internal/agent/falsepositives.go:26` (not spooled, retried then dropped); server: `internal/server/agentapi/falsepositives.go:18-27` (30 per device per hour), `:39` | A user's "Report as false positive" is keyed to an `event_id`. Analysts tune using `internal/server/triage/tuning.go:28`. **No false-negative concept exists anywhere** in the server or the console. |
| Policy replay | `internal/server/simulate/simulate.go:1-8` | Replays stored event metadata through the real `policy.Evaluate`. This is the piece that lets "why did rule X not match" be answered on the server (§3). |
| Console | `web/console/src/pages/Events.tsx` (2,731 lines); filters at `:144-169` | Filters on channel, outcome (verdict), path search and a time window; grouping by correlation; detail sections "Why", "Details" and "Actions" (`:1440`, `:1467`, `:1662`). |

**What a person cannot answer today:** "Show me every file that went to USB from this laptop
last Tuesday". Only the ones with a non-allow verdict or a label above INTERNAL are in the log.
"Which detectors ran on this upload and what did they score?" Only hits are sent
(`protocol.MatchSummary`). "Why did the payment-card rule not fire?" Nothing records it.

## 2. Real volumes

### 2.1 What was measured, and how

| Source | Method | Result |
| --- | --- | --- |
| Live Linux test device `01a25e52-…5fbc` (agent 0.2.23, monitor mode, 8 QA policies enabled) | Console API `GET /api/v1/events?device_id=…`, read-only, paged | **13 events** in about 21 h (2026-12-10 14:57 to 12-11 11:45 UTC): clipboard `log` ×9, ai_prompt `log` ×4 (3 RESTRICTED, one of which opened an incident). All 13 are QA-rule hits. |
| Same device, file channel | Re-ran the collector's own rule offline: files under ~/Desktop, ~/Documents, ~/Downloads with mtime in the last 14 days, same noise exclusions (`find`, stat only) | 0 changes on 12 of 14 days, **one burst of 496 files on 2026-12-09** (a bulk copy), 1 on 12-10. Downloads is empty. This developer works outside the watched folders (in /mnt/storage). |
| Same device, screenshots | mtime count in ~/Pictures/Screenshots | 69 in 14 days: **about 5 a day** (range 1-12). |
| Agent's own observation counters | — | **Not measurable**: `verdicts` and `inspects` are never sent (§1). The journal has no per-observation lines. The data directory is root-only, and the agent was not touched. |
| Server database | ssh to the production host | **Not done**: the session's permission policy refused production reads over ssh. The console API was used instead. |
| Pilot sandbox (`pilot/results/2026-11-24-local-sandbox`) | `pilot/report` against Postgres 16 | **882 B per stored event**, all tables and indexes, including the incident and audit rows events cause (at 3,600 events/h/agent). At 60 events/h the figure was 2,560 B, which the report itself calls noisy. |

### 2.2 Per channel per device per day (what the design is sized on)

The live device is a QA developer box and is **not representative**: its owner's work is outside
the watched folders. Without fleet counters, the table below is an **estimate**, anchored where
possible to measured figures. Phase 0 (§7) replaces it with real numbers.

| Channel | Measured on live device | Estimate, typical office user | Heavy user / bad case | Basis |
| --- | --- | --- | --- | --- |
| file (Desktop/Documents/Downloads) | 0/day, bursts of ~500 | 300-800 | 5,000-50,000 | Burst measured; Windows watcher is event-driven (`filewatch_windows.go`), not a 2 s poll; code comment "tens of thousands" (`agent.go:806`) |
| clipboard | 9 logged/day (QA rule); every change is observed (`sessionclip.go:68-75`) | 50-150 | 500 | Estimate |
| browser_upload / email / ai_prompt | 4 ai_prompt/day | 10-40 | 200 | Estimate |
| cloud_sync | n/a (none on device) | 50-300 | 5,000 | Estimate |
| usb / network_share | 0 | 0-50 | 2,000 (folder copy) | Estimate |
| print | 0 | 2-5 | 50 | Estimate |
| screenshot | **~5/day** | 5 | 50 | Measured |
| bluetooth / messaging / rdp / file_transfer | 0 | 0-20 | 200 | Estimate |
| **Total** | **~20-30/day, one 500 burst** | **~1,000/day** (sizing figure) | **~10,000/day** | |

`pilot/loadsim` already rehearses 60 and 3,600 events/h/agent. The higher rate
(86,400/day) is a useful stress ceiling.

### 2.3 Size on the wire and at rest (measured)

Synthetic records modelled on the live device's real events. Scripts are in the session's
scratch area. Postgres size was measured in a throwaway `postgres:16-alpine` container with
200,000 rows, then removed.

| Form | Bytes per record | Notes |
| --- | --- | --- |
| Today's `protocol.Event`, benign allow, JSON on the wire | **853 B** | Uncompressed; no gzip on the uplink today |
| Same as console API JSON (live device, 13 real events) | 807 B | `GET /api/v1/events` |
| Proposed activity record, JSON | **1,233 B** | Envelope plus inspection summary, detector hits, near-misses, deciding rule |
| Activity record, gzip NDJSON (the lake's format), mixed devices | **148 B** | 8.3× |
| Activity record, gzip NDJSON, one device per object | **124 B** | 9.9× (the lake partitions by tenant and hour, so this is realistic) |
| Activity record in Postgres, 5 indexes | **915 B** (463 heap + 452 index) | Indexes: PK (tenant, time, id), device+time, user+time, tenant+sha256, channel+time |
| Activity record in Postgres, **lean, device-first** schema (§6.4), daily partitions | **504 B** (285 heap + 219 index) | 2,000,000 rows, 1,000 devices, 14 daily partitions; PK (tenant, device, time, id), BRIN on time, partial index on flagged rows, partial GIN on detector hits, (tenant, sha256) |
| Today's event in Postgres, all side tables | 882 B | Pilot sandbox |
| Columnar (ClickHouse MergeTree / Parquet with zstd) | **~80 B (estimate)** | Not measured: no ClickHouse or pyarrow on this machine. Assumes 15× on this shape |

**Uplink check.** 1,000 records/day × 1,233 B = 1.2 MB/day uncompressed, or about 0.15 MB
gzipped. The heavy case of 10,000/day is 12 MB uncompressed (1.5 MB gzipped). Both fit inside
the 100 MB/day target, *if the activity stream is gzipped and kept separate from events*. The
86,400/day stress case is 106 MB/day uncompressed, which breaks the budget without gzip and
fits at about 13 MB with it.

## 3. Design: three layers

```
 every observation that reached Evaluate (not Excluded)
        │
        ▼
 (a) ACTIVITY  ── metadata only: laptop 1 y; S3 archive 1 y + ClickHouse 365 d ───────┐
        │ detector hit OR rule matched OR non-allow verdict OR label > INTERNAL        │
        ▼                                                                             │
 (b) EVENT     ── today's events row + activity_id, Postgres, 400 d ◀── link ─────────┘
        │ incident rule / create_incident
        ▼
 (c) INCIDENT  ── today's incidents, grouped by correlation and rule, 7 y
```

### (a) The activity record

One per `decision.Result` that is not `Excluded`, built in `Agent.handle` *before*
`worthReporting` (`agent.go:816`), so nothing evaluated escapes it. Proposed
`protocol.Activity`:

| Field group | Contents | Never |
| --- | --- | --- |
| Envelope | `activity_id` (UUIDv7), device_id, occurred_at, channel, operation, correlation_id, source_component, agent and bundle version, mode | |
| Actor | user, process image path (`Actor.User`, `Actor.Process`) | SID unless the tenant opts in |
| Object | path (subject to pseudonymisation, §5), size, sha256, true_type, disguised | content, fuzzy hash in the free tier |
| Destination | kind, domain, vid/pid/serial, volume, account (personal or corporate) | recipient addresses (already the rule for email, `collector.go:45-49`) |
| Inspection | inspected (bool), `skipped_reason` (extension, size, type, budget, error), bytes_scanned, ms, `detector_set` (pack and custom versions) | |
| Detectors | **hits**: `{id, count, confidence}`; **near-misses**: `{id, confidence, threshold}` where `0 < confidence < threshold` (capped at 8) | matched values, offsets, snippets |
| Decision | verdict, applied, deciding `policy_id` and version, all matching policy ids (strictest-wins keeps only one today) | |
| Link | `event_id` when the same observation also produced an event | |

Misses are recorded by **reference, not enumeration**: `detector_set` plus `inspected=true`
means "every detector in that set ran, and anything not listed as a hit or near-miss scored
zero". This holds the record near 1.2 KB instead of listing 36+ detectors.

**"Why did rule X not match"** is *not* shipped per record. The record carries every input
`policy.Evaluate` uses that does not depend on content (channel, destination, labels, detector
results, true type, actor, context) plus `bundle_version`. The server rebuilds the `Input` and
replays it through the real evaluator, as `internal/server/simulate` already does, with a
per-rule breakdown (`simulate/breakdown_test.go` suggests this exists in part). The answer is
always computed by the same code as on the endpoint, and costs nothing until someone asks.

Agent side:
- A local activity store, separate from the event spool: one gzip NDJSON file per day,
  encrypted with the device key, kept 365 days (tenant setting) under a 1 GB cap. The upload
  reads from it with a cursor, so an offline week simply uploads later, and activity can
  never push an event out of the 500 MB spool.
- A day is deleted locally only after its **daily receipt** (day, record count, SHA-256,
  previous day's hash) has been acknowledged by the server, and only when it is older than
  the retention or the cap forces it. Deletion for the cap is reported on the heartbeat.
- Its own endpoint, `POST /api/agent/v1/activity`, with gzip, larger batches (1,000 records or
  1 MB compressed, every 5 min) and a server-side `Retry-After`. Not the events endpoint:
  activity must not compete with events for the 250k/min tenant cap (`ingest/service.go:85`)
  or for the batch size limit.
- Send the `verdicts` and `inspects` counters, plus a per-channel count, on the heartbeat
  (Phase 0). This costs nothing, and it is what turns §2.2 from an estimate into a
  measurement.

### (b) Events

Unchanged rows and rules, plus one nullable `activity_id`. The `worthReporting` gate keeps
deciding what becomes an event. It should be widened by one condition: **any detector hit,
even under an allow verdict with label INTERNAL** (for example a single `in_mobile` match).
That case is invisible today unless a QA `log` rule catches it, as on the live device.

### (c) Incidents

Unchanged: `incidentWorthy` and the policy's `create_incident` (`ingest/service.go:128`,
`incident_rule.go:115`), grouped by correlation id.

### Auditing a false negative

> "Priya says `customers_q3.xlsx` went to her personal Drive on 3 Dec and nothing fired."

1. Activity search: user `priya.k`, channel `browser_upload`, destination account `personal`,
   3 Dec. Or search by `sha256` if the file is in hand. One record.
2. The record shows `inspected=false, skipped_reason=size>limit`: **a coverage gap**, not a
   detector miss. Or it shows `inspected=true`, `detector_set=builtin@36`, no hits, and a
   near-miss `in_pan 0.41 < 0.60`: **a detector false negative**, with the score that would
   have fixed it.
3. "Why didn't 'Payment cards leaving the device' match?" The server replays the record
   against bundle version 8 and returns per rule `channel ✓, destination ✓, detector
   credit_card ✗ (no hit)`.
4. The analyst marks the record **False negative** (new disposition on activity, kept with the
   record and counted in triage tuning beside false positives). It can be promoted to an event
   and an incident by hand, with `provenance=admin_entered` (`protocol/event.go:26-30`).

### Auditing a false positive

Today's flow, unchanged: an event, the user's or analyst's FP report, and tuning. Added: the
event links to its activity record. The analyst sees *which* detectors and confidences fired,
the near-misses beside them, and every matching policy (not only the strictest). From there,
"Simulate this rule change over the last 30 days of activity", not just over the past events,
which is the same subset the miscalibrated rule produced.

## 4. Storage and cost

### 4.1 The chosen layout: laptop, ClickHouse, Contabo S3, Postgres

```
 agent ── every activity record ──▶ local store, 1 year (gzip NDJSON per day, encrypted)
   │                                     │ daily receipt: day, count, hash, previous hash
   │ gzip batches (all channels)         ▼
   ▼                                  Postgres: receipts
 dssone-ingest ──▶ (1) Contabo S3 archive, durable, then ACK  ── system of record, 1 year
               └─▶ (2) ClickHouse insert (async, batched)     ── search index, 365 days
               └─▶ (3) events, as today ─▶ Postgres events / incidents / evidence
 console ──▶ activity API ──▶ Dragonfly (first-page cache, counters) ──miss──▶ ClickHouse
                                                                └─ on-prem: Postgres 18, 14 d
```

| Store | Holds | Kept for | Role | If it is lost |
| --- | --- | --- | --- | --- |
| **Laptop** (`/var/lib/dssone`, `%ProgramData%`) | Every activity record, gzip NDJSON per day, encrypted with the device key | 365 days (tenant setting 30/90/365), size cap 1 GB, oldest first | Offline buffer; detail when the server is behind; investigation of a device that was offline | That device's local copy only; the cloud copy stands |
| **Contabo S3** (existing account; `-objectstore-backend s3`, `-objectstore-s3-endpoint`, path-style, `cmd/dssone-server/main.go:527-541`) | Activity archive (one object per device per day), signed daily manifests, ClickHouse backups; the bucket already used for reports and the log lake | 365 days for activity (`lake_days`-style setting); backups by policy | **System of record** for activity | Restore from backup or a second copy (§4.6) |
| **ClickHouse** (own Temps project) | The same activity records, columnar, sorted by tenant, device and time | 365 days (`TTL`) | Search index: Events "All activity", device timelines, fleet-wide filters, sha256 lookups | Rebuild from S3; search unavailable meanwhile |
| **Postgres** (`dlp` on `postgres-main`) | Events, incidents, **evidence** (`events.evidence`, cleared at `evidence_days`, `retention/retention.go:18`), dispositions, daily receipts | Events 400 d, **evidence 365 d** (from 90), incidents 7 y | Cases and the record of what fired | Existing HA and point-in-time recovery |
| **Dragonfly** (`dragonfly-cache`) | Cached first pages, counters, rate limits, the folding window | Seconds to minutes | Speed only | Nothing lost; reads go to ClickHouse |

"All evidence for a year" means two things:
- **The masked match evidence** that exists today. Set `evidence_days` to 365; it is allowed
  because it must not exceed `event_days` (400, `0017_retention.sql`).
- **The activity records themselves**, as the audit trail.

The product still never stores file content, clipboard or prompt text, or raw matched
values (§5).

### 4.2 Size and cost for one year (all activity uploaded)

Bytes per record (raw data, before replicas and backups):

| Store | Bytes per record | Basis |
| --- | --- | --- |
| Laptop and S3 (gzip NDJSON, one device per object) | 124 B | Measured |
| ClickHouse (ZSTD columns plus skip indexes) | about 80 B | **Estimated**: no ClickHouse image on this machine, and pulling one needs the user's OK |
| Postgres 18 on-prem fallback, 14 days | 415 B | Measured on Postgres 18.7 |

| Devices | Records/day | Each laptop, 1 year | ClickHouse, 1 year | Contabo S3 archive, 1 year | + one full ClickHouse backup in S3 | Postgres 18 fallback, 14 days (on-prem) |
| --- | --- | --- | --- | --- | --- | --- |
| 100 | 0.1 M | ~45 MB | ~2.9 GB | ~4.5 GB | ~2.9 GB | 0.6 GB |
| **1,000** | **1 M** | **~45 MB** | **~29 GB** | **~45 GB** | **~29 GB** | **5.8 GB** |
| 10,000 | 10 M | ~45 MB | ~292 GB | ~453 GB | ~292 GB | 58 GB |
| 1,000 heavy (10,000/device/day) | 10 M | ~450 MB | ~292 GB | ~453 GB | ~292 GB | 58 GB |

At 1,000 devices, the Contabo bucket grows by about 75 GB a year: the archive plus one full
ClickHouse backup. Incremental backups add little on top. Contabo sells object storage in
fixed blocks at a flat monthly price; check the current price for the account's region.
Storage is not the cost driver at this size. **The ClickHouse server is.** An estimate for
1,000 devices: one node with 4 vCPU, 16 GB RAM and 100 GB of disk carries 1 M rows/day of
ingest and the console's queries with a wide margin. A second replica (ReplicatedMergeTree
with ClickHouse Keeper) is needed only for search availability, not for durability, because
S3 holds the record.

**Uplink with all channels.** At about 1,000 records/day, 1.2 MB a day uncompressed or about
0.15 MB gzipped per device. Heavy users (10,000/day) are about 1.5 MB gzipped. Both are far
inside the 100 MB/day target.

### 4.3 Store options for the searchable tier

| | **ClickHouse, own Temps project (chosen for SaaS)** | Postgres 18 activity table (on-prem fallback) | Temps' internal ClickHouse | Dragonfly |
| --- | --- | --- | --- | --- |
| Use it? | **Yes** | Yes, when ClickHouse is not deployed | **Never**: it belongs to the platform, has no tenant isolation, and comes with no backup or credential contract | Cache only (§4.5) |
| Window it can hold | 365 days at 1,000-10,000 devices (29-292 GB) | 14 days (5.8 GB at 1,000 devices); a year would be about 150 GB with WAL on the shared cluster | — | Minutes |
| Device timeline | Sorted by `(tenant_id, device_id, occurred_at)`, so a range read (estimate: tens of ms) | **1.2 ms** warm, 21 ms cold (measured, Postgres 18) | — | First page from memory |
| Fleet-wide filtered list | Columnar scan of one day or week (estimate: tens to hundreds of ms over 10⁸ rows) | 20 ms (channel, 24 h), 62 ms (detector hit, 7 d), 147 ms (near-miss, 7 d), measured at 2 M rows | — | — |
| Load on the console's database | None | 1.2 KB of WAL per row, ×3 nodes (§4.4) | — | — |
| Tenant isolation | `tenant_id` first in the sort key; the storage interface adds it to every query; a row policy as a second check (to verify); separate insert-only and read-only users | FORCE RLS, existing patterns | None | Keys prefixed by tenant |
| Backups | `BACKUP … TO S3(...)` into Contabo S3; plus rebuild from the archive | Existing cluster backups | — | Not needed |
| New operational burden | A new database to run (upgrades, Keeper if replicated, monitoring) | None | — | Exists |

**The main session's view, checked against the numbers:**

| Their view | Verdict | Why |
| --- | --- | --- |
| SaaS uses a dedicated ClickHouse | **Confirmed**, and for **365 days** rather than 30-90 | A year of all activity at 1,000 devices is about 29 GB in ClickHouse (estimate). Postgres 18 would need about 150 GB, plus about 1.2 GB/day of WAL on the cluster the console uses. |
| On-prem uses Postgres for 14 days | **Confirmed** | 14 days is 5.8 GB and about 1.2 GB/day of WAL at 1,000 devices. With the Contabo-style archive (MinIO on-prem) holding the year, and device timelines past 14 days read one day at a time from the archive. |
| Both behind one storage interface | **Confirmed** | `ActivityStore` with `Append`, `DeviceTimeline`, `Search`, `Count`; two implementations. |
| Lake as the cold tier | **Challenged** | With all activity required for a year, the S3 archive is not a cold tier behind the searchable store. **It is the system of record, written first**, with ClickHouse as a rebuildable index over it. The existing tiered-lake code path already writes durably before acknowledging (`ingest/service.go:536-548`, `:643-646`). |

### 4.4 Postgres's role, and the shared cluster (measured on Postgres 18)

With ClickHouse in SaaS, **activity does not go into `postgres-main`**. Postgres keeps:
events, incidents, evidence, dispositions, and daily receipts (one row per device per day:
365 K rows/year at 1,000 devices, negligible).

The on-prem fallback puts a 14-day `activity` table in Postgres. These are its measured
figures:

- **Setup:** `postgres:18-alpine`, PostgreSQL 18.7, `io_method=worker` (the default),
  scratch container.
- **Data:** 2,000,000 rows, 1,000 devices, 14 daily partitions, with the index set in §6.4.

| Measure | Postgres 18.7 | Postgres 16 (earlier) |
| --- | --- | --- |
| On disk per row | **415 B** | 504 B (a slightly different index set) |
| WAL per row at 3,500 rows per checkpoint (1,000 devices, 5-minute checkpoints) | **1,231 B**, 419 full-page images per checkpoint | 1,410 B |
| Same, `wal_compression=lz4` | **972 B** | 976 B |
| Same, plus a `(tenant, sha256)` index | not re-run | 2,854 B (so no hash index in the Postgres tier) |
| Device timeline, newest 100 of 7 days | **1.2 ms** warm; 21 ms first query after restart | 1.8 ms |
| Fleet, channel = usb, 24 h | **20 ms** | 33 ms |
| Fleet, detector hit, 7 days | **62 ms** | 57 ms |
| Fleet, near-miss, 7 days (1 row in 7 matches) | **147 ms** | not measured |
| Expire one day (detach and drop partition) | **~25 ms** | not measured |

**What matters in Postgres 18 for this design:**
- **Asynchronous I/O** (`io_method=worker`, or `io_uring` where the kernel allows) speeds
  up the sequential and bitmap scans behind the fleet lists, and the archive compaction's
  read of a whole day's partition.
- **Dropping partitions** is metadata-only and takes milliseconds whatever the I/O mode; it
  is the retention path, never `DELETE`.
- **B-tree skip scan** lets the device-first key serve some "tenant plus time" queries
  without a second index.
- **`uuidv7()`** matches the agent's UUIDv7 ids.
- **Virtual generated columns** cannot be indexed, so the filter arrays stay stored.

Shared-cluster limits for the on-prem fallback, worked out on Postgres 16 and holding on 18
within about 15%:
- acceptable up to about 3 M activity rows a day;
- only with WAL compression, 15-minute or longer checkpoints and asynchronous replication
  between about 3 and 10 M;
- a separate cluster above that.

At 1,000 devices × 1,000/day: 1.2 GB of WAL a day (0.97 GB with lz4), 2.5 GB a day sent to
two replicas, and about 8 GB of WAL archive for a 7-day recovery window.

### 4.5 Dragonfly (`dragonfly-cache`): where it helps, where it must not be used

| Use | Fit | Detail |
| --- | --- | --- |
| Newest page of a device timeline; first page of Events "All activity" per tenant and filter set | **Good** | Key `act:{tenant}:{device}:p1`, TTL 30-60 s, invalidated when that device's batch is inserted. Saves ClickHouse round trips for the most common view. |
| Per-device, per-channel counters (Phase 0 and the device page's "observed / uploaded / dropped today") | **Good** | `HINCRBY` per heartbeat; the daily total is written to Postgres with the receipt. |
| Folding repeated benign activity before insert | **Only as a hint** | The agent folds, because it sees everything first. A server-side fold window in Dragonfly would lose records on a cache restart, unless the raw batch has already gone to S3. So: fold on the agent; never let Dragonfly hold the only copy. |
| Ingest rate limiting (per tenant, per device) | **Good** | A sliding window per key. Today's limits use a store-backed fixed window (`agentapi/falsepositives.go:65`); Dragonfly is faster and the limits can be lost harmlessly. |
| **System of record for activity** | **No** | It keeps data in memory. A year at 1,000 devices is about 365 M records: roughly 400 GB as JSON, or even about 30 GB compressed, all of it in RAM, compared with object storage at a small fraction of the price. Snapshots taken from time to time lose whatever arrived since the last one. And it has no tenant isolation beyond key prefixes. |

**When Dragonfly is down:** every read falls through to ClickHouse (or Postgres on-prem).
Counters reset and are rebuilt from the next heartbeats, and the daily totals in Postgres
are unaffected. Rate limits fail open to the existing store-backed limits. Nothing is lost,
and nothing waits on it: every call has a 50 ms timeout and a circuit breaker
(`internal/server/breaker` exists).

### 4.6 Contabo S3: what to check before relying on it as the audit record

- **Configuration:** endpoint, region, bucket, path-style addressing. These are already
  supported by the server's S3 client (`internal/objstore/s3.go:34-74`); nothing new to
  build.
- **Immutability:** confirm whether Contabo's object storage offers S3 Object Lock (WORM)
  or versioning. If it does, turn it on for the activity prefix, with a 365-day retention.
  If not, tamper evidence rests on:
  - the signed daily manifests (keys plus SHA-256s, signed with the existing KMS, their
    digests also in the Postgres audit log);
  - the agents' daily receipts;
  - an optional second copy.
- **Data residency:** check which Contabo region the bucket lives in against customers'
  contracts and DPDP or GDPR obligations. The server already supports pinning a tenant to a
  region (`internal/objstore/residency.go`).
- **Durability and a second copy:** an audit record held by one provider in one region is a
  single point of loss. Consider a nightly copy of the manifests, at least, to a second
  bucket or region.
- **Credentials:** a bucket-scoped key for the ingest and archive writer; a separate
  read-only key for the console's archive reads and ClickHouse restores; neither shared with
  Temps.

### 4.7 Ways to shrink it (optional now)

Under the "all activity for a year" decision these are no longer defaults. They stay useful
as tenant options and as protection against runaway devices.

| Option | Saving (est.) | Now |
| --- | --- | --- |
| Fold repeated benign activity on the agent (same device, channel, process, destination, label; no hits; 10-minute window), keeping count, first and last time, and sample hashes | 50-90% on noisy channels (sync, file) | **On by default**: the count and samples keep it auditable, and the full detail stays in the laptop's year |
| Data-leaving channels only, uploaded | 50-80% | Tenant option, off by default |
| Full-capture switch per device or group, with an expiry | — | Keep it (forces folding off for an investigation) |
| Shorter search window (ClickHouse 90 d), archive still 365 d | 75% of ClickHouse | Tenant option |


## 5. Privacy and security

- **Never stored, anywhere in the activity path**: file or clipboard content, AI prompt or
  response text (the `Transcript` field must not exist on `Activity`), matched values,
  offsets, snippets, redacted evidence (the lake already excludes evidence:
  `lake/format.go` "What a lake record contains"), email recipient addresses, window titles,
  and URLs beyond the domain.
- **PII minimisation**:
  - Store the user name as the console's people view already allows: the pseudonym setting
    applied to `GET /api/v1/lake/events` (`api/lake.go:116-119`).
  - Paths: keep the file name and its parent folder, and replace the home prefix with `~`
    (`/home/priya/…` → `~/Documents/…`), because the user name already sits in the actor
    field.
  - Optional per-tenant "hash file names" mode: HMAC with a tenant key, still exact-matchable
    with search by name.
  - Honour monitoring exclusions (PRD 38, `loop.go:371-381`) exactly as today: excluded means
    not observed, so no activity record either.
- **Tenant isolation**: lake objects are already keyed per tenant and served through a
  tenant-scoped API (`lake/format.go`, "Isolation"). Every new server path takes `tenant_id`
  from the device certificate (as `agentapi/falsepositives.go:40` does), never from the body.
  The hot `activity` table and its daily partitions are under FORCE RLS like every other
  table (`0002_rls.sql`). Each partition is created by a helper that applies the RLS steps,
  as `events_create_month_partition` does (`0090_events_past_partitions.sql`), so a new
  partition can never be readable across tenants.
- **Access**: a separate permission, `may_view_activity`, as `may_view_evidence` exists for
  evidence. Every activity search and export is written to the audit log with its query.
  Works councils and DPDP/GDPR reviewers will ask about bulk browsing of everyone's activity
  more than about anything else in this design.
- **Tamper evidence**:
  - On the agent: each activity batch carries a hash chain (`prev_batch_hash`, sequence
    number) and the device's mTLS signature binds it to the device. A gap in sequence numbers
    is visible, not silent. That is cheaper than a per-record hash, which costs about 35 B
    gzipped per record because hashes do not compress.
  - On the server: lake objects are written once (object lock or versioning where the store
    supports it), and a daily per-tenant manifest (object keys and SHA-256s) is signed with
    the existing KMS and recorded in the audit log.
  - Drops are honest: activity evicted from the spool is counted and reported like
    `events_dropped`, so "nothing in the log" and "the log lost it" are told apart.

## 6. Console: activity in Events and on every device

The product owner's requirement: the activity log is **visible in the console's Events UI, and
per device** (the device page's Events tab), not only in a separate store or an export. This
section is what drives the hot/cold layout in §4.

### 6.1 Events page: "All activity" beside "Flagged"

`web/console/src/pages/Events.tsx` today lists events only. Its filters live in the address
(`:144-169`: channel, outcome, path search, window) and it groups by correlation.

- **Scope switch** at the top of the page: **Flagged** | **All activity**.
  - It is an address parameter (`scope=flagged|all`), like the existing filters, so a link
    or a reload opens the same view.
  - Flagged is the default and is today's page, unchanged: events in Postgres, 400 days.
  - All activity reads the hot `activity` table. Every row is one observation. Rows that are
    also events carry a **Flagged** badge with the verdict ("Flagged · Block").
  - The column set is the same in both scopes, so switching keeps the reader's place.
- **Filters**, shared by both scopes:

  | Filter | All activity | Flagged | Served by (§6.4) |
  | --- | --- | --- | --- |
  | Time range | Up to the hot window (14 d default); the picker greys out older days and says why | Up to event retention | Daily partition pruning + BRIN on `occurred_at` |
  | Device (one or several; also a device group) | Yes | Yes (exists as `device_id` on the API) | PK `(tenant, device, time)` |
  | User | Yes, resolved to the user's devices (the console already knows which devices a user signs in to) | Yes | PK, one range per device (no per-user index: §4.4) |
  | Channel (multi) | Yes | Yes (exists) | Within the partition; an index is added if Phase 0 volumes need it |
  | Verdict / outcome (multi) | Yes, including `allow` | Yes (exists) | Within the partition |
  | Detector: **hit** / **near-miss** / **not inspected** | Yes | Hit only | Partial GIN on `detector_hits`, partial GIN on `near_miss_ids` |
  | Rule (policy): **matched** / **deciding** | Yes | Deciding (exists as `policy_id`) | Partial GIN on `policy_ids` |
  | Destination kind / domain / account (personal or corporate) | Yes | Yes | Within the partition |
  | File hash (sha256; or drop a file, hashed in the browser, never uploaded) | With a device or user filter (PK range plus filter); fleet-wide as an export job over hot and cold | Yes | No hot index: a random-key index costs about 1.4 KB of WAL per row on a shared cluster (§4.4) |
  | Disposition: false positive / false negative / unreviewed | Yes | Yes | `activity_dispositions` (§6.3) |

  "All activity" with no device or user filter is limited to a **24-hour window by default**
  (selectable up to the full 14 days). This is a UI default, not a database necessity: the
  fleet queries measured 33-57 ms over 14 days at 2M rows. It keeps the first screen fast
  when the hot table is 10× larger.
- **Row detail drawer**, for an activity row:
  - **What happened**: actor, process, object, destination, size, hash, true type.
  - **Inspection**: inspected or skipped and why, the detector set and version, bytes
    scanned, time taken.
  - **Detectors**: hits with count and confidence; near-misses with confidence against
    threshold.
  - **Rules**: every matching policy and the deciding one. *Explain non-matches* runs the
    server-side replay (§3) against the recorded bundle version, per rule, showing which
    condition failed.
  - **Links** (§6.3) and **Actions**: mark false positive / false negative, promote to
    incident, simulate a rule change over this activity.
- **Grouping by correlation** works as today. A 40-file USB copy is one expandable line in
  either scope. In "All activity" the line shows "40 files, 2 flagged".

### 6.2 Device page: the device's full activity timeline

The device page (`/app/devices/{id}`) already has an **Events** tab
(`web/console/src/pages/DeviceDetail.tsx:352-356`, `?tab=events`). Today it reads at most the
newest 500 events from the last 7 days (`EVENT_DAYS`, `EVENT_LIMIT`, `:141-144`). It becomes
the same list component as §6.1, fixed to `device_id`, defaulting to **All activity**, newest
first, with the same filters except device, and keyset-paged instead of capped at 500. The
Events KPI on the Overview tab keeps counting flagged events. Reading the tab in bands, newest
first:

| Band | Where the rows come from | How it loads | What the console says |
| --- | --- | --- | --- |
| Not yet uploaded (the device is offline or catching up) | The laptop's local store | Uploads by itself when the device reconnects; **"Pull now"** sends a signed command (the existing command channel) to upload that range first | "This device has been offline since 11:02. Activity after that is **on the device** and will appear when it reconnects (last receipt: 10 Dec, 1,214 records)." |
| Last 365 days, uploaded | ClickHouse (SaaS) | Instant, paged by keyset cursor `(occurred_at, id)`; first page from Dragonfly when cached | Nothing extra |
| On-prem without ClickHouse: older than 14 days | Contabo S3 / MinIO archive, one object per device per day | One day at a time as the reader scrolls, or "Load day…" from a date picker | "Older activity (from the archive). Loading 3 Dec…" |
| Folded detail (benign repeats shown as "38 similar, 10:02–10:11") | The laptop's local store | "Show each" pulls that day's detail from the device | "The individual records are kept on the device for a year. Pull them to see each one." |
| A day whose receipt does not match the archive, or a gap in receipts | Postgres receipts versus the S3 manifest | — | "Activity for 4 Dec is incomplete: the device reported 1,214 records, the archive holds 0. **Pull from device**" (audited) |
| Older than 365 days | Nowhere | — | "Activity older than one year is not kept (Settings → Retention). Flagged events are kept for 400 days: **show flagged events only**." |

Rules for that wording: the console never shows an empty list where data might exist. Each
band boundary is a visible divider saying which store the rows below it come from and why
the next part is slower or absent.

Also on the device page, both audited:
- **Full capture** toggle with an expiry (§4.7).
- **Activity health** line, from the Phase 0 heartbeat counters: "observed 1,214 today ·
  reported 1,214 · 0 dropped · buffer 38 MB". This is how an analyst tells "nothing
  happened" from "the device didn't report".

**Incidents** get a **Surrounding activity** panel: the same device ±30 minutes, all
activity, in the same component. It is served by the same device-first index.

### 6.3 Linking rows, and marking false positives and false negatives

- **Activity to event.** Every activity record carries `event_id` when the same
  observation also produced an event. The agent generates both ids in `handle`, so the link
  does not depend on which one arrives first.
- **Event to incident.** Unchanged: `events.incident_id`.
- **Activity to incident.** Read through the event. A page of 100 activity rows joins to
  `events` on `(tenant_id, event_id)`, both in Postgres. The incident is not copied onto
  activity rows, so a merged or reassigned incident is always shown correctly.
- **Event to activity.** The event detail gets "View activity", which opens the device
  timeline at that moment, with the row highlighted and ±30 minutes around it.
- **Mark false positive** on a flagged row. This is today's triage disposition on the event
  (`triage/tuning.go`), so tuning counts are unchanged. On an activity row with no event it
  is not offered: nothing fired, so nothing was falsely positive.
- **Mark false negative** on an unflagged row (or a flagged one whose verdict was too weak):
  - Analysts choose the detector or rule that *should* have fired, with a free-text note.
  - It is stored in a new Postgres table, `activity_dispositions` (tenant, activity_id,
    device_id, occurred_at, kind, detector or policy, note, by, at), under FORCE RLS.
  - The row keeps a **snapshot** of the activity's metadata (the same fields, no content),
    so the disposition outlives the 14- and 90-day activity windows and keeps the events'
    400-day retention.
  - It feeds triage tuning ("false negatives per detector or policy") and optionally the
    accuracy corpus (open question in §8).
- **Promote to incident** from any activity row creates an event with
  `provenance=admin_entered` (`protocol/event.go:26-30`) and opens an incident, linked both
  ways. It is audited.
- All of these actions need `may_view_activity`. Marking and promoting additionally need
  the analyst role that can triage events today.

### 6.4 Query patterns, indexes, and what they mean for the store

The query shapes, in order of importance:

1. **Device timeline** (device page, incident panel, "View activity"). Tenant + device +
   time range, newest first, keyset-paged. *Must stay fast at 1,000+ devices.*
2. **Fleet list**, filtered (Events page, All activity). Tenant + time range + any of
   channel, verdict, detector hit or near-miss, rule, user, destination.
3. **Lookup by file hash** across the fleet. In ClickHouse: a bloom-filter skip index over a
   year. In the on-prem Postgres tier: from the events table for flagged rows, and an export job
   for the rest; there is no hash index there (§4.4).
4. **Flagged-only lists.** Already served by `events`; activity adds only the badge join.

**ClickHouse (SaaS)**, the searchable tier. Not measured (§4.2):

```sql
CREATE TABLE activity (
  tenant_id UUID, device_id UUID, occurred_at DateTime64(3, 'UTC'), id UUID,
  received_at DateTime64(3, 'UTC'),
  channel LowCardinality(String), operation LowCardinality(String),
  actor_user String, actor_process LowCardinality(String),
  object_path String CODEC(ZSTD(3)), object_size UInt64, object_sha256 FixedString(32),
  true_type LowCardinality(String),
  dest_kind LowCardinality(String), dest_domain LowCardinality(String), dest_account LowCardinality(String),
  label LowCardinality(String), verdict LowCardinality(String),
  inspected Bool, skipped_reason LowCardinality(String),
  detector_hits Array(LowCardinality(String)), near_miss_ids Array(LowCardinality(String)),
  detectors String CODEC(ZSTD(3)),                     -- JSON: counts, confidences, thresholds
  policy_ids Array(UUID), deciding_policy Nullable(UUID), bundle_version UInt64,
  event_id Nullable(UUID), fold_count UInt32 DEFAULT 1,
  INDEX sha  object_sha256 TYPE bloom_filter GRANULARITY 4,
  INDEX hits detector_hits TYPE bloom_filter GRANULARITY 4,
  INDEX nm   near_miss_ids TYPE bloom_filter GRANULARITY 4,
  INDEX pol  policy_ids    TYPE bloom_filter GRANULARITY 4,
  INDEX usr  actor_user    TYPE bloom_filter GRANULARITY 4
) ENGINE = MergeTree                                  -- ReplicatedMergeTree with a second node
PARTITION BY toYYYYMM(occurred_at)
ORDER BY (tenant_id, device_id, occurred_at, id)      -- query 1 is a range read
TTL toDateTime(occurred_at) + INTERVAL 365 DAY DELETE;
```

- **Fleet lists (query 2)** read the tenant's granules for the chosen days and use the skip
  indexes. If they prove slow, add a projection ordered by `(tenant_id, occurred_at)`; it
  roughly doubles storage.
- **Inserts** go through `async_insert=1` (or the ingest service buffering about 10,000 rows
  or 5 seconds). This avoids the small-parts problem of one insert per agent batch.
- **Users:** the ingest user is INSERT-only, the console API user is SELECT-only, neither is
  reachable from outside the Temps project network, and every query passes through the
  `ActivityStore` interface, which always adds the `tenant_id` predicate.

**Postgres 18 (on-prem fallback)**, 14 days, as measured:

```sql
create table activity (
  tenant_id uuid, device_id uuid, occurred_at timestamptz, id uuid,   -- id: agent UUIDv7
  channel text, operation text, actor_user text, actor_process text,
  object_path text, object_size bigint, object_sha256 bytea, true_type text,
  dest_kind text, dest_domain text, dest_account text, label text, verdict text,
  inspected boolean, skipped_reason text,
  detector_hits text[], near_miss_ids text[], detectors jsonb,        -- jsonb: counts, confidences
  policy_ids uuid[], deciding_policy uuid, bundle_version bigint,
  event_id uuid, received_at timestamptz,
  primary key (tenant_id, device_id, occurred_at, id)                 -- query 1
) partition by range (occurred_at);                                   -- daily; drop = retention
create index on activity using brin (occurred_at);                    -- query 2, time pruning
create index on activity (tenant_id, occurred_at desc) where event_id is not null;  -- flagged badge, query 4
create index on activity using gin (detector_hits) where detector_hits is not null; -- query 2, detector hit
create index on activity using gin (near_miss_ids) where near_miss_ids is not null; -- query 2, near-miss
create index on activity using gin (policy_ids)    where policy_ids is not null;    -- query 2, rule
-- Deliberately absent: (tenant_id, object_sha256) and (tenant_id, actor_user, occurred_at).
-- On the shared cluster each costs WAL out of proportion to its use (§4.4).
```

Measured in a scratch `postgres:16-alpine` (2,000,000 rows, 1,000 devices, 14 daily
partitions, 2 GB container; the schema above minus the near-miss and policy GIN indexes, plus
a sha256 index that has since been removed). Production runs PostgreSQL 18.3. These plans use
nothing version-specific, and 18's asynchronous I/O should only help the fleet-list scans.
Re-measure on 18 when CI moves.


| Query | Time | Notes |
| --- | --- | --- |
| Device timeline, newest 100 in 7 days | **1.8 ms** execution, 9.8 ms round trip | Index range scan on the PK, 110 buffers, 8 partitions pruned. Cost depends on the page size, **not on the fleet size**. |
| Fleet, `channel='usb'`, last 24 h, newest 100 | 33 ms | Parallel scan of 1-2 day partitions |
| Fleet, detector hit `in_pan`, last 7 days, newest 100 | 57 ms | Partial GIN + BRIN, ~20k matching rows sorted |
| Size | 504 B/row | 285 heap + 219 index |

The fleet queries scale with rows per day. At the 1,000/device/day sizing figure the hot
table holds about 14 M rows for 1,000 devices (7× the test), so expect roughly 0.2-0.4 s for
the fleet lists (extrapolated, not measured). The device timeline stays at a few milliseconds.

**Cold tier layout change** (the lake today is `tenant/dt/hh/<node>-<uuid>.ndjson.gz`,
`lake/format.go:253`). Activity gets its own prefix, written once per device per day by a
compaction job that reads the day's hot partition before it is dropped:

```
lake/v1/activity/tenant=<uuid>/dt=YYYY-MM-DD/device=<uuid>.ndjson.gz   (~1,000 records, ~124 KB)
```

A device timeline older than 14 days is then one GET per day. The existing per-tenant-hour
event lake is unchanged. Fleet-wide search of the cold tier is **not** offered interactively:
it is an export job (the lake already has `GET /api/v1/lake/export`), and the UI says so.

**Effect on §4.** In SaaS, ClickHouse with `ORDER BY (tenant_id, device_id, occurred_at, id)`
serves all four query shapes for the whole year, and the S3 archive layout above becomes the
system of record that ClickHouse can be rebuilt from. On-prem keeps the Postgres 14-day table,
and reads older days from the archive, one per device per day.

### 6.5 What the existing Events page needs

- An API: `GET /api/v1/activity` with the same filter vocabulary as `GET /api/v1/events`
  plus `detector`, `near_miss`, `policy`, `inspected` and `sha256`. Keyset cursor
  `(occurred_at, id)`, not offset paging. The page's numbered pages (`Events.tsx:879-958`)
  become "newer / older" in the All-activity scope, because exact counts over a 14 M-row
  window are not free. Show "1,000+".
- Also `GET /api/v1/devices/{id}/activity?before=…` (hot then cold, the band boundaries
  returned in the response) and `POST /api/v1/devices/{id}/activity/pull` (ring buffer).
- `filtersFromUrl` and its URL mapping (`Events.tsx:157-189`) gain `scope`, `detector`,
  `near_miss`, `policy`, `inspected`, `sha256`, `disposition`.
- The list renderer gains the Flagged badge and the band dividers. The drawer
  (`:1440-1662`) gains the Inspection, Detectors and Rules sections and the two new actions.
- `Events.parity.test.tsx` extends to the new scope, so the two scopes cannot drift apart.
- **Triage / tuning** (`triage/tuning.go`) counts false negatives next to false positives,
  per detector and per policy.

## 7. Phased plan

| Phase | Scope | Rough effort |
| --- | --- | --- |
| **0. Measure** (first small step) | Put `verdicts` and `inspects` (already counted, `agent.go:178-179`) and a per-channel × {evaluated, reported, benign-not-reported, excluded, skipped} counter on the heartbeat; store the daily totals; show them on the device page. No content, no new storage. Gives the real records/day that every figure here depends on. | **2-3 days** |
| 1. Record and local store (agent) | `protocol.Activity`; built in `handle` before `worthReporting`; the one-year local store (gzip NDJSON per day, encrypted, 1 GB cap, deletes only after an acknowledged receipt); folding; daily receipts; widen `worthReporting` to any detector hit. | 2-3 weeks |
| 2. Upload and S3 archive (server) | `POST /api/agent/v1/activity` (gzip, batched, its own rate limit); durable write to Contabo S3 before the acknowledgement, reusing the lake sink; nightly per-device-day compaction; signed daily manifests; receipts table and receipt-versus-manifest check; `evidence_days` to 365; `activity_days` retention. | 2-3 weeks |
| 3. ClickHouse on Temps | Its own Temps project (`clickhouse/clickhouse-server`, own volume, users, network), schema of §6.4, insert path from ingest (async insert), `BACKUP` to Contabo S3, rebuild-from-archive job, monitoring; the `ActivityStore` interface with ClickHouse and Postgres 18 (on-prem, 14 days) implementations. | 2-3 weeks |
| 4. Console | `GET /api/v1/activity` and the device activity endpoint (with Dragonfly first-page cache); Events scope switch, filters, drawer; the device Events tab as a banded timeline including "on the device" and "incomplete day"; links to events and incidents; "surrounding activity"; false-negative disposition (`activity_dispositions`) and tuning counts; `may_view_activity` and audit. | 3-4 weeks |
| 5. Rule replay and pull | Per-rule pass/fail breakdown via `simulate` against the recorded bundle version (`store/bundle_history.go`); the signed "pull from device" command; the full-capture switch. | 1.5-2 weeks |

**Total: about 13-18 engineer-weeks** (estimate). Phases 1 and 2 can ship before ClickHouse:
records are then archived and complete for audit, and become searchable when Phase 3 lands,
with a backfill from the archive.

## 8. Open questions for the product owner

1. **Who may browse all activity, and must staff be told?** A year of everyone's activity,
   searchable, is employee monitoring under DPDP, GDPR and works-council rules. Should it be a
   separate, off-by-default tenant setting with its own permission (`may_view_activity`), every
   search audited, and a staff-notice template?
2. **Is Contabo S3 acceptable as the audit system of record?** Does it offer Object Lock or
   versioning, which region does the bucket live in for each customer's residency
   commitments, and is a second copy needed?
3. **Uninstall and offboarding:** when the agent is removed or a laptop is returned, is the
   laptop's year deleted, uploaded first, or kept? Today `uninstall -purge` deletes the data
   folder.

Also to settle:
- The laptop retention default (365 days) and size cap (1 GB).
- Whether folding of benign repeats stays on by default.
- Whether near-miss scores may be shown to non-admin analysts (they hint at thresholds an
  insider could learn to stay under).
- Whether the false-negative disposition feeds the accuracy corpus (`internal/server/accuracy`).
- For the database team, for on-prem and Postgres's remaining load: `checkpoint_timeout`,
  `wal_compression`, the replication mode and the recovery window on `postgres-main`.

---

### Appendix: what was measured, and what is estimated

**Measured:**
- Wire and record sizes: today's event 853 B; the activity record 1,233 B as JSON, 148 B
  gzipped across devices and 124 B gzipped per device. TOON-style tabular is 137 B gzipped.
- Postgres 16: 915 B/row (first-draft schema) and 504 B/row (device-first); WAL 887-2,854 B
  per row.
- Postgres 18.7: 415 B/row; WAL 1,231 B (972 B with lz4) per row at 3,500 rows per
  checkpoint; device timeline 1.2 ms (21 ms cold); fleet lists 20-147 ms; partition expiry
  about 25 ms.
- Lake scan rate: about 94k records/s (Python).
- The pilot's 882 B per stored event.
- The live device's event count, file-change bursts and screenshot rate.

**Estimated:**
- Records per device per day (§2.2). The agent does not yet report its counts; Phase 0
  fixes this.
- ClickHouse bytes per record (about 80 B) and its query times. No ClickHouse image on this
  machine; pulling one needs the user's OK.
- Contabo prices, the ClickHouse server size, the effort figures.
- Fleet-list times at 14 M Postgres rows.
- `postgres-main`'s actual checkpoint, replication and archive settings.
