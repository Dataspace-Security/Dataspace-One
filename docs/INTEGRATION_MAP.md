# How it all fits together

The pillars in [docs/FEATURES.md](FEATURES.md) and [docs/USER_GUIDE.md](USER_GUIDE.md) read
as a list, which hides the thing that actually makes this a platform rather than thirteen
separate tools: almost everything downstream draws on the same few shared facts, produced
once, near the start of the pipeline. This document is that connective tissue — one
observation's full journey, what feeds each decision along the way, and which pillars share
which underlying data rather than each keeping their own copy.

## One observation's journey, end to end

```text
a file is copied, pasted, uploaded, or printed
  │
  ▼
COLLECTOR observes it                                    internal/agent/collector*
  channel (usb/clipboard/print/browser_upload/ai_prompt/ai_response/fim/...) + what happened
  │
  ▼
DETECTION & CLASSIFICATION inspects the content           internal/detection
  pattern detectors (checksum-validated) + EDM (your own records, salted)
  + structural detectors (macro-bearing Office files)
  + the user-applied label floor, if a sidecar names one — raised, never lowered
  │  → a Label (Public/Internal/Confidential/Restricted) + Matches + Confidence
  ▼
POLICY EVALUATION decides what happens                    internal/policy
  matches the observation's channel/operation/destination/data against the
  signed bundle cached on the device — the SAME engine, same code, that also
  runs server-side for simulation, so a rule behaves identically everywhere
  │  → a Verdict, plus optional redact-content / sanitize-attachment modifiers
  ▼
ENDPOINT ENFORCEMENT applies it (or would, once the kernel shim is live)      *
  fail-open by design: no shim attached → recorded, not blocked
  │
  ▼
protocol.Event is spooled, then sent                       POST /api/agent/v1/events
  (batched, mTLS, survives an offline endpoint — nothing is lost, only delayed)
  │
  ▼
INGEST on the control plane                                 internal/server/ingest
  dedupes the event, correlates it into an INCIDENT if the verdict asked for
  one, and scores RISK — additively, from named factors this event just
  supplied (label rank, destination kind, off-hours, privileged actor, verdict
  severity)
  │
  ├──────────────► AUDIT LOG                                internal/audit
  │                 every admin/policy/credential action, not just this one —
  │                 hash-chained, so "was anything altered" has a real answer
  │
  ├──────────────► the Events page (search) and the Data-flow page (rollup)
  │                 — two different reads of the identical rows, not two
  │                 separate collections
  │
  └──────────────► an INCIDENT, if one was opened
                    assignment, an SLA timer sized by severity, automatic
                    escalation (and an email) if nobody acts, and — if you've
                    opted in — an automatically filed ticket the moment the
                    SLA breaches or the risk score crosses your threshold
```

`*` The kernel enforcement shim is compiled and reviewed but not yet run on real Windows
hardware — see [docs/AGENT.md](AGENT.md#verification-status). Until it is, every verdict
above `allow`/`log` is faithfully *recorded*, and a device the console shows as "enforcing"
with no shim attached is marked `not blocking` rather than silently assumed to be working —
see README's "Enforcement: willing versus able" section.

## What actually feeds a policy decision

A verdict is never just "channel X matched rule Y." By the time `policy.Evaluate` runs, the
observation has already picked up:

| Input | Where it comes from | Pillar |
| --- | --- | --- |
| The channel, operation, destination | The collector that observed it | Data channels |
| Matches, confidence, label | The detection engine, run on raw content | Detection & classification |
| A raised label | Exact data matching (your own records) or a user-applied `.dlplabel` sidecar — both only ever raise a label, never lower one | Detection & classification |
| Which bundle (and which detector content) the device even has | Device group membership, decided once at enrollment | Policy & enforcement, Identity & administration |
| Whether the event is "off hours" | Your tenant's configured working hours | Incident response & risk |
| Whether the actor is privileged | Your tenant's named list of privileged accounts | Incident response & risk |
| Whether an exception suppresses the match | A time-bounded exception on the matched policy | Policy & enforcement |

None of this is a separate lookup an analyst has to reconcile by hand — it's all folded into
the one `Input` the evaluator sees, which is also exactly what the console's policy
**simulator** replays against stored events before a rule ever goes live.

## What a verdict fans out to

The verdict itself is small — `allow`, `block`, `justify`, and the rest — but what happens
next branches across several pillars from that one decision:

- **Redact-and-allow** and **sanitize-attachment** are modifiers, not separate verdicts: they
  ride alongside whatever verdict matched and change what actually leaves the endpoint
  (masked text, a macro-stripped file) on the one channel each can reach synchronously — the
  browser.
- **`approve`** hands the decision to a human: the endpoint denies the first attempt, files an
  async request, and a retry is checked against the console's own decision — the only verdict
  that crosses from Policy & enforcement into a live console workflow (the Approvals page) in
  real time.
- **`create_incident`** is what actually connects Policy & enforcement to Incident response:
  without it, an event is recorded and scored but never becomes something an analyst is asked
  to work.
- **Risk score** feeds two more things by itself: whether an incident crosses your configured
  ticketing threshold, and the Data-flow page's own "how much was actually stopped" — which
  reads `Event.Enforced`, not the verdict alone, so a block issued while enforcement itself
  was off doesn't get counted as data that stayed put.

## The shared tables, not separate silos

The clearest sign this is one platform rather than thirteen bolted-on tools: multiple pillars
read the *same* rows, not their own copies.

| Shared data | Who writes it | Who else reads it |
| --- | --- | --- |
| `events` | Ingest, from every channel | Events page, Data-flow page, DSAR, compliance probes, SIEM forwarding |
| `incidents` | Correlation, on `create_incident` | Incidents page, escalation sweep, auto-ticketing, breach-notification drafting, DSAR |
| `audit_log` | Every admin/policy/credential action across every pillar | Audit page, `audit_chain_intact` compliance probe, DSAR export, breach-notification drafting |
| `devices` | Enrollment, heartbeat | Devices page, live query, compliance probes (inventory freshness), risk scoring (device posture — not yet built) |
| Retention settings | Admin, via Settings | The retention sweep *and* the Compliance page (why a row is gone) |
| Working hours / privileged users | Admin, per tenant | Risk scoring *and* the Compliance page (why a score is what it is) |

This is also why the **Data Subject Access Request** flow lives in Compliance rather than
being its own feature: it doesn't collect anything new, it searches the same `events`,
`incidents`, `incident_notes`, `approval_requests`, and `audit_log` tables every other page
already reads, filtered to one person's email.

## A worked example

*An analyst pastes a spreadsheet of customer account numbers into ChatGPT.*

1. **Browser extension** (Data channels / AI-native DLP) intercepts the paste at the moment of
   submission, the last point the text is still recallable.
2. **Detection** (Detection & classification) runs the pasted content through the pattern
   detectors — no checksum-validated Aadhaar/PAN/card number here, but **exact data matching**
   recognises the account numbers against the tenant's own uploaded customer list. Label:
   raised to Confidential.
3. **Policy evaluation** (Policy & enforcement) matches a rule scoped to `ai_prompt` +
   `dataset: customers`, verdict `block` with `redact_content: true`.
4. **The browser channel** answers synchronously: the account numbers are masked, the rest of
   the prompt goes through, and the event is recorded with the verdict `block` (what the rule
   said) even though something was actually sent (what redaction made safe).
5. **Ingest** (Incident response & risk) correlates this into an incident — `create_incident`
   was set — and scores it: Confidential label, `ai_prompt` channel, plus 10 points if the
   analyst is on the tenant's privileged-users list.
6. **Case management** assigns it, starts a 4-hour SLA clock (high severity), and — if a
   ticketing destination has `auto_file_ticket` on — files a ticket the moment either the SLA
   or the tenant's risk threshold is crossed, no analyst click required.
7. **Audit log** records the block/redact action itself as part of the event's own trail.
8. **Data-flow page** rolls this event up into "Confidential data → ai_prompt → chatgpt.com"
   for the tenant's next review of where sensitive data actually tries to go.
9. **Compliance probes** evidence this the same event serves two purposes at once: it's part
   of what `incident_response_active` and `enforcement_active` measure, and if a regulator
   asks "show me a control working," this incident's own record and audit timeline are what
   **breach-notification drafting** would assemble a starting-point report from.
10. Months later, if that analyst leaves and someone files a data-subject request against
    their own email, **DSAR export** finds this exact incident — and if asked to erase it,
    the analyst's identifying reference is redacted from the record while the investigation
    itself, and the audit chain, stay intact.

One event, one label, one verdict — and ten pillars each did their own narrow job against the
same underlying facts, not their own private copy of them.

## Where identity and platform sit

Two pillars don't appear as a *step* in the pipeline above because they're not a stage —
they're what every stage runs inside of:

- **Identity, access & administration** decides *who* can see or act on any of the above (an
  auditor reads, an analyst triages, only an admin changes policy), and *which tenant's* rows
  a request can even reach — enforced at the database itself via row-level security, not only
  in application code (Platform & deployment).
- **Platform & deployment** is why any of this is safe to run multi-tenant at all: every table
  above is tenant-scoped and RLS-forced, every secret (the signing keys that make the
  policy-bundle and content-pack trust chain above actually mean something) is sealed at rest,
  and the whole pipeline runs identically whether you're on the hosted service or a fully
  air-gapped install.

## Related reading

- [docs/USER_GUIDE.md](USER_GUIDE.md) — what each pillar does on its own, in plain language
- [docs/FEATURES.md](FEATURES.md) and [docs/features/](features/) — the engineering-level
  status of every capability named above, with file citations
- [docs/ARCHITECTURE.md](ARCHITECTURE.md) — the component map and trust boundaries this
  pipeline runs across
- [docs/POLICY_MODEL.md](POLICY_MODEL.md) — the full detail on how a verdict is actually
  decided, the part of this map compressed hardest above
