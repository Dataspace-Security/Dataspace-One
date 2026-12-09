# Policy model

## 1. Shape

A policy is a named, versioned, tenant-scoped rule with a condition tree and an action.

```yaml
id: pol_01HZ...
name: Block Aadhaar to removable media
enabled: true
severity: high
order: 100                 # breaks ties between equally strict policies; then id

match:
  all:
    - channel: [usb]
    - data:
        detector: aadhaar
        min_count: 1
        min_confidence: 0.8
    - not:
        subject:
          users: ["kyc-lead@bank.example"]

action:
  verdict: block
  notify_user: true
  message: "Aadhaar data cannot be copied to removable media (POL-USB-003)."
  create_incident: true
  capture_evidence: redacted      # none | redacted  (see section 6, Evidence)
  redact_content: false           # mask spans and let the rest through (see section 7)

exceptions:
  - subject: {users: ["compliance-officer@bank.example"]}
    expires: 2026-12-31T00:00:00Z
    ticket: "GRC-4471"
```

## 2. Condition dimensions

| Dimension | Examples |
| --- | --- |
| `channel` | usb, print, clipboard, browser_upload, email, cloud_sync, network_share, archive, screenshot, ai_prompt, ai_response, fim, file, code_push, bluetooth, messaging, rdp, file_transfer |
| `operation` | create, modify, file_copy, rename, delete, read, clipboard_copy, print_job, volume_mount, upload, prompt, paste_out, response, integrity_changed, integrity_deleted |
| `data` | detector id, label, min count, min confidence, exact-match set, fingerprint id, min similarity |
| `subject` | user, group (from AD/IdP), department, risk tier |
| `device` | device id, tag, OS, posture (encrypted, compliant), on/off corporate network |
| `application` | process name, publisher, signature, browser + tab origin |
| `destination` | USB VID/PID, printer, domain, mail recipient domain, share UNC path |
| `print` | printer name patterns, print-to-file queue, pages in the job, the person's pages today |
| `context` | time of day, volume in window ("> 50 files in 5 min"), user tenure |

That table is the model. What an endpoint can actually answer today is smaller, and
the gap used to be silent.

**Refused at publish time, because nothing fills them.** `subject.groups`,
`subject.departments`, `device.tags`, `application.publishers` and
`application.signed` are compared on by the evaluator and were filled by nothing
on any endpoint. A rule naming one of them validated, compiled, was signed into a
bundle, reached the fleet, and evaluated against an empty value forever. The API
now returns 400 with a message naming what is missing — the same stance it takes
on `capture_evidence: full`, and for the same reason: a setting that silently
does something other than what it says is worse than a feature that is absent.

`application.signed` was worse than dead. `policy.Input.Signed` was a plain bool,
so every observation arrived asserting "this process is unsigned" — and
`application.signed: false` is exactly how an administrator writes *block
unsigned applications*. The rule matched Excel. It is now a tri-state, and an
unverified signature satisfies neither `true` nor `false`; a claim nobody checked
stops a rule rather than widening it.

**What does work:** `channel`; `operation` — every value
`collector.Observation` ever reports, since the decision loop has carried it
into `policy.Input` since the field was added, unlike the once-silent
selectors above; `data` on detector, label, min count, min confidence,
exact-match dataset, and — since `DataCondition.Fingerprint`/`.MinSimilarity`
closed the gap this section used to name — exact-match (containment) document
fingerprint; `subject.users`; `device.ids`; `device.os`; `application.processes`;
and all of `destination` — kinds, domains, `usb_vids`, `usb_pids` and `serials`;
and `before`, an RFC 3339 time the operation must precede, read from the
endpoint's decision time (the event time in a replay). A device-control rule's
`expires_at` compiles to it, so an expiring rule stops on each device at that
moment with no publish; an agent older than the field reads the node as empty
and never applies such a rule. That is safe only for an allow, so only an allow
device rule may carry `expires_at`, and a hand-written match is refused where
reading `before` as false would make a restricting rule fire less or an allow
fire more. The endpoint's decision time is its clock, but never earlier than
the signed bundle's `compiled_at` or the last heartbeat's `server_time`, so
setting the clock back does not revive an expired allow; and a publish leaves
out any device rule whose `expires_at` has passed by the server's clock.
`device.os` and the USB vendor and product only began working recently; before
that they were part of the same silent set. A fingerprint condition fails open
the same way a dataset condition does: a name absent from the bundle's scan
results (deleted, or not yet reached this device) does not match, rather than
erroring.

`print` matches a print job as the print gate saw it (PRD 2.4): `printers`
(queue names, case-insensitive, `*` wildcards), `virtual` (a queue that writes a
file: Print to PDF, XPS, CUPS-PDF), `min_pages` (pages times copies) and
`min_pages_today` (the person's printed pages today on this device, this job
included). Every field given must hold. A job whose pages could not be counted
(a PDF with compressed object streams, an EMF spool file the spooler did not
count) matches neither page threshold. An allow list is a block on
`not: {print: {printers: [...]}}`; an allow whose match needs a print condition
to be false is refused, because an agent older than the selector would read it as
matching everything. `action.watermark: true` on the print channel stamps the
person, device and time on CUPS PostScript and plain-text jobs; on the screenshot
channel it puts the same line across the person's screen while the policy
applies. It does not change the verdict, is refused on other channels, and a
simulated policy draws nothing. What each system can do is in
[SUPPORT_MATRIX.md](SUPPORT_MATRIX.md).

The browser tab origin under `application` is still aspirational: it is not a
field of `policy.Condition`, so no rule can name it.

Not yet modelled at all, as distinct from refused: device posture, on/off
corporate network, subject risk tier, and the whole `context` row. They are not
in `policy.Condition`, so no rule can name them and nothing pretends otherwise.

## 3. Evaluation

Deterministic, on the endpoint, against the cached bundle.

```text
Event ─► candidate policies (indexed by channel, cheap pre-filter)
      ─► evaluate in `order`
      ─► first policy whose condition matches AND has no applicable
         exception produces the verdict
      ─► if none match: default verdict (tenant setting, default = allow+log)
```

**The strictest matching policy wins** (block > quarantine > encrypt > approve > justify >
warn > log > allow); order only breaks ties. This was first-match-wins until a lenient rule
placed early was found silently overriding a strict one end to end -- an older Justify rule
beat a new Block on patient health IDs, and nothing told the admin. Strictest-wins is what
enterprise DLPs do and what admins assume: adding a rule can only tighten. Consequences:
an allow rule cannot override a stricter one (a deliberate carve-out is an exception on
the strict policy -- scoped, ticketed, expiring); an exception takes only its own policy
out of the running; an incident opens if any matching rule asks for one, at the highest
matching severity.

### Non-negotiable tooling

- **Simulate before save.** Given a proposed policy, replay the last N days of that
  tenant's events and report what it *would* have blocked. Nobody enables blocking without
  this, and building it late means rebuilding the evaluator to be replayable.
- **Explain a verdict.** Every event records the policy id, version, and the specific
  conditions that matched. "Why was I blocked?" must be answerable in one click.

## 4. Verdicts

| Verdict | Endpoint behaviour |
| --- | --- |
| `allow` | Permit silently |
| `log` | Permit, record event |
| `warn` | Permit, show a dismissible notification, record |
| `justify` | Prompt for a business reason; permit on submission, record reason |
| `approve` | Deny for now, file a request, and let a later retry of the identical content through once an operator decides — see section 4a. Implemented on the browser/AI-prompt channel only. |
| `block` | Deny the operation, notify user, record |
| `quarantine` | Deny the operation and record it; no copy of the file is kept |
| `encrypt` | Permit, but write the payload encrypted to the destination |

`justify` is the most commercially valuable verdict and the one most products do badly.
It gives the customer enforcement without the help-desk load of hard blocking, and it
generates exactly the audit trail a DPDP/RBI auditor wants.

A `justify` action may list the reasons the user chooses from, in `action.reasons` (at
most 8, each a distinct line of up to 120 characters; refused on any other verdict). The
browser extension offers them as choices beside the free-text box -- an "Other" choice
still needs the box filled in -- and the chosen reason, with any detail typed after it,
is the event's `justification`, so the record has the same shape with or without a list.
An action with no reasons asks for free text, as before, and marshals without the key.

### 4a. `approve`: why it cannot hold the operation open

`justify`'s question and answer happen on one connection: the browser host asks the
user, gets a second message back, and resolves the same request. `approve` asks a
*different* person, on their own schedule, and nothing in this product can safely hold
a connection open for that:

- The kernel shim's fail-open deadline (`ShimDeadline`, [ADR-0004](adr/0004-agent-safety.md))
  is a hard-coded five seconds in production. Stretching it for a remote decision would
  turn a safety property into a race between a click and an approver's inbox.
- The browser host's own per-request `Budget` (three seconds, `internal/agent/browser`)
  exists so a user's click never hangs the page. The same argument applies.

So `approve` is built the only way that respects both: the endpoint denies the first
attempt immediately, without asking anyone or waiting on anything, and asynchronously
files a request with the control plane (`POST /api/agent/v1/approvals`). An operator
decides it from the console's Approvals queue. A device's *later* retry of the exact
same content — not a live wait, an ordinary retry the way any refused operation gets
one — is compared against the agent's own local cache of the outcome and is let
through, or refused again, without asking a second time. The agent also polls the
request's status in the background, so the cache is usually already caught up by the
time a retry happens. A decision is remembered for `ApprovalCacheTTL` (five minutes);
after that a fresh attempt files a fresh request rather than trusting a stale grant
forever.

**Print is the exception that can hold.** The print gate keeps the job itself
held in the queue (paused through the Windows spooler, held in CUPS), so an
`approve` on the print channel files the request and keeps the job waiting:
approved releases it, refused or unanswered for an hour cancels it. A second
event for the same action records how it ended.

Otherwise implemented on the browser/AI-prompt channel only (`ai_prompt`, `browser_upload`) —
the one channel with a caller on the other end who can plausibly retry. USB,
email, cloud_sync and the kernel-mediated file channel have no such caller and no
safe way to ask one mid-operation. A policy that sets `approve` on any of them
compiles and is accepted, but resolves to **`allow`**, not `block`: `Verdict.Blocks()`
(`internal/policy/model.go`) has never included `approve`, so the kernel shim's
`Applied && blocks(verdict)` check (`internal/agent/verdict/server.go`) never matches
and the operation proceeds. This predates this feature and is unchanged by it — see
`docs/features/04-policy-enforcement.md` for the honest status of every channel.

## 5. Distribution

Policies are compiled server-side into a signed **bundle** per device-group, versioned
monotonically:

```text
Author (console) ─► validate ─► compile ─► sign (Ed25519) ─► publish
                                                                │
     agent long-poll / push ◄───────────────────────────────────┘
                    │
                    ├─ verify signature against pinned key
                    ├─ reject if version < current (anti-rollback)
                    ├─ stage, self-test against built-in fixtures
                    └─ atomically swap; keep previous bundle for rollback
```

Compilation resolves group membership, prunes rules irrelevant to the device's OS and
licensed channels, and pre-builds detector automata. Bundle size is capped at 5 MB at
publish time — a tenant with runaway policy count should get a clear error rather than a
fleet-wide bandwidth incident.

### Turning a policy off is not an edit

`PUT /api/v1/policies/{id}` publishes a new immutable version of the document every time,
including when the document is unchanged, because an incident cites the exact version that
produced it and "which rule text was in force" must have one answer per version number.

Enabling and disabling therefore has its own endpoint —
`POST /api/v1/policies/{id}/enabled` with `{"enabled": false}` — which touches the flag and
nothing else. Three reasons, and the first is the one that matters:

- **The console's editor used to represent only part of this model.** It covered
  `channel`, `operation`, and the detector, count and label parts of `data`; a `Condition`
  has ten fields. Loading a rule with a `destination`, `subject`, `device` or
  `application` clause, an `any`/`not`, or an exact-match `dataset` into that form and
  saving it dropped what the form could not show. Routing "switch this off" through the
  editor could therefore publish a rule matching **different traffic** — usually *more* of
  it, since the clauses sit under an `all` and dropping one removes a restriction. "Block
  Aadhaar to removable media" saved through the form becomes "block Aadhaar over USB",
  which stops work that was always allowed. The first fix round-tripped a policy through
  the form before offering to edit it and refused when the result would differ.

  The editor now holds the whole model (`web/console/src/lib/policyForm.ts`;
  [04-policy-enforcement.md](features/04-policy-enforcement.md)'s "Guided policy editor"
  entry lists every control): several detectors under *all* or *any*, every field of
  `destination` as a denylist or a `not`-wrapped allowlist, `subject.users`, `device.ids`
  and `.os`, `application.processes`, `dataset` and `fingerprint`, every verdict, and
  every action field including `redact_content`, `sanitize_attachment` and
  `capture_evidence`. Anything it still has no control for — a `not` around something
  other than a destination, a `data` clause combining selectors, a selector the API has
  since refused, `exceptions`, an action key a newer server added — is carried through a
  save verbatim and named in a notice, never dropped. Clause order is written back as it
  was stored. The round-trip check survives as the invariant the tests hold rather than a
  gate the console applies, and it still has to match the server's actual wire shape:
  `Action`'s json tags carry no `omitempty` but on `Exceptions`, so a real server always
  echoes every field of it — `capture_evidence: ""` and `redact_content: false` included —
  and the form writes the same zero values. This endpoint keeps its reasons regardless:
  the next two are about history and audit, not about what the form can hold.
- **Version history stays readable.** Two consecutive versions with byte-identical
  documents, differing only in a flag that is not part of the document, leave an
  investigator comparing them with nothing to see.
- **The audit log says what happened.** `policy.disable` and `policy.enable` are their own
  actions, not `policy.update` with a field, because "who turned enforcement off" is a
  question asked of the audit log directly and an action name is what it can be filtered
  on.

Both are admin-only. An analyst who could disable a policy could turn the product off and
leave the console looking normal.

### Details the implementation pinned down

- **Signing keys are per tenant and separate from the issuing CA.** One key serving two
  protocols means a weakness in either forges for both, and the two rotate on very
  different schedules. The agent receives the Ed25519 public key in its enrollment
  response — over a connection the enrollment token authenticated — and pins it.
- **Sign what you store; store what you signed.** The signature covers a `payload` byte
  string that is stored verbatim, never a re-serialisation of the struct. Verifying by
  re-marshalling would mean a field reordering, a new optional field, or a different Go
  version silently invalidating every signature in the fleet. Same reasoning as
  `audit_log.detail` being `text` rather than `jsonb`.
- **Versions are monotonic per tenant, not per device group.** This one is not obvious:
  agents reject any bundle older than the one they hold, to stop a stale bundle being
  replayed at them. With a per-group counter, moving a device from a busy group to a quiet
  one hands it a *lower* number than it already has — and its own anti-rollback check then
  refuses every bundle that follows, permanently. A tenant-wide counter stays meaningful
  wherever the device is.
- **The version is signed inside the payload and carried outside it**, and verification
  requires the two to agree. Editing the envelope to look newer than it is gets caught.
- **A group with no bundle falls back to the tenant-wide one.** Sending nothing to a device
  means it enforces nothing.
- **Nothing newer returns 204, not an empty bundle.** The agent keeps enforcing what it
  holds; a poll timeout must never disarm an endpoint.

### Long-poll cost

`GET /api/agent/v1/policy?since=N` holds for five minutes (configurable, for deployments
behind load balancers that cap idle connections). Detection runs as **one poller per
replica** that queries for changed bundles and fans out to local waiters — a fleet of
fifty thousand held connections costs one query every two seconds, not fifty thousand.
Going through the database rather than an in-process signal is what makes a publish on one
replica wake agents connected to another.

## 6. Evidence

`capture_evidence` decides how much of a match leaves the endpoint. It is the first thing a
privacy reviewer asks about, so it is a policy field surfaced in the console rather than a
setting buried in a config file.

| Mode | What is sent |
| --- | --- |
| `none` *(default)* | Nothing. Detector names and counts still travel on the event; they always do. |
| `redacted` | Masked values with a count: `{"detector":"aadhaar","redacted":"XXXXXXXX4417","count":412}`. |
| `full` | **Rejected at publish time.** |

The mask comes from the detector, which produced it precisely so the raw value has no path
off the endpoint at all — `captureEvidence` reads `detection.Match.Redacted` and never the
matched text. UIDAI guidance prohibits retaining full Aadhaar numbers, so for that detector
this is a legal requirement rather than a preference. The trailing four digits are kept
because they are what lets an analyst correlate an alert with a record they already hold,
and are not enough to be a copy of the identifier.

Capture is grouped by detector and capped at twenty entries. A file with four hundred
Aadhaar numbers does not need four hundred masks to be investigable — the count already
says how bad it is — and an uncapped list would let one bulk export consume the agent's
whole daily upload budget.

**`full` is rejected**, with an error naming `redacted`, rather than quietly downgraded.
It would mean regulated identifiers in plaintext in the control plane's database, which
needs the client-side encryption described in `protocol.Event.Evidence` and does not exist.
A setting that silently does something other than what it says is worse than a feature that
has not shipped.

Reading evidence back requires `users.may_view_evidence`, a grant an administrator makes
per person and separately from the role: triaging an incident and reading fragments of the
data that caused it are different permissions, and an analyst can do the first all day
without needing the second. Every read is written to the tenant's audit log **including the
refusals** — a record that keeps only the successful attempts answers a different and less
useful question than "who tried".

## 7. Redacting content

`redact_content` composes with `verdict`; it does not replace it. Set alongside `block`, the
matched policy's verdict is still recorded as `block` — that is what shows in the events
table, what the kill switch reasons about, and what a `justify` policy would otherwise have
asked for. What changes is what happens to the *content*: instead of stopping the operation
wholesale, the endpoint masks the matched spans and lets the masked version through. It is
what turns "the assistant is blocked for anything touching a customer record" into "the
account number never reaches the assistant, and the rest of the question does" — the
difference between a control staff route around by switching to a personal device and one
they keep using.

```yaml
match:
  all:
    - channel: [ai_prompt]
    - data: {detector: aadhaar, min_count: 1, min_confidence: 0.8}
action:
  verdict: block
  redact_content: true
  message: "Sensitive data was masked before this reached the assistant."
```

**Only a synchronous channel can act on it, and today that is the browser channel alone**
(`ai_prompt`, and browser paste). Answering with different content than was sent requires a
caller waiting on the answer, which is exactly the browser extension's shape and is not a
file collector's: a file already on removable media has nowhere to receive a rewritten copy
back. Set on a policy matching `usb`, `print`, or any other file-based channel, the field is
evaluated and has no observable effect — the same position `message` and `notify_user`
already occupy outside a channel with a synchronous consumer, not a new exception.

The mask is the detector's own — `detection.Match.Redacted`, the identical string
`capture_evidence: redacted` uses — so the same UIDAI-guided masking (trailing four digits
of an Aadhaar number, never the whole thing) governs what a person on the other end of the
prompt sees as it governs what an analyst sees in an incident. A match with no detector-
produced mask, which keyword and exact-match detectors never carry, is replaced by a plain
`[redacted]` rather than left in the clear: content redaction cannot make evidence capture's
trade of skipping an unmasked match, because skipping here means the raw value ships anyway.

Content is only ever masked from what the browser sent inline. A file already on disk is
never rewritten — there is no synchronous consumer to hand a modified copy to, and rewriting
a file in place on masked content that has not been requested is a different feature
(closer to `quarantine`) that this is deliberately not.

## 8. The `fim` channel

`fim` is a change to one of a small, explicitly configured set of security-critical files —
a system binary, a hosts file, a driver — reported by the agent's tripwire collector, not by
anything a user did. It differs from every other channel in shape, not only in name:

- **No destination.** Nothing left the machine; the file changed in place. A `destination`
  clause in a `fim` policy's `match` matches nothing, because no `fim` observation ever
  carries one.
- **No content inspection.** The signal is that the file changed, never what it now
  contains — the decision loop never opens the file for a `fim` observation, so `data`
  conditions (`detector`, `label`, `dataset`, `fingerprint`) also never match. A `fim` policy's `match`
  is effectively `channel: [fim]` alone, or that combined with `subject`/`device` to scope
  which fleet a rule applies to.
- **`block` and `quarantine` are recorded, not enforced.** There is no interception point
  in this channel's path the way the kernel shim or the browser channel has one — the
  observation arrives after the change has already happened. `warn` with `create_incident`
  is the verdict this channel is for.

```yaml
match:
  all:
    - channel: [fim]
action:
  verdict: warn
  create_incident: true
  message: "A security-critical file changed unexpectedly."
```

## 9. The `ai_response` channel

`ai_response` is an AI assistant's reply, the direction opposite `ai_prompt` — what an
internal RAG-backed assistant sends back, not what a user typed into it. The sharper case
than a leaky prompt: the prompt itself can be entirely clean and the *response* is what
surfaces another user's confidential document, because the assistant's own retrieval did
the leaking, not anything the person at the keyboard wrote. It shares `fim`'s shape, for an
unrelated reason:

- **`block` and `quarantine` are recorded, not enforced.** Every other channel the browser
  extension serves — `ai_prompt`, the paste and upload paths that land on `browser_upload`
  — stops its content in flight, before the page ever sees it go anywhere. A response has
  no equivalent moment: the extension captures it only after the page has already rendered
  it on the user's screen, so a `block` verdict has nothing left to hold. It is recorded and,
  with `create_incident: true`, opens an incident the same way a `fim` block does — `warn`
  with `create_incident` is the verdict this channel is for, the same recommendation section
  8 makes.
- **`approve`, `sanitize_attachment`, `redact_content` and `justify` are all refused at
  publish time.** The first three need a caller still waiting on an answer to act on
  (section 4 and section 7 above); `ai_response`'s own synchronous request completes
  *after* the content it describes has already been shown, so there is no answer left to
  send back that the page would still honor. `approvalSafeChannels`, `sanitizeSafeChannels`
  and `redactSafeChannels` (`internal/server/api/policies.go`) all omit it for this reason,
  and a policy naming it with any of those three is refused rather than stored and silently
  inert.

  `justify` fails differently, and worse: `internal/agent/shim.go`'s `browserDecider`
  defers *recording* a justify verdict until a second message answers the prompt it raised
  — the same connection `ai_prompt`/`browser_upload` hold open while asking. Nothing ever
  asks on `ai_response` (there is no user action left to hold a prompt behind; the reply
  already rendered), so that deferred event is never recorded at all — not merely
  unenforced the way `approve` on an unsafe channel is, but silently gone. Refused via
  `conditionCanReachChannel`, a one-channel check rather than a short safe-list: unlike the
  other three, `justify` still works (weakly, but without losing anything) on every other
  channel, so this is the one place the refusal has to name a single unsafe channel instead
  of a small safe set.
- **Content inspection runs in full**, unlike `fim`: the reply's text is inspected by the
  same detector, exact-match and fingerprint pipeline every other channel shares, so `data`
  conditions work exactly as they do on `ai_prompt`.

```yaml
match:
  all:
    - channel: [ai_response]
    - data: {detector: aadhaar, min_count: 1}
action:
  verdict: block
  create_incident: true
  message: "This assistant's response contained data your organisation restricts."
```

## 10. On the device: explaining a stop, asking for an exception, accounts and origins

### Every browser stop explains itself and offers a request

When a rule blocks, warns about, redacts, asks a reason for, or holds for approval
something in the browser (`browser_upload`, `ai_prompt`), the browser host's answer
carries what the person needs to understand it, and the extension shows a panel with
three things on it:

- **Why**: the policy's name and the kinds of data it was about in plain words
  ("This contains Aadhaar number and PAN, which “No customer data to personal webmail”
  does not allow here"). The data types are the detectors the deciding policy names that
  were actually found; a rule that names none (a label rule) falls back to what was found,
  most frequent first, at most three.
- **What to do instead**: `action.instead`, one line the administrator writes ("Use the
  approved file share"). On `ai_prompt`, `action.approved_ai_tool` adds a "Use
  &lt;tool&gt; instead" link.
- **Ask for an exception**: one click, a reason (8 characters or more), and a time box —
  1 hour, 1 day or 1 week. The request lands in the console's **Exception requests**
  queue (`/approvals`) beside the `approve` verdict's requests, with the reason, the time
  box and the policy it is about.

```yaml
action:
  verdict: block
  message: "Customer data stays inside the bank."
  instead: "Use the approved file share"
  approved_ai_tool: "https://ai.bank.example"   # https only; refused unless the rule can reach ai_prompt
```

The agent never believes the extension about which policy an exception is for: each
explained answer carries a single-use `exception_token` (good for 15 minutes) that maps,
inside the agent, to the deciding policy, the channel and the destination. The request is
filed through the same queue and background loop an `approve` verdict uses, so nothing in
the browser's request path waits on the network. Repeats of the same policy, channel and
destination from one device file one request.

**What is not built.** Approving an exception request records the decision and nothing
else: nothing pushes a time-boxed exception back to the device, and the device is not told.
That is the exception system proper (offline one-time codes, a time-boxed exception the
approval creates), and the console says so beside the queue. An AI response (`ai_response`)
is never offered a request: it has already rendered. USB and file operations have **no
prompt on the device** — on Linux there is no tray or notification surface the agent
draws on — so they cannot explain themselves or offer a request; nothing pretends
otherwise.

### Typed placeholders in AI prompts

`redact_content` on `ai_prompt` replaces each match with a typed, numbered placeholder —
`[AADHAAR-1]`, `[CARD-2]`, `[PAN-1]` — instead of a mask. The same value twice in one
prompt gets the same number, so the assistant's answer can still refer to it. A tenant's
own detector is named from its id (`custom_customer_id` → `[CUSTOMER-ID-1]`). A paste on
`browser_upload` keeps the detector's mask (`XXXX-XXXX-1234`), which reads better to a
person.

### `destination.account`: personal or corporate

```yaml
match:
  all:
    - channel: [browser_upload]
    - destination: {domains: ["drive.google.com"], account: personal}
```

`account` is `personal` or `corporate`. Beside other destination selectors it **narrows**
them ("Drive, signed in with a personal account"); on its own it matches any site with
that kind of account. The extension reports only what the page itself shows — the
**domain** of the signed-in account, never the address, and only when the data is going to
the page's own site — and the agent classifies it against the tenant's corporate domains
(console: Settings → *Your organisation's email domains*; compiled into every bundle as
`corporate_domains`). A domain in that list (or a subdomain of one) is corporate; any other
identified account is personal, which includes another organisation's work account.
Consumer mail domains (gmail.com, outlook.com, …) are personal even with no list
configured; with no list, a work domain is unknown. **Unknown never matches either
value.**

| Site | How the account is read | Reliability |
| --- | --- | --- |
| Gmail (`mail.google.com`) | The Google account button's `aria-label` (links to `accounts.google.com/SignOutOptions`), then the tab title (`… - name@domain - Gmail`) | Good while Google keeps that markup; unknown when it is missing |
| Google Drive, Docs, Sheets, Slides | The same account button | As above; no title fallback |
| OneDrive personal, Outlook.com (`onedrive.live.com`, `outlook.live.com`, `photos.onedrive.com`) | The host: these serve only personal Microsoft accounts | Reliable: personal by definition |
| OneDrive for Business, SharePoint (`{tenant}-my.sharepoint.com`, `{tenant}.sharepoint.com`) | The tenant in the host, reported as `{tenant}.onmicrosoft.com` | Reliable; list your `*.onmicrosoft.com` domain as corporate |
| Outlook on the web for work, Microsoft 365 (`outlook.office.com`, `outlook.office365.com`, `outlook.cloud.microsoft`, `www.office.com`, `m365.cloud.microsoft`) | The account manager element `#mectrl_currentAccount_secondary`; never a URL parameter (`login_hint`, `upn` and `username` are anyone's to put on a link, so they are ignored) | Partial: when the page does not show the element, the account is unknown |
| Everything else | — | Unknown |

The `X-GoogleApps-Allowed-Domains` mechanism is not used: it is a network control that
stops personal accounts signing in to Google at all (it needs a proxy or header rewriting),
not a way to tell which account a page has. A page in a cross-origin frame reads only its
own document. The simulator replays stored events, which do not record the account kind, so
an account condition matches nothing in a simulation.

### `data.source_domains`: where a file came from

```yaml
match:
  all:
    - channel: [usb]
    - data: {source_domains: ["*.crm.example"]}
```

Matched against the hosts the operating system recorded when the file was downloaded,
read by the agent when it evaluates a file on disk (`internal/agent/origin`):

- **Windows**: the `Zone.Identifier` alternate data stream (Mark of the Web) — `HostUrl`
  and `ReferrerUrl`. Present on NTFS/ReFS for what Chrome, Edge, Firefox, Outlook and
  Teams save; lost when a file is copied through FAT32/exFAT or a share without streams.
- **macOS**: the `com.apple.metadata:kMDItemWhereFroms` extended attribute, a binary plist
  of the download URL and the page.
- **Linux**: no standard source. Browsers there do not mark downloads, so the condition
  never matches on Linux.

Only hostnames are kept, never the URL (a download URL often carries a signed token). A
file with no mark has no known origin and does not match. Browser uploads, pastes and
prompts have no file on disk and no origin. The parsers are pure and tested on every
platform; the readers live in `origin_windows.go` and `origin_darwin.go`. Like the account
kind, the origin is not stored on the event, so the simulator cannot replay it.
