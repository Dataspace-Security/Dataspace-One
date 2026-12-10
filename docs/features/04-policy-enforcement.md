# Policy & enforcement

How a matched observation turns into an outcome on the endpoint. This is the pillar with
the most `[~]` partial items in the whole catalogue — verdicts have a history of being
declared, validated, and even spooled with priority, with no behaviour behind them yet,
which is exactly the pattern this repository's own roadmap keeps finding and fixing one
unit at a time. `approve` and CDR's own verdict were the latest; `encrypt` is what remains.

## Status

| Status | Items |
| --- | --- |
| Shipped | 17 |
| Partial | 1 |
| Not started | 0 |

## Shipped

### Versioned, signed policy bundles
`internal/server/bundle`, `internal/policy`. Compiled server-side, signed with a
per-tenant Ed25519 key, distributed by long-poll. Anti-rollback: an agent rejects any
bundle older than the one it holds. See [docs/POLICY_MODEL.md](../POLICY_MODEL.md) for the
full distribution pipeline and the reasoning behind each detail it pins down (tenant-wide
version counters, sign-what-you-store, a group with no bundle falling back to the
tenant-wide one).

A distinct, per-rule version history sits underneath the bundle: every create and every
update calls `store.PublishVersion` (`internal/server/store/policy_crud.go`), which appends
an immutable, timestamped snapshot of that one rule's document rather than editing it in
place -- the fact an incident's own record cites ("this fired under policy version 4") and
what makes "which rule text was in force on a given date" have one answer per version
number. `GET /api/v1/policies/{id}/versions` (`ListPolicyVersions`, `handleListPolicyVersions`)
has returned that history, newest first, since the endpoint was built -- untested at either
layer until this change, see below -- but nothing in the console read it back: the Policies
page showed only the current version number as a bare label, with no way to see what an
earlier one said.
Turning that label into a button now opens the same policy's version history inline,
each entry its own collapsible raw-document view (reusing the `rule-json`
`<details>`/`<pre>` pattern the editor's own "Generated rule" panel already uses), open to
any authenticated role -- reading what a rule used to say is not an admin-only act the way
changing it is. A code-review pass on this change also caught, and fixed, a real
pre-existing gap one level down: `ListPolicyVersions`/its API handler had no test of their
own at either layer (the existing `policy_*_test.go` files cover enabled, operation
conditions, selectors, and approve channels, not this read), closed with ordering,
tenant-scoping, and role tests at both the store and API layers. Live-verified against a
real running server: created a policy, published a second version of it, and confirmed the
console's own history panel showed both versions newest-first with the correct document for
each.

### Simulation
`internal/server/simulate`. Replay a candidate policy against stored events before
publishing it, so "would this have fired on last month's traffic" is answerable before a
rule goes live rather than after it causes an incident.

### Guided policy editor, to the full schema
`web/console/src/pages/PolicyEditor.tsx`, with the form-to-document mapping in
`web/console/src/lib/policyForm.ts` and its tests. The editor used to take one detector per
policy and could show `channel`, `operation`, a detector and a label; it rebuilt the rule from
those fields alone, so it refused to open any policy using anything else (see
[POLICY_MODEL.md](../POLICY_MODEL.md) §5). It now exposes every selector the evaluator acts on
and every action field, and what it still cannot show it carries through untouched.

What the form exposes, as the board's "When / Destination / Who and where / Then" groups:

- **When**: channels (all twelve `policy.Channel` constants, `ai_prompt`, `ai_response`,
  `screenshot` and `fim` included); operations (the presets and the custom picker as before);
  **several detectors**, each with its own minimum match count and minimum confidence, combined
  as *all of these* (one `data` clause per detector under the `all`) or *any of these* (one
  `any` group of `data` clauses); the classification label; and, folded by default, exact
  match -- a `dataset` with `min_records`/`min_fields` and a `fingerprint` with
  `min_similarity`.
- **Destination**: a **denylist** ("only these destinations": the rule fires on them) or an
  **allowlist** ("any destination except these", written as `not: {destination: …}`), over
  kinds (`policy.DestinationKinds` as chips), hostnames (`*.example.com` allowed), USB vendor
  and product ids, and device serials -- every field `DestinationSel` has.
- **Who and where**, folded by default: `subject.users`, `device.ids`, `device.os`,
  `application.processes`. Groups, departments, tags, publishers and signatures are not
  offered, because the server refuses them (`conditionIsFeedable`); the hints say so.
- **Then**: every verdict `validVerdict` accepts, `allow` through `encrypt`, as a segmented
  control; the user message; `notify_user` and `create_incident` as their own checkboxes rather
  than derived from the verdict; evidence capture (none / redacted -- full is not offered, the
  server refuses it); and the two modifiers, **redact content** and **sanitise attachment**.
  Those two are disabled, with the reason written beside them, unless the rule as built is
  confined to the channels that have the rewrite machinery -- `ai_prompt`/`browser_upload` for
  redaction, `browser_upload` for sanitising -- by the same tree-walk the server applies
  (`conditionIsChannelSafe`, ported to `policyForm.ts` and tested against the same cases as
  `policy_redact_channel_test.go`). The form also refuses, before the request is made, the
  rest of what `validate()` refuses: `approve` outside those channels, `justify` on a rule
  that can reach `ai_response`, both modifiers on one rule, an empty condition.
- **Simulate against recent events** sits beside the form and replays the candidate through
  `POST /api/v1/policies/simulate`; an edit after a run marks the result stale rather than
  clearing it, so the numbers stay readable against what changed.

**Pass-through.** On load, the form absorbs each clause it has a control for and keeps every
other one -- a `not` around anything but a destination, a `data` clause combining selectors,
a selector the API has since stopped accepting, a second `channel` clause, an action key this
build does not know, the `exceptions` list -- verbatim. A notice names each kept item
(`match: device.tags`, `action.escalate_to`, `exceptions (2 entries)`), the generated-rule
panel shows them in place, and a save writes them back unchanged. Clause order is remembered
and written back as stored, so the version history is not littered with reorderings; a clause
added in the form goes after the stored ones. The invariant the tests hold is the old
`editorCanRepresent` round-trip, now true for every well-formed document rather than used as a
gate.

**Not built, because the schema has no field for it:** a schedule or working-hours condition.
`docs/POLICY_MODEL.md` §2's `context` row (time of day, volume in window) is "not yet
modelled", so the board's sticky asking for one is left out rather than faked; the
working-hours awareness that exists is in risk scoring, not in policy matching.

**Server side.** Two vocabularies the editor now offers as chips were accepted unchecked:
a `channel` outside `policy.Channel`'s constants (ingest's `file` and `removable` spellings,
a typo) and a `destination.kinds` entry outside `policy.DestinationKinds` each compiled,
shipped and could never fire. `validate()` now refuses both, naming the vocabulary, and
refuses a `min_confidence` or `min_similarity` above 1 for the same reason
(`conditionNamesKnownVocabulary`). `policies_test.go` covers every shape the editor writes
being accepted and stored verbatim, the three refusals, role gating, and two drift checks that
read `policyForm.ts` itself: the editor's channel and verdict lists must each publish, and its
redact/sanitise/approve safe-channel lists must be exactly the channels the server accepts
those on -- probed by publishing a rule on every channel the editor offers.

### Verdicts: allow, log, warn, justify, block, quarantine
Enforced and tested, each with real behaviour on the endpoint. `justify` is, per
POLICY_MODEL.md, the most commercially valuable and the one most products do badly — it
gives enforcement without help-desk load, and generates exactly the audit trail a
DPDP/RBI auditor wants.

### `redact_content` as a composable modifier
Covered in full in [03-ai-native-dlp.md](03-ai-native-dlp.md) and
[docs/POLICY_MODEL.md](../POLICY_MODEL.md), section 7. Composes with an existing verdict
rather than adding a seventh one. Like `sanitize_attachment` below, scoping it to a channel
with no rewrite machinery is refused at publish time (`redactSafeChannels`,
`internal/server/api/policies.go`) rather than left to evaluate and silently do nothing.

### Kernel enforcement shim
`internal/agent/verdict`, designed in ADR-0004. Fail-open by design: the shim knows how to
intercept an operation and apply a returned verdict with a hard timeout, and contains no
policy logic itself. On Linux the fanotify path enforces today. The Windows minifilter and
the macOS Endpoint Security extension build in CI (2026-12-09) but are not signed or loaded,
so on Windows and macOS the USB, network-share, Bluetooth and messaging channels are monitor-only (or not seen) — see
[SUPPORT_MATRIX.md](../SUPPORT_MATRIX.md) and
[docs/AGENT.md](../AGENT.md#verification-status).

### Staged rollout with an enforcement-capability gate
`internal/server/rollout`. Genuinely careful from the start — the rollout promoter checks
`verdict.Server.ShimAttached`, not just crash/timeout rates, so a ring whose devices have
no kernel shim attached cannot be promoted on the strength of nothing having gone wrong
(nothing was blocked, so nothing could go wrong blocking). Moved from partial to shipped:
the one thing not proven the same way the audit log, bundle publish, and enrollment-token
redemption already were was a concurrency test for the promoter's own row lock and the
quarantine sweep, and both now have one, in
[internal/server/store/concurrency_test.go](../../internal/server/store/concurrency_test.go).

- **`AdvanceRollout`'s `select ... for update`** is what stops two promoters -- one per
  replica, both independently deciding a ring has soaked long enough -- from reading the
  same ring and writing the same next value, which would skip every ring in between.
  Verified by firing `MaxRing + 1` concurrent advances at a rollout starting at ring 0 and
  asserting the row lock forces total order on them: every ring from 1 to `MaxRing` is
  reached exactly once (`MaxRing` itself twice, once for the advance that reaches it and
  once for the completion that finds it already there), and the rollout ends up complete
  at exactly `MaxRing`, not short of it or past it.
- **`QuarantineStaleDevices` has no explicit lock at all** -- it is a plain `UPDATE` guarded
  by `where quarantined_at is null`. The property under test there is that the guard alone
  is enough: under READ COMMITTED, a sweeper blocked on a row another sweeper is updating
  re-evaluates that `WHERE` clause once the first commits, finds the column no longer null,
  and skips it. Verified with eight sweepers racing over the same stale fleet: exactly one
  quarantines each device, not one per sweeper that happened to see it while it was still
  null.
- Both tests were checked against the defect they claim to catch, not just against the
  current code: removing `for update` from `AdvanceRollout` and removing the `where
  quarantined_at is null` guard from `QuarantineStaleDevices` each reproducibly fails the
  corresponding test before being reverted -- the same mutation-testing discipline this
  file's own tests were built under.
- The quarantine sweep needed its own isolated database rather than the shared one every
  other test here uses, the same reason the deployment-identity tests do: it is
  system-scoped across every tenant by design, so counting "devices quarantined" against
  the shared database would also count whatever every other test package left behind.

### Working-hours-aware risk scoring
`internal/server/store/tenants.go` (`WorkingHours`/`SetWorkingHours`), `internal/server/api/workinghours.go`,
the Compliance page. Moved from partial to shipped: the schema, the evaluator
(`internal/server/ingest/hours.go`), and `risk.Input.OffHours` already existed and were
already correct — reading them was tested and worked. The gap was narrower than it looked:
`SetWorkingHours` had no caller anywhere, so every tenant was permanently on the shipped
default (09:00–19:00, Monday–Friday, India time) with no way to change it.

- **`GET`/`PUT /api/v1/working-hours`**, readable by every role — the same reason retention
  is: it explains a number on a page an analyst or auditor already reads — and admin-only to
  change, since it is a tenant-wide setting that reweighs every future event, not a
  per-analyst preference. A partial body changes only the fields it names, the same
  discipline `/api/v1/retention` already follows.
- **Shape validation duplicated deliberately, once, at the API boundary.** `SetWorkingHours`
  already refuses a start at or after the end (which would make every hour of every day
  count as outside, quietly adding points to every event in the deployment) and an invalid
  timezone — the handler checks the same three things before calling it, so a caller who
  gets the shape wrong sees 400, and anything `SetWorkingHours` still returns past that
  point can only be the database rejecting a well-formed write, so it goes to the ordinary
  500 path rather than being guessed at.
- **Console:** a Working hours card on the Compliance page, beside Retention — a tenant-wide
  setting an auditor and an admin both have reason to read, not a fleet control, so it lives
  where "what does this deployment do and why" already lives rather than a new page.
- Tested end to end: role gating, a partial body leaving the other fields alone, every
  rejected shape (end before start, end equal to start, an out-of-range days mask, an
  unknown timezone), the audit entry recording both the old and new value, and tenant
  scoping.

### Device groups for scoped policy rollout
`internal/server/store/devices.go` (`ListDeviceGroups`), `internal/server/api/devicegroups.go`,
the Enrollment and Bundles pages. Moved from partial to shipped: groups already threaded
through enrollment tokens, per-group policy bundles, and the agent's own policy fetch --
`POST /api/v1/enrollment-tokens` and `POST /api/v1/bundles/publish` had both accepted a
`device_group_id` since they were written. `CreateDeviceGroup` existed and had no caller
anywhere, so there was no way to make a group to point either of them at: "publish this
policy to the branch laptops only" was built end to end and unreachable.

- **`GET`/`POST /api/v1/device-groups`.** Listing is readable by every role -- neither of
  the two forms it feeds (a new enrollment token, a bundle publish) is itself reachable by
  anything but an admin, so nothing is exposed here that those do not already gate.
  Creating is admin-only and audited, the same class of action as minting an enrollment
  token: a group is provisioning infrastructure, not analyst work.
- **Membership is decided once, at enrollment**, and only there. There is no endpoint that
  moves an already-enrolled device between groups -- consistent with what was already true
  of the schema before this shipped, not a new restriction introduced here.
- **The other end of the same gap, closed alongside it:** `tokenSummary` and
  `createTokenResponse` did not carry `device_group_id` either, so even a token created
  with one had no way to show it back. An admin revisiting the Enrollment page a week later
  would have seen an unlabelled token and no way to tell which group it enrolls into.
- **Console:** an inline "make a new group" control on the Enrollment page next to the
  token form (no separate settings page for what is, today, just a name), a group picker on
  both that form and the Bundles publish action, and group names shown in place of the
  bare "device group" the Bundles page's Scope column used to print.
- Tested end to end: role gating on both endpoints, tenant scoping, the audit entry, and --
  the point of the feature -- that a group made through this endpoint is one an enrollment
  token and a bundle publish actually accept and report back.

### `approve` verdict, scoped to the browser/AI-prompt channel
`internal/server/store/approvals.go`, `internal/server/agentapi/approvals.go`,
`internal/server/api/approvals.go`, `internal/agent/browser/approvals.go`,
`internal/agent/approvals.go`, the console's Approvals page. Moved from partial to
shipped for `ai_prompt` and `browser_upload` only -- not for USB, print, email,
cloud_sync or the kernel-mediated file channel; see below.

`justify`'s question and answer happen on one connection, which is why it could simply
hold the operation and wait. `approve` asks a *different* person on their own schedule,
and nothing in this product can safely stretch a connection for that: the kernel shim's
fail-open deadline is a hard-coded five seconds ([ADR-0004](../adr/0004-agent-safety.md))
and the browser host's own per-request budget is three, both load-bearing safety
properties this feature does not touch. So the design is retry-based, not hold-based: the
endpoint denies the first attempt immediately, without asking anyone or waiting on
anything, and asynchronously files a request (`POST /api/agent/v1/approvals`) that an
operator answers from the console's Approvals queue. A device's later retry of the
identical content is checked against the agent's own local cache of the decision --
refreshed by a background poll, not a live wait -- and either sails through or is denied
again. A decision is cached for five minutes (`browser.ApprovalCacheTTL`); after that, a
fresh attempt files a fresh request rather than trusting a stale grant forever. See
[docs/POLICY_MODEL.md](../POLICY_MODEL.md) section 4a for the full design and why it cannot be
built any other way within the existing latency budgets.

- **Server:** `approval_requests` table (tenant-scoped, RLS), an agent-facing create/poll
  pair scoped to the filing device the same way `device_commands` scopes a command result,
  and a console-facing list/decide pair gated the same as the live device query (any
  non-auditor role may decide; an auditor may only read). Filing the same content twice
  while undecided returns the existing request rather than piling up a duplicate for an
  approver to see; once decided, the same content asked about again gets its own fresh
  request.
- **Agent:** the browser server never makes a network call from inside a request/response
  cycle -- it owns a bounded local cache and a bounded filing queue, and a separate
  background loop, wired into `Agent.Run`, owns every call to the control plane. This is
  the same split `shimLoop`/`browserLoop` already draw between serving a local channel and
  talking to the server, applied to a feature that could not otherwise avoid coupling the
  two.
- **What is *not* covered, and why it stays that way:** USB, print, email, cloud_sync and
  the kernel-mediated file channel have no synchronous caller on the other end to retry and
  no safe way to ask one mid-operation. `policy.Verdict.Blocks()` has never included
  `approve`, so the kernel shim's `Applied && blocks(verdict)` check never matches it on
  those channels -- unchanged by this feature, and closing it for real (should those
  channels instead fail closed when they cannot honour approve?) is still a separate, larger
  decision, not assumed here. What changed: a policy that sets `approve` on one of them used
  to compile and publish fine while silently resolving to **`allow`** -- the verdict an
  author chose doing something other than what they configured, discoverable only by reading
  source. `handleCreatePolicy`/`handleUpdatePolicy`'s shared `validate()` now refuses it at
  publish time instead (`internal/server/api/policies.go`'s `conditionIsApproveSafe`), the
  same argument `conditionIsFeedable` already makes for a selector no endpoint can answer.
  The check mirrors `policy.Condition.eval`'s own node-by-node dispatch -- a condition node
  evaluates exactly one of `All`/`Any`/`Not`/`Channel`/etc, never several combined, so
  reasoning about which channels a rule can fire on has to follow that same priority order:
  an `All` (AND) is safe if any one branch confines it to `browser_upload`/`ai_prompt`; an
  `Any` (OR) is safe only if every branch does, since one unrestricted branch lets the whole
  rule fire through it alone; `Not` is never treated as safe, because negating a channel-safe
  condition does not produce one ("not usb" still matches everything else) and reasoning
  about the general case would need a full boolean expansion this check does not attempt.
  Mutation-tested against both of those AND/OR directions specifically (a mutation that let
  a single restricted `Any` branch count as safe, and one that treated `Not` as safe, were
  each caught by a dedicated test and confirmed to fail without the fix). When this check
  landed the console's guided policy editor did not offer `approve` at all, so it closed the
  gap for the only caller that could reach it, a direct API call; the editor now offers
  every verdict and mirrors this same check in the form (`policyForm.ts`'s
  `documentProblems`), so an author sees the refusal before the request is made.
- Tested end to end: the store layer (dedupe, decide, tenant scoping, the fan-out signal a
  second replica would need, and a concurrency proof -- `TestConcurrentApprovalFilingsForOneKeyCollapseToOneRequest`,
  mutation-tested by removing the `ON CONFLICT` clause and confirming the test fails),
  both HTTP surfaces (role gating, device scoping, audit), and the full browser-channel
  decision path (refuses until filed, does not re-file while pending, records exactly
  one event on a decision either way, a decision on one prompt never answers for
  different content, the cache TTL expiring, the filing queue's bound).

`DecideApprovalRequest` has written `decided_at`/`decided_by`/`note` on every decision since
this feature shipped -- an approver's own justification for approving or denying, and the
fact both `GetApprovalRequest`'s doc comment and `handleSetPolicyEnabled`'s own reasoning
elsewhere treat as load-bearing -- but the only console list, the pending queue, is
hard-filtered to `status = 'pending'`, so a decided request's own record became unreachable
the instant it was made: an approver's note, and who made the call, existed only in
Postgres. `ListDecidedApprovals`/`GET /api/v1/approvals/decided` closes it, resolving
`decided_by` to an email the same way `Device.RetiredByEmail`, `Incident`'s own
`AssignedEmail`/`ResolvedEmail`, and `RetentionSettings.UpdatedByEmail` already are. Open to
every authenticated role, including auditor -- a code-review pass caught that the first
version of this gated it identically to the pending queue
(`investigatorOr403`, auditor excluded), copying that guard without checking whether its
own reasoning actually applied here. It doesn't: `investigatorOr403`'s own doc comment
draws the line at *acting* (deciding, querying a live device), not at reading what already
happened, and `handleListIncidentNotes` already makes the identical read/act distinction
for an incident's own notes ("an auditor's whole job is reading these"). Reviewing whether
approvals were decided soundly is exactly that job, so the fix opens this endpoint rather
than defending the narrower gate. The console's Approvals page now shows a "Recently
decided" table below the queue: outcome, who decided it, and their note, most recently
decided first, visible to every role that can see the page at all. Mutation-tested
at the store layer (breaking the ordering or the email join each fail the corresponding
assertion) and through the actual HTTP envelope. Live-verified against a real running
server: filed a request, denied it through the console's own Deny button with a note,
and confirmed it left the pending queue and appeared in the decided table with the
correct outcome, deciding admin's email, and note.

### `encrypt` verdict
Built (commit 77e44c48, `internal/filecrypt`). An enforced encrypt verdict encrypts the
local file where it is into a `.dssenc` file with the workspace's key, which every enrolled
device holds, so only the workspace's devices open it (`dssone-agent open file.dssenc`).
AES-256-GCM in chunks, bound to the file's header so chunks cannot be reordered or the file
truncated. Without a key on the device the operation is still stopped and the event says
why. An owner can recover a file in the console (Settings › File encryption) with a step-up
and a reason, audited, and rotate the key (older files still open). Encryption for people
outside the workspace is the IRM item under Partial.

### Content Disarm & Reconstruction (CDR)
Detection ships, the sanitiser ships, and it is now wired into a policy verdict: the actual
step between "allow" and "block" this entry originally named.

`internal/cdr.Sanitize` (`dssonectl sanitize -out <file> <file>`) removes the same three fixed
VBA project part names `macros_present` (`internal/detection/macro.go`,
[01-detection-classification.md](01-detection-classification.md)) detects —
`word/vbaProject.bin`, `xl/vbaProject.bin`, `ppt/vbaProject.bin` — from an OOXML zip
container, along with every relationship (`*.rels`) and `[Content_Types].xml` declaration
that references the removed part, using `detection.MacroPartNames` (exported for this
reason, so the sanitiser strips exactly what the detector finds rather than a second,
hand-maintained copy of the same three names). Every other part is copied through
unchanged, byte for byte. A document with no macro project is returned as the same bytes,
untouched — sanitising is only ever a transformation on a document that actually carries
one. Fails closed on anything that is not a well-formed zip, or whose relationship or
content-type parts this package cannot parse: an error, never a same-bytes fallback dressed
up as success. Every part's decompressed size is capped at 100 MiB — found by an adversarial
review pass, not by this package's own test suite: this is a sanitiser whose entire job is
running against untrusted, potentially hostile input, and a small, highly compressed part
that decompresses far past that is exactly what a zip bomb looks like. Refused with an
error, the same fail-closed discipline as a malformed zip.

Live-verified against a realistic hand-built `.docm` (a real document body, a real
`word/_rels/document.xml.rels` relationship to the macro project, a real
`[Content_Types].xml` override), not only the unit suite: `dssonectl scan` reports
`macros_present` before sanitising and reports no matches after; the sanitised file is a
valid zip whose document body is byte-identical to the original, whose relationships file
no longer mentions the macro project while still carrying its unrelated `styles.xml`
relationship, and whose content-types file no longer overrides the removed part while
still carrying its unrelated overrides; and a second, genuinely macro-free document
sanitises to byte-identical output rather than being needlessly rewritten. Mutation-tested:
skipping the part removal, the relationship rewrite, or the content-type rewrite each
independently confirmed to fail a distinct test before being reverted.

`Action.SanitizeAttachment` (`internal/policy/model.go`) is `redact_content`'s counterpart
for a whole-file rewrite rather than a text-span mask: a policy already matching on
`macros_present` (`{"data": {"detector": "macros_present"}}`) sets it alongside any verdict,
and the decision loop (`internal/agent/decision/loop.go`) runs `cdr.Sanitize` on the
observation's inline bytes when it does, gated on `cdr.Sanitize`'s own `stripped` return
rather than on "something matched" -- a document can trip an unrelated detector without
carrying a macro, and only Sanitize's own answer says definitively whether there was a
macro part to remove. Composes with the verdict the same way redaction does: a Block paired
with this stops nothing that disarming alone cannot make safe, and lets the disarmed copy
through instead.

Narrower than `redact_content` in one respect and for the same underlying reason: only the
`browser_upload` channel can act on it, refused at publish time
(`conditionIsChannelSafe`, `internal/server/api/policies.go` -- the same tree-walk
`approve`'s own channel check already needed, now shared by all three). Rewriting what leaves
the endpoint needs a synchronous caller to hand the rewritten bytes back to before the
request continues, and browser_upload is the only channel where that caller is also the one
carrying a whole file rather than typed or pasted text -- `ai_prompt` shares the same
synchronous machinery but the browser extension only ever classifies a file picker or drop
zone as browser_upload, never as ai_prompt, so a macro-bearing document never actually
arrives on that channel. A file already on a USB drive, in an email, or synced to cloud
storage has nowhere synchronous to send a disarmed copy back to -- the same limitation that
confines `redact_content` to `ai_prompt` and `browser_upload` (`redactSafeChannels`, the same
file), the two channels where the browser extension's synchronous host actually answers:
`ai_prompt` for a typed prompt, `browser_upload` for a paste, since
`web/extension/content.js`'s own paste listener reports every paste as kind `"paste"`
regardless of which editable field received it -- an AI chat box included -- and
`internal/agent/browser/server.go`'s `observe()` maps that kind to channel `browser_upload`,
not `ai_prompt`. Scoping `redact_content` to any other channel (`usb`, `email`, `cloud_sync`,
`print`, or an unrestricted condition that could still match one of them) is now refused the
same way an unsafe `sanitize_attachment` or `approve` scope already was, closing the one gap
this paragraph used to name `redact_content` as still having.

Caught by review before this shipped: the first version wired the agent and the native
`browser.Server.Handle` correctly, but never touched `web/extension/content.js` -- the
`change` listener that actually decides what gets attached checked `answer.reason` for
`"warn"` and `!answer.allow` and nothing else, so a `"sanitized"` answer with the disarmed
bytes attached was computed, sent over the wire, and then silently discarded: the original,
still macro-bearing `File` object was reattached to the input regardless. The redact path's
own paste and prompt handlers already branch on `reason === "redacted"` to swap in the
masked text; the upload handler had no equivalent branch for `"sanitized"`. Fixed to build a
replacement `File` from the decoded bytes (`decodeSanitizedBytes`, binary-safe unlike
`decodeRedacted`, which runs its result through `decodeURIComponent` and would corrupt a
disarmed `.docm`) and attach that instead, the same shape the paste handler already uses for
its own rewrite. Also refused at publish time: a policy setting both `redact_content` and
`sanitize_attachment` on the same rule, since `Handle` checks redaction first and returns on
the first hit, so the sanitize outcome would silently never apply.

Mutation-tested at the decision-loop layer (a macro-bearing browser upload is disarmed and
no longer names the removed part; a file-channel observation with the same policy produces
no rewrite; a policy-author-clean document produces no rewrite despite Sanitize succeeding,
proving the gate is `stripped` and not merely "no error"), at the browser-channel layer
(`ReasonSanitized`, the disarmed bytes base64-encoded onto the wire, and the kill switch
suppressing the rewrite the same way it already suppresses redaction), at the extension
layer against a real DOM (the disarmed file, not the original, ends up on the input; an
unrelated `"allowed"` verdict leaves the original file untouched), and at the publish-time
channel check across every unsafe channel and every shape a condition tree can take --
`redact_content`'s own channel check alongside it (`policy_redact_channel_test.go`), refused
on `usb`/`email`/`cloud_sync`/`print`/no-channel/a mixed safe-and-unsafe condition/a negated
safe channel, accepted confined to `ai_prompt` alone, `browser_upload` alone, or both, and
confirmed by reverting the check to reproduce every refused case silently publishing instead.
A
macro project's own dependent parts (an ActiveX control, a UserForm's binary resources,
`word/vbaData.xml`) are not traced and removed — the same "fixed part names, not exhaustive"
scope the detector's own comment already states, carried into sanitising. PDF JavaScript
removal is not attempted; PDF and archive content remain out of scope of the whole pipeline
the same way they are for detection — there is no text-extraction step yet for any format,
so a `.docm` inside a `.zip` is invisible to both the detector and this sanitiser today.
Server-side visibility, the gap this paragraph used to name, is now closed: `VerdictSummary`
(`internal/protocol/event.go`) carries `Redacted` and `Sanitized`, set in the decision loop's
`result()` (`internal/agent/decision/loop.go`) from the same gates that decide whether
`redactedContent`/`sanitizedContent` are non-empty -- never from the policy's
`RedactContent`/`SanitizeAttachment` fields alone, which stay true even when there was
nothing to mask or no macro part to strip. Migration 0043 adds both columns to `events`;
`ingest.Service` copies them into `store.IncomingEvent` the same way `Enforced` already is,
and `ListEvents` selects them back out. The console shows it: Events.tsx and Incidents.tsx's
event timeline print "content redacted" / "attachment sanitized" next to the verdict, so an
auditor sees not just that `redact_content` or `sanitize_attachment` matched but whether the
content that actually left the endpoint was rewritten first.

### Channel support
Policies → Channels lists each channel and, for Windows, macOS and Linux,
whether the endpoint can block, warn, justify, redact, or only record.
The policy editor reads the same table before save and says when the
chosen verdict is record-only or not available. The table does not add
enforcement.

### Context conditions: time, network, location, risk, compliance, owner
Added December 2026 (PRD 3.2, migration 0490). Six condition types, validated by the API,
compiled into the signed bundle, evaluated on the device and replayed by the simulator:
business hours and weekly windows (device-local time); on or off the corporate network
(subnets, DNS suffixes or a VPN interface, decided by the agent from its own interfaces);
site and country of the matched corporate subnet (no GPS); the person's risk band; device
compliance (disk encryption, agent health, OS patched within N days); and the file's owner
or owning department. An unknown fact satisfies no condition. Events record the context they
were decided in, so a replay agrees with the endpoint. Settings › Policy context.

### Conflict detection and scheduled activation
Added December 2026 (PRD 3.1). Saving a policy warns (never blocks) when a rule can never
decide because a broader, stricter rule always wins, or when two rules with the same scope
disagree; the Policies list tags them. A policy can carry `active_from` and `active_until`,
honoured on the device's clock even offline.

### True file type
Added December 2026 (PRD 37). The type a file's bytes show, from a closed vocabulary, and
whether the name claims another type (`file: {true_type, disguised}`), evaluated on the
device and shown on events and incidents.

## Partial

### Persistent file encryption / IRM
Stay `[~]`. The `encrypt` verdict above protects a file for the workspace's own devices.
What is not built is the rest of IRM: a file that travels to someone outside the workspace,
stays revocable and logs every open. Needs: an encryption format the recipient's own tooling can open (or a
lightweight viewer this product ships), a key-revocation mechanism tied to the tenant's
existing KMS/PKI infrastructure ([11-platform-deployment.md](11-platform-deployment.md)
already has the envelope-encryption primitives this would build on), and an access log
every open reports back to the control plane. Deliberately not started as a subsystem.

## Related pillars

- [01-detection-classification.md](01-detection-classification.md) — what a policy
  condition matches against
- [03-ai-native-dlp.md](03-ai-native-dlp.md) — the AI-prompt channel `redact_content`
  currently has an observable effect on
- [05-incident-response-risk.md](05-incident-response-risk.md) — what a policy's verdict
  and `create_incident` flag feed into
