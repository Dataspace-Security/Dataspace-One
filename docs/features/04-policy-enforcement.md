# Policy & enforcement

How a matched observation turns into an outcome on the endpoint. This is the pillar with
the most `[~]` partial items in the whole catalogue — several verdicts are declared,
validated, and even spooled with priority, with no behaviour behind them yet, which is
exactly the pattern this repository's own roadmap keeps finding and fixing one unit at a
time.

## Status

| Status | Items |
| --- | --- |
| Shipped | 5 |
| Partial | 4 |
| Not started | 2 |

## Shipped

### Versioned, signed policy bundles
`internal/server/bundle`, `internal/policy`. Compiled server-side, signed with a
per-tenant Ed25519 key, distributed by long-poll. Anti-rollback: an agent rejects any
bundle older than the one it holds. See [docs/POLICY_MODEL.md](../POLICY_MODEL.md) for the
full distribution pipeline and the reasoning behind each detail it pins down (tenant-wide
version counters, sign-what-you-store, a group with no bundle falling back to the
tenant-wide one).

### Simulation
`internal/server/simulate`. Replay a candidate policy against stored events before
publishing it, so "would this have fired on last month's traffic" is answerable before a
rule goes live rather than after it causes an incident.

### Verdicts: allow, log, warn, justify, block, quarantine
Enforced and tested, each with real behaviour on the endpoint. `justify` is, per
POLICY_MODEL.md, the most commercially valuable and the one most products do badly — it
gives enforcement without help-desk load, and generates exactly the audit trail a
DPDP/RBI auditor wants.

### `redact_content` as a composable modifier
Covered in full in [03-ai-native-dlp.md](03-ai-native-dlp.md) and
[docs/POLICY_MODEL.md](../POLICY_MODEL.md), section 7. Composes with an existing verdict
rather than adding a seventh one.

### Kernel enforcement shim
`internal/agent/verdict`, designed in ADR-0004. Fail-open by design: the shim knows how to
intercept an operation and apply a returned verdict with a hard timeout, and contains no
policy logic itself. Compiled and vetted for Windows, not yet executed — see
[docs/AGENT.md](../AGENT.md#verification-status).

## Partial

### `approve` verdict
In the schema (`policy.Approve`) and validated server-side (`internal/server/api/policies.go`),
spooled at high priority (`internal/agent/spool/spool.go`). No approval-queue
implementation — nothing holds an operation pending a human approver's decision, and there
is no timeout-to-deny behaviour despite the intent described in
[docs/FEATURES.md](../FEATURES.md).

### `encrypt` verdict
Same status as `approve`: in the schema, validated, spooled, unimplemented. This is the
persistent file encryption / IRM item below — a named verdict waiting for the subsystem
that would give it meaning.

### Staged rollout with an enforcement-capability gate
`internal/server/rollout`. Shipped and genuinely careful — the rollout promoter checks
`verdict.Server.ShimAttached`, not just crash/timeout rates, so a ring whose devices have
no kernel shim attached cannot be promoted on the strength of nothing having gone wrong
(nothing was blocked, so nothing could go wrong blocking). What is not yet proven the same
way: the rollout promoter's own row lock and the quarantine sweep have no concurrency test,
unlike the audit log, bundle publish, and enrollment-token redemption, which do.

### Working-hours-aware risk scoring
The schema and evaluator both exist and ingest reads the stored value correctly. `[~]`
because `SetWorkingHours` has no caller from the console — every tenant is permanently on
the shipped default (09:00–19:00, Monday to Friday, India time) regardless of the bank's
actual hours or timezone.

### Device groups for scoped policy rollout
Threads through enrollment tokens, per-group policy bundles, and the agent's own policy
fetch — genuinely built end to end on the data-model side. `[~]` because
`CreateDeviceGroup` has no caller anywhere: there is no way to make a group to publish a
bundle to, so "publish this policy to the branch laptops only" is unreachable despite being
fully wired underneath.

## Not started

### Persistent file encryption / IRM
Wrap a file so it travels but stays revocable and access-logged, turning "block" into
"allow, but controlled" — the single feature most likely to raise business-user adoption of
DLP, and currently just the named, unimplemented `encrypt` verdict above. Needs: an
encryption format the recipient's own tooling can open (or a lightweight viewer this
product ships), a key-revocation mechanism tied to the tenant's existing KMS/PKI
infrastructure ([11-platform-deployment.md](11-platform-deployment.md) already has the
envelope-encryption primitives this would build on), and an access log every open reports
back to the control plane.

### Content Disarm & Reconstruction (CDR)
A step between "allow" and "block": strip active content (macros, embedded objects,
scripts) from a file and let a sanitised copy through, the way `redact_content` handles
text. No code. Distinct from redaction because the risk here is executable content, not a
readable identifier — needs a per-file-type sanitiser (Office OOXML macro stripping, PDF
JavaScript removal) rather than a text-span replacement.

## Related pillars

- [01-detection-classification.md](01-detection-classification.md) — what a policy
  condition matches against
- [03-ai-native-dlp.md](03-ai-native-dlp.md) — the one channel `redact_content` currently
  has an observable effect on
- [05-incident-response-risk.md](05-incident-response-risk.md) — what a policy's verdict
  and `create_incident` flag feed into
