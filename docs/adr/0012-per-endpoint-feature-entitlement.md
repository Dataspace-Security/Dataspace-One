# ADR-0012: Per-endpoint feature entitlement (a-la-carte commercial model)

**Status:** accepted · **Date:** 2026-10-31

## Context

Dataspace One sells two products, endpoint DLP and Patcher, and customers will not buy
them in one fixed bundle. A bank may want DLP on every endpoint and patching on a subset;
another may want patching only. A per-seat flat licence cannot express that, and gating
features by edition flags in code would make every commercial change a release.

## Decision

Commercial entitlement is data, not code:

- A catalogue of **Products** and **Features** (patcher features include `staged_rollout`,
  `multi_os`, `auto_approve`, `compliance_reporting`, `airgap_multi_machine`; the
  defaults are `inventory`, `manual_approval` and `windows`).
- **Entitlements** grant features to a tenant; **Assignments** attach them to individual
  endpoints.
- **Per-endpoint metering** records which endpoints hold which features.
- For private (licensed, single-tenant) deployments the signed `dslic2` licence is the
  authority on entitlement and prices, not a live catalogue.
- `billing.EffectiveFeatures` resolves what one device is entitled to, and the result
  rides in the signed policy bundle to the agent (see
  [ADR-0011](0011-one-agent-two-capabilities.md)).
- A superadmin plane under `/api/v1/platform/*`, behind `platformAuthorized`, manages the
  catalogue and entitlements. It is audited (`platform_audit`) and has per-feature kill
  switches (`feature_kill_switches`).

## Consequences

- A commercial change (new feature, new bundle of features) is a catalogue change, not a
  code release.
- The effective feature set is computed in one place, so the console, the server and the
  agent cannot disagree about it.
- The superadmin plane is a new high-privilege surface. It is gated by a platform admin
  token and audited; the token must be provisioned deliberately.
- Price and entitlement accuracy now depend on the licence format and the metering being
  correct, which is billing-adjacent and needs review before any customer is invoiced from
  it.

**UNVERIFIED:** none of the commercial core, the superadmin plane, the migrations behind
it, or the licence verification has been built or run on this branch. Prices and
metering have not been reconciled against any real invoice. Deferred to CI and a billing
review.

## Alternative rejected

**Edition flags compiled in (Standard / Enterprise builds).** Simple and needs no
catalogue. Rejected because it cannot express per-endpoint a-la-carte purchase, turns
every commercial change into a build, and makes the private edition's licence unable to
carry the entitlement the customer actually bought.
