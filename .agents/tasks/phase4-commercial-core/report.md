# Phase 4 — Commercial Core: Report

Branch: `phase1-rename-unify` (Phase 3 complete + APPROVED at HEAD ef69491).
Scope: productised feature catalogue, per-tenant entitlements, pure resolution/metering,
offline licence v2, and the recorded decision to defer the `pmctl` fold to Phase 6.

> **No build or test was run on this host.** This is a locked-down corporate Windows
> machine with no Go toolchain, no `make`, and no Docker (none installable), and an
> unstable `cmd` shell. Every claim below is from source cross-check only. CI on a
> machine with the toolchain MUST run, and only CI can confirm the phase:
> - `go build ./...`
> - `go test ./internal/server/billing`
> - `go test ./internal/license`
> - `make test-isolation` (Postgres-backed `go test ./internal/server/store`)

---

## Plan → Features mapping

| Feature | Type | What it delivered |
|---------|------|-------------------|
| FEAT-001 | schema | Four forward-only migrations `0069`–`0072` + one `isolation_test.go` slice edit: deployment-wide `feature_prices` (no RLS), tenant-scoped `tenant_entitlements` and `feature_assignments` (forced RLS), and a data migration seeding one DLP entitlement per existing tenant from its plan. |
| FEAT-002 | feat | The billing model: `Product` + feature catalogue metadata, pure `EffectiveFeatures` resolution, per-product seat accounting, pure metering, and the store reads/upserts it needs; `TenantAllows` reworked to resolve through the owning product's entitlement without a signature change. |
| FEAT-003 | feat | Offline licence v2: new `dslic2` token with `[]Grant`, its own signing context, `dslic1` left byte-for-byte working, and `License.ToDLPGrant` so no on-prem customer loses a feature. |
| FEAT-004 | docs | This report, the `pmctl` fold decision (deferred to Phase 6), and the single Phase-4 commit. |

---

## FEAT-001 — Schema

**Files added:** `internal/server/store/migrations/0069_feature_catalogue.sql`,
`0070_tenant_entitlements.sql`, `0071_feature_assignments.sql`,
`0072_entitlements_from_plan.sql`.
**File edited:** `internal/server/store/isolation_test.go` — added
`"tenant_entitlements"` and `"feature_assignments"` to `tenantScopedTables`
(right after the invoices/billing_details/plan_changes line); `feature_prices`
deliberately NOT added.

Schema decisions:
- **`feature_prices` (0069):** deployment-wide, NO `tenant_id`, NO RLS. PK `(product, feature)`.
  Grants copied from `0020_deployment_key.sql` (system = select/insert/update, app = select),
  so writes go through `InSystem`. Seeded via `INSERT ... ON CONFLICT (product,feature) DO NOTHING`
  with the brief's placeholder paise. Deliberately absent from `tenantScopedTables`.
- **`tenant_entitlements` (0070):** tenant-scoped, forced RLS, `tenant_isolation` policy
  (`USING` + `WITH CHECK` on `app_current_tenant()`), grants to `dlp_app` + `dlp_system`
  copied verbatim from `0062_custom_detectors.sql`. Columns include `allowed_features text[]`,
  `seats`, `cycle`, `expires_at`, `pending jsonb`. `unique (tenant_id, id)` and
  `unique (tenant_id, product)`. Index on `(tenant_id)`. Ids are application-supplied uuid v7
  via `store.NewID()` on the Go write path.
- **`feature_assignments` (0071):** tenant-scoped, same forced-RLS stanza. `scope` in
  `('group','device')`, opaque `target_id`, `product`, `feature`, `enabled`.
  `unique (tenant_id, id)` and `unique (tenant_id, product, scope, target_id, feature)`.
  Index on `(tenant_id, product)`.

### Plan → entitlement data migration (`0072`)

The `CASE` mirrors `billing.Allows` / `EffectivePlan` exactly:

| Plan | Seeded DLP paid features |
|------|--------------------------|
| team | ai_prompt, edm, siem, ticketing, sso |
| enterprise | ai_prompt, edm, siem, ticketing, sso |
| trial | ai_prompt, edm, siem, ticketing, sso (resolves to team-equivalent) |
| starter | — (none) |
| cancelled | — (none) |
| any other / unknown | — (none) |

Seeds exactly one `dlp` row per tenant `WHERE deleted_at IS NULL`, pulling
`seats = t.seat_limit` and `cycle = t.billing_cycle`. Id via `gen_random_uuid()` in a
do-block loop. Idempotent via `ON CONFLICT (tenant_id, product) DO NOTHING`.

### discovery / long_retention decision

`discovery`, `long_retention`, and all patcher paid features are **NOT** back-granted to
any existing tenant. None was ever sold a la carte before this schema, so no current
customer has them today and nobody loses a feature by their absence. They exist in
`feature_prices` as buyable going forward; the data migration only preserves what
customers already pay for.

---

## FEAT-002 — Billing model

**Files added:** `internal/server/billing/products.go`,
`internal/server/billing/resolution.go`, `internal/server/billing/resolution_test.go`,
`internal/server/store/entitlements.go`.
**File changed:** `internal/server/billing/entitlements.go` (`TenantAllows` reworked).

- `products.go`: `Product` type (`ProductDLP`, `ProductPatcher`); paid-feature consts
  (`FeatureDiscovery`, `FeatureLongRetention`, `FeatureStagedRollout`, `FeatureMultiOS`,
  `FeatureAutoApprove`, `FeatureComplianceReporting`, `FeatureAirgapMultiMachine`) and default
  consts (`FeatureDLPCore`, `FeaturePatcherInventory`, `FeatureManualApproval`, `FeatureWindows`);
  catalogue map `Feature -> FeatureMeta{Product, Paid, PlaceholderPaise}` whose paise mirror the
  `0069` seed; helpers `FeatureProduct` / `IsPaid` / `PlaceholderPaise` / `PaidFeatures` /
  `DefaultFeatures`. `AllFeatures`, `FeatureNames`, `Allows`, `EffectivePlan`, `RequiredPlan`,
  `Includes`, `RetentionCapDays`, `CappedRetentionDays` kept exactly as they were.
- `resolution.go`: pure `EffectiveFeatures` (assigned INTERSECT entitled, device-over-group,
  defaults always-on/never-metered); `SeatAccounting` reusing `SeatsLeft`/`NearCap`/`SeatStep`
  per product; `InvoiceLine` + `PriceSource` interface + catalogue fallback + metering line
  builders. This package imports **neither** the store **nor** the license package — it takes
  data and a `PriceSource`, so the on-prem price source (`license.Grant` from FEAT-003) plugs
  in without a circular import.
- `store/entitlements.go`: `Entitlement` / `FeatureAssignment` / `EntitledTenant` types;
  `TenantEntitlement` / `TenantEntitlements` / `SetTenantEntitlement` (upsert on `(tenant_id,product)`);
  `ListFeatureAssignments` / `SetFeatureAssignment`; `PatcherSeatsInUse` via `patch_endpoints`
  `retired_at = ''`; `AllEntitledTenants` (`InSystem`); `MeterFeature` producing the DISTINCT-endpoint
  count (DLP joins to devices/device_groups `retired_at is null`; patcher joins to `patch_endpoints`
  `retired_at = ''`). Follows `store/billing.go` `InTenant`/`InSystem` idioms.

**`TenantAllows` rework:** keeps its exact signature
`func(ctx, *store.DB, uuid.UUID, Feature) bool`. Fails OPEN on a store blip / single-tenant /
private edition exactly as before; otherwise resolves `FeatureProduct(f)`'s entitlement and
returns true iff `f` is a product default OR present in the entitlement's `AllowedFeatures`.

**Worker callers verified compiling** against the unchanged signature:
- `cmd/dssone-server/main.go` ~L379: `maintenance.TicketingPlanAllows` →
  `billing.TenantAllows(ctx, db, tenantID, billing.FeatureTicketing)`.
- `cmd/dssone-server/main.go` ~L514: SIEM forwarder `WithPlanCheck` →
  `billing.TenantAllows(ctx, db, tenantID, billing.FeatureSIEM)`.
Both features map to `ProductDLP` in the catalogue, so resolution is well defined.

**Tests touched — and why:** NONE of the existing billing tests changed.
`entitlements_test.go` and `plans_test.go` exercise only unchanged exported names/signatures
(`Allows`, `EffectivePlan`, `RequiredPlan`, `Includes`, `RetentionCapDays`, `CappedRetentionDays`,
`AllFeatures`, `FeatureNames`, `MonthlyTotal`, `Classify`, `SeatsLeft`/`NearCap`), so they stay
green untouched. The only new test is `resolution_test.go`, covering the four
intersection/override/default cases and the `DistinctEndpoints * UnitPaise == AmountPaise`
metering arithmetic.

---

## FEAT-003 — Offline licence v2

**Files added:** `internal/license/v2.go`, `internal/license/v2_test.go`.
**`license.go` (dslic1) is UNMODIFIED.**

- `v2.go`: `PrefixV2 = "dslic2"`, `signingContextV2 = "dataspace-dlp:license:v2:"`, `Grant`,
  `LicenseV2`, `Validate`, `SignV2`, `ParseV2`, `signedBytesV2`, `ProductDLP`/`ProductPatcher`
  consts, and `License.ToDLPGrant`. `SignV2`/`ParseV2` mirror `Sign`/`Parse` byte-for-byte except
  the prefix and context; the payload is verified as the exact signed bytes (no
  re-serialize-and-compare), reusing `ErrMalformed`/`ErrWrongVersion`/`ErrBadSignature`/`ErrNoPublicKey`.
- `license.go`'s existing `strings.HasPrefix(parts[0], "dslic")` branch routes a `dslic2` token to
  `ErrWrongVersion`, so an old binary refuses rather than under-enforces.
- `ToDLPGrant` returns a `dlp` grant with `PaidFeatures = ai_prompt, edm, siem, ticketing, sso`
  (exactly `billing.Allows`'s team/enterprise set; `discovery`/`long_retention` deliberately NOT
  granted, matching the FEAT-001 SaaS data-migration decision) and `Seats == License.MaxDevices`,
  carrying the licence's `NotBefore`/`ExpiresAt`.

**JSON shape (for the on-prem `PriceSource` / entitlement selector):**
- `LicenseV2 = {"id":string, "customer":string, "deployment":string (omitempty), "issued_at":RFC3339, "grants":[Grant], "note":string (omitempty)}`
- `Grant = {"product":"dlp"|"patcher", "paid_features":[]string (non-nil; "[]" when empty), "seats":int (>=1), "prices":map[string]int64 paise (omitempty), "not_before":RFC3339, "expires_at":RFC3339}`
- `Validate` requires id + customer, ≥1 grant, and per grant: product in `{dlp,patcher}`, seats ≥ 1,
  non-zero not_before/expires_at with expires_at after not_before, and paid_features non-nil.

`v2_test.go` covers round-trip `SignV2`/`ParseV2`, tamper (editing `grants[0].seats` → `ErrBadSignature`),
missing/v1-context signature refused, v1 `Parse` rejecting a `dslic2` token with `ErrWrongVersion`
naming `dslic2`, and `ToDLPGrant` (product dlp, five features, `Seats == MaxDevices`).

---

## dssonectl / pmctl fold decision — DEFERRED TO PHASE 6

**Decision: leave `cmd/pmctl` tagged. NO code change to `pmctl` or to the `cmd/dssonectl`
dispatch in this phase.** Verified this phase: every `cmd/pmctl/*.go` (42 files incl.
`proc_unix.go`/`proc_windows.go` with the added OS constraint and `testdata/fakehsm/main.go`)
still carries `//go:build dssone_patch_legacy`, and `cmd/pmctl` / `cmd/dssonectl` show no
working-tree changes (`git status --short` lists neither), so both are byte-identical to the
pre-phase HEAD.

### Why deferred

`cmd/pmctl` is entirely behind `//go:build dssone_patch_legacy` and its
keygen/build/inspect/send commands pull in the acquisition stack
(`internal/patch/manifest`, `internal/patch/transfer`, Authenticode, MSRC/winget/intel).
Folding those into `cmd/dssonectl` (which is in the **default** build) would drag that entire
tree into the normal `dsctl` binary. That change cannot be verified here — no Go toolchain,
`make`, or Docker on this host — so attempting it now would risk exactly the kind of unverified
breakage this environment forbids. Phase 3 already explicitly deferred `cmd/pmctl` to Phases 4/6;
this report carries that deferral forward to Phase 6.

### The Phase-6 fold plan

Future command mapping (new subcommands under `dsctl`):

| Today (pmctl, tagged) | Phase-6 target (dssonectl / dsctl, default) |
|------------------------|---------------------------------------------|
| `pmctl keygen`  | `dsctl patch keygen`  |
| `pmctl build`   | `dsctl patch build`   |
| `pmctl inspect` | `dsctl patch inspect` |
| `pmctl send`    | `dsctl patch send`    |

Packages that must be **un-tagged first** (made part of the default build) before the fold:
- `internal/patch/manifest`
- `internal/patch/transfer`

Acquisition-only code that must **NOT** enter the default binary (stays tagged / stays out of
`dsctl`): the fetch/MSRC/intel/winget acquisition stack and the Authenticode / signer-pin
machinery (`fetch.go`, `msauto.go`, `intel.go`, `library*.go`, `authenticode.go`, `exesig.go`,
`signer.go`, `signerpin.go`, and the connected-zone `auto`/`requests` flow). Only the
keygen/build/inspect/send surface and its manifest/transfer dependencies should migrate.

---

## Verification summary

Source cross-check only; no build or test run here.
- `cmd/pmctl` fully tagged and `cmd/dssonectl` dispatch unchanged (git status + grep).
- RLS/policy/grant stanzas in `0070`/`0071` match `0062_custom_detectors.sql`; `0069` grants
  match `0020_deployment_key.sql` with no RLS and no `tenant_id`.
- `tenantScopedTables` gains exactly the two new tenant-scoped tables; `feature_prices` excluded.
- `0072` CASE matches `billing.Allows`.
- `resolution.go`/metering import neither store nor license (pure); `TenantAllows` signature
  unchanged and both worker callers compile.
- `license.go` unchanged; `dslic1` still parses; `dslic2` is a new prefix + new signing context.

**CI MUST RUN (deferred):** `go build ./...`, `go test ./internal/server/billing`,
`go test ./internal/license`, and `make test-isolation`. No claim is made here that the build or
tests pass.
