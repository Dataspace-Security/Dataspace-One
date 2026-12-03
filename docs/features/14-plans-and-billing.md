# Plans & billing

What a workspace pays for, how much of it is in use, and every invoice so far. A ledger
with a plan catalogue in front of it and a seam behind it for a payment processor.

**There is no payment processor.** Nothing here charges a card, and nothing stores one.
The provider interface in `internal/server/billing/provider.go` has one implementation,
`Manual`, which records every invoice as *open* -- owed, to be settled by finance against
the invoice number -- and collects nothing. The console says so on the payment-method
card; this page says so here. A gateway, when one is contracted, attaches behind that
interface; the ledger does not change shape for it.

## Status

| Status | Items |
| --- | --- |
| Shipped | 7 |
| Partial | 0 |
| Not started | 4 |

## Shipped

### Plan catalogue and arithmetic
`internal/server/billing/plans.go`. Three plans as data -- Starter (₹60/device/month,
₹50 billed yearly, up to 50 devices), Team (₹110 / ₹92, unlimited), Enterprise (priced
per contract) -- and the pure functions over them: `MonthlyTotal(plan, cycle, seats)`,
`Classify(from, to)` for upgrade-versus-downgrade, the near-cap rule (ten seats or fewer
left). Prices are paise, as `int64`; the tests pin the board's numbers so a price edit is
a deliberate change to a test.

### The ledger
Migration `0054_billing.sql`. Five plan columns on `tenants` (`region`, `plan`,
`trial_ends_at`, `seat_limit`, `billing_cycle`; shared with the workspaces work, added
`if not exists`) plus `pending_plan`, `period_ends_at`, `cancel_at_period_end`. Three
tenant-scoped, RLS-forced tables: `invoices` (numbered `INV-<year>-<nnnn>` per tenant per
year, under a row lock so two issued in the same instant cannot collide), `billing_details`
(legal name, GSTIN, invoice address, PO number, payment method), `plan_changes` (every move
between plans, by whom and why, including the ones the sweep makes). Store methods are in
`internal/server/store/billing.go`.

### The API
`internal/server/api/billing.go`. Reads are open to owners, admins and auditors -- what
the workspace pays for is a governance fact. Changing the plan and cancelling are the
owner's alone (an admin gets 403); adding seats and saving details are an admin's.

| Method & path | Role | Does |
| --- | --- | --- |
| `GET /api/v1/billing` | owner, admin, auditor | Plan, cycle, seats `{used, limit, left, near_cap}`, pending plan, `trial_of` (the plan a trial was started for, while `plan` is `trial`; `pending_plan` is null then), period and trial ends, totals in paise, details, payment method (with the provider's name), the catalogue |
| `POST /api/v1/billing/plan` `{plan, cycle}` | owner | Upgrade: applies now, starts a new period today, issues its invoice through the provider, audits `billing.plan_change`. From a trial, any plan -- including `trial_of` -- is a conversion: applies now, clears `pending_plan`, the plan-history reason is `trial converted` and the audit carries `trial_of`. Downgrade: sets `pending_plan`, audits `billing.plan_schedule`. Enterprise: answers `contact_sales`, audits `billing.contact_sales`. |
| `POST /api/v1/billing/seats` `{add}` | admin | Raises `seat_limit`; refuses past Starter's 50. Audits `billing.seats_add`. Not invoiced: the seats go on the next period's invoice. |
| `POST /api/v1/billing/cancel` `{reason}` | owner | Reason required (400 without). Sets `cancel_at_period_end`, audits `billing.cancel` with the reason, emails every owner; says "email not configured" when there is no relay. |
| `POST /api/v1/billing/keep` | owner | Undoes a cancellation. Audits `billing.keep`. |
| `PUT /api/v1/billing/details` | admin | Legal name, GSTIN, invoice email, PO number, payment method. `card` is refused (no provider); `invoice` only on yearly Team or Enterprise. Audits `billing.details_update`. |
| `GET /api/v1/billing/invoices` | owner, admin, auditor | The ledger, newest first |
| `GET /api/v1/billing/invoices.csv` | owner, admin, auditor | The same as a file; amounts in rupees with two decimals. Audits `billing.invoices_export`. |

### Period-end sweep
`internal/server/billing/transition.go` is the rule -- at period end a cancellation wins
over a pending plan, a pending plan takes effect, otherwise the plan renews; the period
rolls forward from the boundary, not from when the sweep noticed -- proven without a
database in `transition_test.go`. `sweep.go` applies it hourly to every tenant whose
`period_ends_at` has passed, records the plan change and issues the new period's invoice
through the provider. Started from `cmd/dssone-server/main.go`; safe on every replica.

### Console page
`web/console/src/pages/Billing.tsx` at `/billing`, under Organization as "Billing & plan".
Near-cap warning with a one-click "Add 50 seats"; the current-plan card with the usage bar
and four tiles (seats, retention from `/api/v1/retention`, region, period end); the
change-plan panel with a monthly/yearly segmented control and three plan cards whose
buttons say what the server will do (Upgrade now / Downgrade at period end / Talk to
sales); an inline cancel confirmation that demands a reason; the invoice table with CSV
export; the payment-method card and billing-details form. Pure rules -- Indian digit
grouping (₹13,80,000), the near-cap rule, upgrade-versus-downgrade -- live in
`src/lib/billing.ts` with tests.

### Plan entitlements
`internal/server/billing/entitlements.go` is the rule; the API, the workers and the
console apply it. What a workspace has is its *effective* plan: a trial has the
entitlements of the plan it is a trial of (`pending_plan`, Team when none was recorded); a
paid plan's scheduled downgrade changes nothing until the period ends. Cancelled and
unknown plans include nothing. **The private edition is never plan-gated** -- it is
licensed, not billed, and its `trial` is a column default -- so every check below is
skipped when `-tenancy single`.

| Feature | Starter | Refused with 402 | What a downgrade leaves |
| --- | --- | --- | --- |
| AI-prompt rules | no | a rule naming `ai_prompt`/`ai_response`, at save and enable; publishing while one is enabled (names the rules) | rules kept, must be turned off before the next publish |
| EDM datasets | no | upload; a rule on a dataset | datasets kept and deletable; same publish rule |
| SIEM export | no | switching a destination on; a test event | destination kept; the forwarder pauses it ("Paused: SIEM export is on the Team plan"), cursor held so an upgrade delivers what was held |
| Ticketing | no | switching a destination on; filing a ticket | destination kept; the escalation sweep does not auto-file |
| SSO | no | setting up or changing the provider | **an existing provider keeps signing people in** -- taking it away could lock a company out |
| Retention | 30 days | -- | the sweeper caps events and evidence at 30 days; **incidents are never cut by a plan**; if the plan cannot be read, no cap |

Rules that name no channel still see AI events, and a clipboard rule still sees a paste
into an AI app: those are Starter's channels, and gating them would open a hole. The 402
body is `{error, feature, required_plan, request_id}`. `GET /api/v1/account` carries
`features` and `retention_cap_days`; each catalogue plan carries `includes` and
`retention_cap_days`. The console shows an "on the Team plan" notice on Datasets, SIEM,
Ticketing and Sign-in settings, skips the AI starter in onboarding, and the plan picker
confirms every change first -- the invoice amount, trial days given up, no credit for a
paid period, and, on a move down, what stops and what is deleted.

SCIM and audit export (listed on Enterprise) do not exist yet, so there is nothing to gate.

### Invoice documents
`GET /api/v1/billing/invoices/{id}/pdf` draws one ledger row, and its metered lines, as a PDF. Owners, admins and auditors can read it. Another workspace's id is not found. An analyst is refused. The list puts that path in `pdf_url` when the column is empty, and the Billing table links it. The PDF names the invoice number, the seats, the amount and the legal name. It does not add a tax line, because the ledger records none. Nothing is stored as a file; the document is drawn when it is requested.

## Not started

- **A payment processor.** See the top of this page. `billing.Provider` is the seam.
- **Proration.** An upgrade starts a new period today and invoices the whole of it; seats
  added mid-period are billed from the next invoice. Nothing computes a partial period.
- **Scheduled cycle changes.** There is no `pending_cycle` column, so a paid year cannot be
  shortened to monthly ahead of time; the API answers 409 with the date to ask again.
  Monthly to yearly applies now.
- **Enforcement at the seat cap, and what "cancelled" does to agents.** The ledger records
  the plan; the account state (14-account-lifecycle.md) reads `trial` and `cancelled` --
  an ended trial and a cancelled subscription both put the console in read-only -- but
  nothing on the agent path does, by design. The board's copy about enrollment queueing
  past the cap and agents stopping at cancellation was left out of the page rather than
  claimed.
