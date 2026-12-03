# Self-serve sign-up

A person with a work email creates a workspace for their organisation without an operator
provisioning it: the tenant, its owner and the owner's first session, made from a four-step
form and a 6-digit code typed back from their inbox. The multi-tenant service's front door;
the private edition never has one.

## Status

| Status | Items |
| --- | --- |
| Shipped | 2 |
| Partial | 1 |
| Not started | 0 |

## Shipped

### Workspace sign-up
`internal/server/api/signup.go`, `internal/server/store/signups.go`, migration
`0053_signups.sql`, `web/console/src/pages/Signup.tsx`, `web/console/src/lib/signup.ts`.

Three unauthenticated endpoints, each answering 404 unless the server was started with
`-signup` (`api.Options.SelfServeSignup`; `-tenancy single` ignores the flag, so the private
edition cannot grow a second tenant through it). `GET /api/v1/auth/methods` gains
`signup: bool` so the sign-in page can link to `/signup` only where it exists.

- `GET /api/v1/signup/availability?slug=` — `{slug, available, suggestion?}`. The slug is
  normalised the way the page normalises it (`slugifySignup` / `slugify`), so the two never
  disagree; a taken address comes back with a free one near it.
- `POST /api/v1/signup` — `{name, email, org_name, slug, region, plan, billing_cycle?}`.
  Refuses a personal mailbox (gmail, yahoo, outlook, hotmail, icloud, proton, matched on the
  registrable label so `proton.me` and `yahoo.co.in` are both caught), a taken slug (409), a
  region outside `ap-south-1 | eu-central-1 | us-west-2`, a plan outside
  `starter | team | enterprise`. Records the sign-up with the hash of a fresh code and emails
  the code; with no SMTP relay it answers 503 `sign-up needs email configured`. The response
  says nothing about whether the address already has an account anywhere, the same discipline
  the email-code sign-in applies.
- `POST /api/v1/signup/verify` — `{signup_id, code}`. `store.CompleteSignup` checks the code
  and, in one `InSystem` transaction, inserts the tenant (`region`, `plan = 'trial'`,
  `pending_plan` = the plan chosen on the form, `billing_cycle`, `trial_ends_at` = now + 15
  days (`store.TrialLength`), `seat_limit` = 25), the owner (`role: owner`,
  `display_name` from the form, evidence access granted), marks the sign-up consumed and
  issues a session; the cookie is set exactly as `handleVerifyOTP` sets it. The new tenant's
  audit log opens with `tenant.create` and `user.create`, both attributed to the owner. Five
  wrong codes spend the sign-up; a code never makes a second workspace; a slug that was taken
  between starting and verifying answers 409 rather than silently handing out another.
  The workspace is a *trial of* the chosen plan, not on it: `GET /api/v1/billing` reports
  `trial_of`, the account state counts down `trial_ends_at`, and choosing that plan from
  Billing & plan converts the trial (see 14-plans-and-billing.md) instead of answering
  "already on that plan".

The `signups` table is a system table: no `tenant_id`, no RLS, reachable only through the
system role, the same position `login_rate_limits` takes and for the same reason -- the row
exists precisely because its tenant does not yet. Only the code's hash is stored. The
migration also adds the tenant's commercial columns (`region`, `plan`, `trial_ends_at`,
`seat_limit`, `billing_cycle`) with `add column if not exists`, shared with the billing
feature's migration.

Rate limits are the email-code sign-in's pattern with their own keys: five sign-ups per source
per five minutes, ten verify attempts per fifteen, and a looser 120 per five minutes on the
availability check. From release 2026.12.1 the page calls that check once, when the person
presses **Email me a code**, rather than on every pause in typing.

The console page (`Signup.tsx`) is three steps: your name and work email, the emailed code,
then an optional invite. The board it started from (`design/console/boards/Signup.dc.html`)
walked account → workspace → plan → team and asked for the organisation, the address, the
region and the plan up front. Those four are still required by `POST /api/v1/signup`; the
page fills them in and says so. The organisation and the address come from the email's
domain (`defaultWorkspace` in `lib/signup.ts`); a taken address is replaced with the
availability endpoint's suggestion. The region is India (`ap-south-1`) and the plan is Team,
sent as the trial's `pending_plan`, for `store.TrialLength` (15 days). After the code signs
the owner in, they rename the workspace, change the plan under Billing, or create another
workspace in a different region. There is still no password. The invite step calls
`api.createInvitations` once per role; where that endpoint is not deployed the page says so
and continues to `/welcome`. The person-facing write-up is
[docs/help/signing-in-and-workspaces.md](../help/signing-in-and-workspaces.md).

### Abandoned sign-up sweep
`SweepAbandonedSignups` deletes a sign-up once `expires_at` has passed and
`consumed_at` is still null. A consumed row stays, because that row is what
stops the same code from creating a second workspace. The sweep runs hourly
beside the enrollment-token sweep. `signups_expiry_idx` is the index it uses.

## Partial

### Social sign-up buttons
The board offers "Continue with Google" and "Continue with Microsoft" on the account step.
Single sign-on here is per-tenant (docs/features/10), configured after a workspace exists;
there is no Dataspace-wide IdP to sign up through, so the page offers email only. Left out
rather than faked.
