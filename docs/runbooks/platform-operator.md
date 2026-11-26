# Platform operator console

The platform operator is the person who runs the deployment, not a member of any
workspace. They sign in to a console of their own at `/platform` (under the
console's base path, so `/app/platform` on the hosted deployment), and from it
they run every workspace: plan, device limit, negotiated prices, features,
data residency, suspension, kill switches, and the platform audit log.

The console is a client of the same `/api/v1/platform/*` API the shared
`DLP_PLATFORM_ADMIN_TOKEN` reaches. Anything the console does, a script can do
with the token, and every act, from either, lands on the one platform audit
chain.

## Who is an operator

Operators are a **server setting**, not data:

```
DLP_PLATFORM_OPERATORS=ops@example.com,second-person@example.com
```

(or `-platform-operators`). A comma-separated list of email addresses.

- No workspace owner or admin can grant or remove it. An operator's address is
  never a user of any workspace.
- Removing an address from the setting ends that person's access on their very
  next request, whatever session they hold.
- Empty (the default) turns operator sign-in off. The shared token still works
  if `DLP_PLATFORM_ADMIN_TOKEN` is set.
- Sign-in emails a code, so the deployment needs its mail relay
  (`-smtp-host` and friends). Without one, sign-in answers 503.

To set it on the hosted deployment, add `DLP_PLATFORM_OPERATORS` to the
service's environment in Temps and redeploy. Nothing else changes.

## Signing in

Open `/app/platform`, enter an operator address, and type the six-digit code
mailed to it (valid ten minutes, five guesses, never honoured twice). The
session lasts four hours, shorter than a workspace session because it can change
any workspace's plan, prices and access.

The sign-in answers every address identically, so the page cannot be used to
find out who the operators are. The session cookie (`dlp_operator`) is
`HttpOnly`, `SameSite=Strict`, scoped to `/api/v1/platform`, and state-changing
requests are refused unless they come from the console's own origin.

A workspace member's session, or a workspace admin's API token, is never a
platform credential, and an operator's session is never a workspace one.

## What the operator can do

| Section | Does |
| --- | --- |
| Workspaces | List every workspace with plan, devices against limit, members, per-device price, status. Create a workspace. |
| Subscription | Set plan, billing cycle, device limit. No payment is taken and no invoice is issued; the next billing pass invoices what the workspace now is. |
| Negotiated pricing | A per-device price (monthly and yearly) and per-feature prices that replace list price for **that workspace only**. Applied to its seat invoice, its metered add-on invoice, its Billing page and its Usage page. Enterprise gets a priced seat invoice this way. |
| Features | Grant or revoke each paid add-on, per product. A workspace on a live trial sees every paid feature of both products without a grant, so it can try them; nothing is stored for that and it is never metered or invoiced, and it ends with the trial. |
| Data residency | Pin a workspace's stored objects to a region. |
| Account | Suspend (with the reason shown to the owners) or reinstate. |
| Support access | Enter the workspace, see below. |
| Pricing and controls | Revenue, list prices for add-on features, platform-wide kill switches. |
| Audit log | Every platform act, naming who did it. |

On a licence-governed (on-prem) deployment the signed licence is the authority
on plan, features and prices, so the writes for those are refused with 409; reads
and the other controls work.

### Negotiated prices

Prices are stored as one value on the workspace's row. Empty means list price.
Per-device prices need both cycles; a feature left empty stays at list price.
A price is bounded (₹1,00,000 per device or feature per month) so a stray digit
is refused rather than invoiced. Returning to list prices is one button. Each
change records the previous and the new sheet on the platform audit chain.

### Entering a workspace

"Enter workspace" signs the operator in to that workspace as **Dataspace
support** for up to one hour:

- only while a workspace owner has granted support access (Settings, Sign-in
  settings, Vendor support access: 1 hour, 1 day or 3 days, with a reason and a
  second-factor check). Off by default; without a live grant the entry is
  refused with "This workspace hasn't granted support access", and the session
  never outlasts the grant. When the owner revokes the grant, or it expires,
  the support session stops working at once;
- an administrator, so support can be done in the workspace's own console;
- **without** evidence access;
- only for a signed-in operator, never for the shared token, because access to a
  customer's workspace must name a person;
- only with a written reason of 10 to 500 characters.

It is recorded twice. The platform audit log names the operator and the reason.
The workspace's own audit log shows its owners `platform.support.enter`, who,
why and until when -- and `platform.support.enter_refused` (on the platform
log, `platform.tenant.enter_refused`) for an attempt without a grant. If a
workspace owner disables the "Dataspace support" user, entry is refused for that
workspace even with a grant.

## Audit

`GET /api/v1/platform/audit` (and the console's Audit log) lists every act with
its actor: the operator's address, or `platform` for the shared token. Sign-in
and sign-out are recorded. The chain is hash-linked and separate from every
workspace's own chain.

## API summary

| Method and path | Does |
| --- | --- |
| `POST /api/v1/platform/auth/request` `{email}` | Email a code (same answer for any address) |
| `POST /api/v1/platform/auth/verify` `{email, code}` | Sign in; sets the operator cookie |
| `GET /api/v1/platform/auth/me` | Who is signed in |
| `POST /api/v1/platform/auth/logout` | Sign out |
| `GET /api/v1/platform/tenants` | Every workspace, and the plan catalogue |
| `GET /api/v1/platform/tenants/{slug}` | One workspace with its entitlements |
| `PUT /api/v1/platform/tenants/{slug}/plan` | `{plan, cycle, seat_limit}` |
| `PUT` / `DELETE /api/v1/platform/tenants/{slug}/pricing` | Set or clear negotiated prices |
| `POST /api/v1/platform/tenants/{slug}/suspend` `{reason}`, `.../unsuspend` | Suspend or reinstate |
| `POST /api/v1/platform/tenants/{slug}/enter` | `{reason}`; operator session only |

The existing routes (features, entitlements, residency, kill switches, cost,
audit, create tenant) accept an operator session as well as the token. The
token-only account routes (`/api/v1/account/suspend` and friends) still take
the token; the operator cookie does not travel to them, so the console uses
the `/api/v1/platform/tenants/{slug}/suspend` spelling.

## If something looks wrong

- **Sign-in says "not configured"**: `DLP_PLATFORM_OPERATORS` is empty, or no
  mail relay is set.
- **No code arrives**: the server log has one line per code sent ("operator
  sign-in code emailed") and a warning if the relay refused it. The code itself
  is never logged. A request for an address that is not an operator mails
  nothing, by design.
- **403 "cross-origin request refused"**: the request did not come from the
  console's own origin. Use the console, or the token from a script.
