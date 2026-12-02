# Runbook: console users cannot sign in

Status: written from the code (2026-11-24); not yet exercised in a live incident.

## When to use this

People cannot get into a workspace console: single sign-on fails, the emailed code never
arrives or is refused, they are told to wait, or they are signed out unexpectedly. Agents do not
use any of this (they authenticate by client certificate), so a sign-in outage never stops
enforcement or event collection. Platform operators sign in separately, see
[platform-operator.md](platform-operator.md); temporary extra permission for someone already
signed in is [break-glass.md](break-glass.md).

## Severity (docs/SLO.md)

| Situation | Severity |
| --- | --- |
| No one can sign in to any workspace (console down, email codes and SSO both failing) | Sev1 |
| One workspace locked out; or one sign-in method down for everyone with the other working | Sev2 |
| One user; or a workaround exists (the other method, the recovery code) | Sev3 |
| "Why was I signed out after eight hours?" | Sev4 |

## How sign-in works

| Method | Needs | Facts (from the code) |
| --- | --- | --- |
| Single sign-on (OIDC), per workspace | `DLP_CA_KEK` and `-base-url` on the console process; per-workspace issuer, client id, secret, allowed domains, auto-provisioning (Settings, Sign-in: `/settings/sign-in`) | Redirect URI is `<base-url>/api/v1/auth/oidc/callback` (`internal/server/oidc/oidc.go`); the in-flight sign-in lives in a sealed cookie for 10 minutes; discovery documents are cached for an hour |
| Email code | `-smtp-host` and `-smtp-from`; credentials `DLP_SMTP_USERNAME` / `DLP_SMTP_PASSWORD` | Six digits, valid 10 minutes, 5 wrong tries, a new request replaces the previous code; works for existing users and open invitations, whether or not SSO is configured |
| Owner recovery code | An owner of any workspace that has minted one (OIDC or SAML) | `POST /api/v1/auth/recovery`; a 60-minute session to fix SSO or the IP allow-list; shown once on each SSO save, or minted by an owner under Security controls |

A session lasts 8 hours from sign-in, not from last use (`store.SessionLifetime`). It ends early
if revoked (`DELETE /api/v1/sessions/{id}`), if the user is disabled, or if the workspace is
deleted. A suspended workspace lets only owners sign in.

Throttles, all keyed on the client address as `-trusted-proxies` decides it, counted in Postgres
so every replica shares them (`internal/server/api/ratelimit.go`, `otp.go`, `oidc.go`):

| Endpoint | Limit | Logged |
| --- | --- | --- |
| `POST /api/v1/auth/otp/request` | 5 per 5 minutes | no |
| `POST /api/v1/auth/otp/verify` | 10 per 15 minutes | no |
| `GET /api/v1/auth/oidc/start`, `/callback` | 20 per 5 minutes each | `oidc rate limited` |
| `POST /api/v1/session` | 20 per 5 minutes | `login rate limited` |
| `POST /api/v1/auth/recovery` | 3 failures per 15 minutes, per address and per workspace and email | no |
| Every authenticated call | 600 per minute per user | `api rate limited` |

## First five minutes

1. **`/readyz`** on the console origin (503 means the database is down: that is the incident)
   and **`/public/status`**, "Sign-in (SSO, email codes)". That probe only fetches each
   configured issuer's discovery document, through the same hourly cache that serves a stale
   copy when a fetch fails, so it rarely shows an identity provider that went down after it was
   last reached. It never tests the mail relay.
2. **What the server offers a workspace**: `GET /api/v1/auth/methods?tenant=<tenant-slug>`
   returns `oidc`, `email_otp` and `otp_fallback_until`. `email_otp: false` means no relay is
   configured on this process.
3. **Start-up log** of the console process: `email sign-in available`, or
   `-smtp-host is not set; email sign-in is unavailable`, or
   `-smtp-host is set but -smtp-from is not; email sign-in is unavailable`;
   `single sign-on available` with the `redirect_uri`, or `DLP_CA_KEK is not set; single sign-on
   is unavailable`, or `-base-url is not set; single sign-on is unavailable`.
4. **The relay itself**: `dssone-server -verify` where the server's environment is present (for
   example `docker compose exec <service> /dssone-server -verify`). Its "email relay" line says
   whether the relay answers and accepts the From address. It runs every preflight check, which
   includes writing and deleting a canary in the object store.
5. **Recent log lines** for one user: search for their address in `one-time sign-in code
   emailed`, `could not send a one-time code`, `one-time code requested for an address with no
   account or open invitation`, `sign-in failed`, `no console account for a verified identity`,
   `identity provider refused the sign-in`, `could not start sign-in`.

Metrics give little here: `dssone_http_requests_total{listener="console",route="/api/v1/auth/otp/verify"}`
and the other sign-in routes by `status` class (a 429 counts as `4xx`). There is no sign-in
metric, and the hosted service runs without `-metrics-addr`.

## Read-only queries

Run as `dlp_system` or the superuser.

```sql
-- Hot throttle buckets. A bucket far above the limit keyed on one address that many people
-- share is the shared-address problem below.
select key, window_start, attempts from login_rate_limits
where key ~ '^(session|otp-request|otp-verify|oidc-start|oidc-callback|recovery):'
order by attempts desc limit 20;

select t.slug, o.issuer, o.allowed_domains, o.provision_users, o.default_role
from tenant_oidc o join tenants t on t.id = o.tenant_id where t.slug = '<tenant-slug>';

select u.email, u.role, u.disabled from users u join tenants t on t.id = u.tenant_id
where t.slug = '<tenant-slug>' and u.email = '<user-email>';
```

## Diagnosis

| Symptom | Likely cause | How to confirm | Fix |
| --- | --- | --- | --- |
| Everyone, every method, "too many attempts" or "Too many sign-in attempts" | `-trusted-proxies` not set behind Cloudflare and Temps: the server sees the proxy as the client, so users share one or a few addresses and the 5-per-5-minutes code request limit becomes nearly deployment-wide | The bucket query shows one or two addresses with large counts | Set `-trusted-proxies` (repository variable `DSSONE_TRUSTED_PROXIES` on the hosted service) to the proxies' ranges and redeploy. Meanwhile buckets reset when their window ends |
| The Sign-in security card shows the proxy warning ("Your current address is the proxy in front of the server"), or saving an IP allow-list that excludes the displayed address is refused with `400 untrusted_forwarded_peer` | `-trusted-proxies` not set behind the proxy: `your_ip` is the proxy's own address and the allow-list is being managed against it -- a list that excluded it would admit or block the proxy, not the users behind it | `GET /api/v1/security/identity` answers with `untrusted_forwarded_peer` set | Set `-trusted-proxies` (`DSSONE_TRUSTED_PROXIES`) to the proxy's ranges and redeploy; until then every allow-list governs the proxy's address |
| One office throttled | Many people behind one NAT address | Bucket query | Wait for the window; the limits are constants |
| SSO button missing or "Single sign-on is not configured for this deployment." | No `DLP_CA_KEK` or no `-base-url` on the console process | Start-up log (step 3) | Set them and restart |
| "Single sign-on is not set up for that organisation." | No SSO configuration for that workspace, or the workspace name was mistyped | `tenant_oidc` query | Configure at `/settings/sign-in`, or use the email code |
| "The identity provider could not be reached." | Discovery fetch failed and nothing was cached | `could not start sign-in` | Customer's IdP or our egress; email codes still work |
| "The identity provider did not complete the sign-in." | The IdP returned an error: user cancelled, consent refused, or the redirect URI registered at the IdP is not exactly `<base-url>/api/v1/auth/oidc/callback` | `identity provider refused the sign-in` with the IdP's `error` | Fix the IdP registration |
| "Sign-in could not be completed." | Code exchange failed (client secret wrong or expired), the id_token did not verify, no email claim, the IdP marks the email unverified, or the domain is not in `allowed_domains` | `sign-in failed` names which | Re-save the client secret or the domain list at `/settings/sign-in` |
| "This sign-in link has expired." | The state cookie did not come back: the user took over 10 minutes, or the callback reached a different host from the one the user started on (`-base-url` not the origin people browse) | Compare `-base-url` with the address in the browser (the host mismatch case is derived from the code, not yet seen) | Set `-base-url` to the public origin |
| "You do not have access to this console." | No user with that email and auto-provisioning off, or the user is disabled | `no console account for a verified identity`; users query | Invite the user, enable them, or turn on provisioning |
| "This workspace is suspended. Only owners can sign in." | Account suspended (payment or operator action) | Account state in the platform console | Platform operator: reinstate if appropriate |
| Code never arrives, and the page still says it is on its way | The page says that whether or not the account exists and whether or not the send worked. Read the log, not the sentence | `could not send a one-time code` versus `one-time sign-in code emailed` | The log line decides. The help page lists them: [signing-in-and-workspaces.md](../help/signing-in-and-workspaces.md) |
| Code never arrives, log says `could not send a one-time code` with `x509: certificate signed by unknown authority` | The relay offers STARTTLS with a certificate this process does not trust. Local Mailpit does this. Sign-up codes use the same relay and stop at the same step | The `err` field on that log line | Give the relay a certificate the server trusts. The mailer will not send the code in clear |
| Code never arrives, log says `could not send a one-time code` | Relay down, credentials wrong, From address not allowed by the relay | `-verify` email relay line | Fix the relay or credentials |
| Continue asks for the workspace name for an address that already has an account | The email's domain is not a verified domain of the workspace. Discovery matches the domain only | No verified row for that domain on the tenant | The owner publishes the DNS TXT record from the welcome guide. Until then, sign in with the workspace slug |
| Code never arrives, log says `one-time sign-in code emailed` | Mail delivered to the relay; lost or filtered after it | That line, with the time | Check spam and quarantine; the customer's mail team |
| Code never arrives, log says `no account or open invitation` | Wrong address or workspace, or the invitation expired | Users query | Re-invite |
| "invalid code" | Code older than 10 minutes, a newer code was requested, 5 wrong tries, or the wrong workspace | None distinguishable by design | Request a new code and use only the latest email |
| Signed out after 8 hours | Session lifetime | `expires_at` | Expected |

**Known defect:** on a deployment that serves the console under a path (`-console-path`, `/app`
on the hosted service, with the website at the root), an SSO failure redirects to
`/?sso_error=...` (`failSignIn` in `internal/server/api/oidc.go`), which is the website, so the
user sees no error at all. Use the server log line for the real reason.

## Workarounds while SSO is broken

- Email codes keep working for existing users; the server does not refuse them because SSO is
  configured.
- An owner signs in with the recovery code ("Recovery code" on the sign-in page), fixes the
  SSO settings, and may open email codes to everyone (`POST /api/v1/auth/oidc/fallback`) until a
  fixed configuration is saved or 7 days pass. Saving the SSO settings (OIDC or SAML) mints a
  new recovery code; so does "Create a recovery code" under Security controls → Sign-in
  security. The same code gets an owner past an IP allow-list that no longer matches.
- With the customer's agreement, a platform operator can enter the workspace as Dataspace
  support for one hour with a written reason (audited in both logs, see
  [platform-operator.md](platform-operator.md)).

## What to tell the customer

> We are aware that some of your users cannot sign in to the DSS ONE console since <time>.
> Your endpoint agents are not affected and keep enforcing policy and recording events. <Email
> sign-in codes still work / Please use the recovery code.> We will update you by <time>.

Never ask a user to send us a sign-in code, a recovery code or a client secret.

## Escalate when

- No one on any workspace can sign in, or `/readyz` fails.
- The relay is failing for every workspace (one relay serves the whole deployment).
- A workspace has lost both SSO and its recovery code and has no owner who can sign in by email.

## After the incident

Record: workspaces and users affected, which method failed, start and end time, the log lines
that identified the cause, configuration changed (`-base-url`, `-trusted-proxies`, SMTP, the
workspace's SSO settings), and whether a recovery code or support access was used.
