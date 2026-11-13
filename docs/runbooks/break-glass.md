# Runbook: break-glass elevation

Status: written without a Go toolchain (Stage 5 FEAT-004); not yet exercised against a
running server.

Break-glass gives someone who is already signed in extra permission for a short, audited
window. It is not the SSO recovery session, which is a way to sign in when the identity
provider is broken.

## When to use it

Use it when a person without the permission they need must act now and no one who has it is
reachable: a policy publish during an incident, a rollout halt at night. Do not use it for
routine work; ask an admin for a custom role instead (`/api/v1/rbac/roles`).

## What it gives, and what it never gives

A grant adds the admin permission set, minus:

- `rbac.manage` (cannot create roles or assign them),
- `approval.configure` (cannot change which actions need two people),
- `breakglass.*` (cannot request another grant or revoke someone else's).

It does not bypass two-person approval: a covered action still answers `202` and waits for a
second person.

## Taking it

`POST /api/v1/break-glass` with `{"reason": "...", "minutes": 30}`.

- The reason must be at least 15 characters and says why, not who.
- `minutes` is 1 to 120; omit it for 30. Over 120 is refused with 400.
- You cannot extend. When it ends, a new request needs a new reason. While one is live, a
  second request answers 409.
- Auditors are refused (403).

## What the owners see

On activation, every owner gets, at once:

- an in-app notification and an email (`breakglass.activated`; this kind cannot be turned
  off, only routed),
- a `breakglass.activated` webhook, if an endpoint subscribes to it,
- the audit entry `break_glass.activate` with the reason, the expiry and the client address.

A Warn line is logged by the server and `breakglass_activations_total` is incremented.
Route `breakglass.activated` to the on-call channel (Settings, Notifications, routes).

## Reviewing a grant

1. `GET /api/v1/break-glass` as an owner, auditor or admin lists every grant in the workspace
   (anyone else sees their own).
2. In the audit log, filter on `elevation_grant` equal to the grant id. Every change made
   under the grant carries it.
3. `-verify` still passes: the grant and its audit entry commit together, and the chain is
   unchanged in kind.

## Ending one early

The holder or an owner (`breakglass.revoke`): `POST /api/v1/break-glass/{id}/revoke` with an
optional `{"why": "..."}`. It takes effect on the holder's next request, because permissions
are computed per request and never cached. `break_glass.revoke` is audited and
`breakglass.ended` is sent.

## Expiry

A grant stops working at `expires_at` because every request compares the time in SQL; no
worker has to run. The `breakglass_expiry` worker (every minute, every replica) writes the
`break_glass.expire` audit entry and sends `breakglass.ended` once. If
`dssone_worker_last_run_timestamp_seconds{worker="breakglass_expiry"}` goes stale, grants still
expire; only the end-of-grant audit entry and alert are late.
