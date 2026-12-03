# Notifications

What reaches a person, where, and how often — and what reaches a channel the
whole workspace shares. Before this, the only notice the product sent was the
escalation sweep's SLA-breach email to an incident's assignee and the tenant's
escalation contacts; nothing else told anyone anything until they opened the
console.

## Status

| Status | Items |
| --- | --- |
| Shipped | Event fan-out (`internal/server/notify`), per-person feed and bell, email with instant/hourly/daily timing, quiet hours, workspace routes (email, Slack, Teams, webhook, PagerDuty), weekly summary |
| Partial | Channels: only email exists; push and Slack DM are modelled and reported `available: false` |
| Not started | Push delivery, Slack DM delivery |

## Shipped

### Events

One package, `internal/server/notify`, is the only place an event becomes a
notification. Callers pass a kind and a short payload; preferences, quiet
hours and routes decide who hears about it and how.

| Kind | Fired from | Default |
| --- | --- | --- |
| `incident.assigned` | `POST /api/v1/incidents/{id}/assign` (`internal/server/api/triage.go`), to the assignee only | always on, instant (locked) |
| `incident.critical` | ingest, when an incident opens or reopens at risk ≥ 80 (`internal/server/ingest/notify.go`) | on, instant |
| `incident.high` | ingest, risk 60–79 on open | off, hourly |
| `approval.requested` | the agent filing a new approval request (`internal/server/agentapi/notify.go`); a deduped retry does not re-fire | on, instant |
| `incident.overdue` | the escalation sweep's SLA-breach detection (`internal/server/maintenance/escalation.go`) | on, daily |
| `rollout.halted` | the console's halt button and the promoter's automatic halt (`internal/server/rollout`) | on, instant |
| `enforcement.disabled` | `PUT /api/v1/enforcement` with `disabled: true` | on, instant |
| `breakglass.activated` | a time-boxed elevation grant starts (`internal/server/breakglass`) | on, always (no preference can turn it off) |
| `breakglass.ended` | an elevation grant is revoked or expires | on, always |
| `weekly.summary` | the notification tick, Monday 08:00 in the tenant's working-hours timezone, once per tenant per week: the tick claims `tenants.weekly_summary_sent_at` (0058) before emitting, so the summary goes once whether or not anyone receives it in their feed, and a deleted workspace gets none | on, daily |

What a notification contains: who, which device, which channel, the risk band
and a link into the console. Never a file name, a matched value or evidence —
`notify.DescribeSubject` and `notify.RiskBand` are the only phrasing helpers,
and none of the call sites read `object_path`, `matches` or `evidence`.

### The feed and the bell

`Emit` writes one `notifications` row per recipient. The bell in the console's
Topbar polls `GET /api/v1/me/notifications?unread=1&limit=1` every 60 seconds
while the tab is visible and shows the unread count; clicking it opens
`/notifications`, whose "Recent" card lists the newest thirty rows (`?limit=30`:
title, body, link, time, an unread dot) with a "Mark all read" button that calls
`POST /api/v1/me/notifications/read` with `"all"`. A person who saved a preference as *off* for a kind gets no
row for it; a kind that is merely off by default (high incidents) still
reaches the feed, just not email.

### Email timing, digests and quiet hours

Each row carries the email timing the person's preference had when it was
written. Instant rows are sent by `Emit`, but off the caller's path: `Emit`
writes the feed rows before it returns and hands email and route delivery to
a goroutine detached from the caller's context and bounded to twenty seconds,
so an ingest batch is never held open behind a relay or a Slack endpoint
(`notify.Options.SyncDelivery` keeps delivery inline, for tests). Hourly and
daily rows wait
for the maintenance tick (`maintenance.RunNotificationTicks`, every five
minutes), which groups a person's pending rows and sends one digest once the
oldest row has waited its interval — at most one hourly email per hour, and
never more than an hour's wait for the first notice in it. Digests list titles
and counts only.

Quiet hours are per person: a window in minutes-since-midnight in the person's
own timezone (overnight windows are the normal case), with a *critical
override* that still wakes them for `incident.critical` and
`enforcement.disabled`. Inside the window every other email is held until the
window ends, then goes out as one digest. The feed is never quiet.

### Workspace routing

`notification_routes` are tenant-wide and admin-only. A route names a kind, a
destination and the events it listens for, and is delivered to on every
matching `Emit` regardless of anyone's personal settings:

- `email` — a comma-separated list, sent through the same relay personal
  email uses, one message per address.
- `slack`, `teams` — an incoming-webhook URL; the body is `{"text": ...}`,
  the shape both accept. `webhook` — the same POST with the fields broken out
  as JSON. All three are HTTPS only (HTTP only on a private-reach deployment),
  checked at save time by the webhooks' `ValidateURL` -- the hostname is
  resolved, and one that points into a private range or loopback is refused
  with a 400 at the form -- SSRF-guarded again at dial time through
  `siem.Reach`, refuse redirects, and are HMAC-signed over
  timestamp and body when a secret is given (`X-Dataspace-Timestamp`,
  `X-Dataspace-Signature`), the same scheme ticketing uses.
- `pagerduty` — Events API v2 `trigger` with the routing key the admin gave,
  stored sealed under the tenant's KEK and never returned.

Health is recorded per delivery: `failing`, `last_delivery_at`, `last_error`.
Resuming a paused route clears `failing`; the next delivery sets it again if
the destination is still broken.

### Endpoints

| Method and path | Role | Audit action |
| --- | --- | --- |
| `GET /api/v1/me/notification-preferences` | any | — |
| `PUT /api/v1/me/notification-preferences` | any | `notification_preferences.update` |
| `GET /api/v1/me/quiet-hours` | any | — |
| `PUT /api/v1/me/quiet-hours` | any | `quiet_hours.update` |
| `POST /api/v1/me/notifications/test` | any | `notifications.test_email` |
| `GET /api/v1/me/notifications?unread=1&limit=` | any | — |
| `POST /api/v1/me/notifications/read` (`ids[]` or `all`) | any | — (not a governance event) |
| `GET /api/v1/notification-routes` | owner, admin | — |
| `POST /api/v1/notification-routes` | owner, admin | `notification_route.create` |
| `DELETE /api/v1/notification-routes/{id}` | owner, admin | `notification_route.delete` (reason in detail) |
| `POST /api/v1/notification-routes/{id}/test` | owner, admin | `notification_route.test` |
| `POST /api/v1/notification-routes/{id}/pause` | owner, admin | `notification_route.pause` |
| `POST /api/v1/notification-routes/{id}/resume` | owner, admin | `notification_route.resume` |

The preferences PUT rejects turning off the locked row's last channel
(*Assigned incidents need at least one channel.*) and rejects switching on a
channel the deployment does not offer. With no mailer configured the test
endpoint answers 503 and says so.

### The page

`web/console/src/pages/Notifications.tsx` at `/notifications`, in the
Organization sidebar group for owners and admins and reachable by every role
through the bell. Left column: the preferences grid (event × Email / Push /
Slack DM, timing per row; push and Slack rendered disabled with *Not available
yet*), Quiet hours, Where to reach you. Right column: Workspace routing
(admins; status badge, Test / Pause / Resume / Remove with an inline reason,
add form) and *What a notification contains*. Pure rules — timing labels,
the quiet-hours window including overnight ranges, the locked-row rule, route
health — live in `src/lib/notifications.ts` with tests.

### Schema

`0051_notifications.sql`: `notification_preferences`,
`notification_quiet_hours`, `notifications`, `notification_routes`, all
tenant-scoped with RLS and composite foreign keys to `users`.

### Editing a route's events

A route's events can be changed after it is added. `PUT /api/v1/notification-routes/{id}`
replaces the event list and leaves the destination, the secret and the pause
state alone. An empty list or an unknown event is refused. The Notifications
page's Edit events control saves that list. The change is audited as
`notification_route.events`.

## Partial

### Channels

Only email exists (`api.Options.Mailer`). `push` and `slack_dm` are columns on
the preference row and are reported `available: false`, so the console shows
the grid it will have rather than hiding a plan. The server refuses to switch
either on.

## Related pillars

- [05 — Incident response & risk](05-incident-response-risk.md): the SLA
  escalation sweep this hooks into.
- [12 — Integrations](12-integrations.md): the signed-webhook and SSRF
  discipline the route deliveries reuse.
