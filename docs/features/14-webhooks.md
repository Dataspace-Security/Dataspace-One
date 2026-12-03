# Outbound webhooks

Signed JSON notices to a tenant's own https endpoints for the handful of things that
happen in this product that somebody outside it wants to know about at once. The
Developers page's right column; the half of [12-integrations.md](12-integrations.md)
that is "tell my chat room / SOAR / script", as distinct from the SIEM feed's "give my
collector every event".

## Status

| Status | Items |
| --- | --- |
| Shipped | 2 |
| Partial | 0 |
| Not started | 0 |

## Shipped

### Generic outbound webhooks
`internal/server/webhooks` (delivery), `internal/server/store/webhooks.go` (two tables,
migration `0049_webhooks.sql`), `internal/server/api/webhooks.go` (console API), the
console's `WebhooksSection` (`web/console/src/pages/Webhooks.tsx`, mounted in the
Developers page's right column for owners and admins; other roles see a one-line
refusal there instead).

**Events.** A closed vocabulary, enforced in code: `incident.created` (also fired when a
resolved incident reopens), `incident.resolved`, `approval.requested`, `approval.decided`,
`device.offline` (the quarantine sweep flagging a device unseen for 60 days),
`rollout.halted` (by hand or by the promoter's health check), `enforcement.disabled`
(the kill switch going off; re-enabling is not announced), and the two-person and
break-glass kinds `change_approval.requested`, `change_approval.decided` (from
`internal/server/changeapproval`) and `breakglass.activated`, `breakglass.ended` (from
`internal/server/breakglass`). Each emission point calls
`webhooks.Emit(ctx, tenantID, event, data)`, which is nil-safe and best-effort: a
failure to enqueue is logged, never returned, because the incident was still opened.

**What a notice carries.** Ids, which device, which channel, severity and risk band, who
(an operator's email or an endpoint user's name), and a link back into the console. Never
a file name, a matched value, or evidence -- the same rule the SIEM forwarder's CEF
mapping keeps, for the same reason: a Slack channel is not a place where a per-user
evidence grant can be enforced. The approval message is left out too, since it is written
for the approver's screen and may name the file. The tests assert the resolved-incident
notice does not contain the seeded event's path.

**Delivery.** One row per endpoint per notice (`webhook_deliveries`), POSTed by a worker
that polls every 15 s (and is woken by `Emit`) across all tenants, claiming due rows with
`for update skip locked` so replicas split the queue. Headers: `X-Dataspace-Event`,
`X-Dataspace-Delivery` (the row id, also in the body), `X-Dataspace-Timestamp`, and
`X-Dataspace-Signature: sha256=<hex HMAC-SHA256 over "<timestamp>.<body>">` -- the SIEM
webhook sink's scheme. A 2xx is delivered. Anything else is retried on a fixed backoff of
5, 20, 60 and 155 minutes: five attempts over four hours, then parked. Three consecutive
failures flag the endpoint **Failing** in the console (cleared by the next success or by
resuming it). A paused endpoint's notices are recorded as `skipped · paused` rather than
dropped silently. Redirects are not followed; the response body is drained to 4 KiB.

**Secrets.** Minted by the server (`whsec_` + 256 bits), sealed under the deployment KEK
like `siem_destinations.secret_sealed` and listed with it in `store/sealed.go` so a rekey
carries it across, and returned exactly once -- by create and by rotate. Rotation keeps
the outgoing secret valid for 24 h, during which deliveries also carry
`X-Dataspace-Signature-Previous` so a receiver is updated at leisure. Without a sealer
the API refuses to create (503) and the worker fails closed rather than sending unsigned.

**Address guard.** `siem.Reach` again: https only on the multi-tenant service (plain http
is allowed in the customer-hosted edition, as the SIEM sink already allows), the host
resolved at creation and refused if any address is loopback, RFC 1918, link-local (so
the cloud metadata service), CGNAT or reserved, and the same check in the dialer's
`Control` hook at delivery time, which is the one that cannot be raced by DNS rebinding.

**Endpoints** (all `requireAdmin`, reads included; audited as `webhook.create`,
`webhook.remove`, `webhook.rotate`, `webhook.pause`, `webhook.resume`, and `webhook.test`
/ `webhook.retry` for the two buttons that make the control plane connect outward on an
operator's say-so -- each row carries the endpoint id, the receiver's host, the delivery
id and the outcome `{ok, status, error}`):

| Method | Path | Does |
| --- | --- | --- |
| GET | `/api/v1/webhooks` | Endpoints (no secrets) and the subscribable events |
| POST | `/api/v1/webhooks` | `{url, events}`; returns the endpoint and the secret once |
| DELETE | `/api/v1/webhooks/{id}` | Removes it and its deliveries |
| POST | `/api/v1/webhooks/{id}/test` | Files a `test` notice and delivers it synchronously; returns `{ok, status, error, delivery}` |
| POST | `/api/v1/webhooks/{id}/rotate` | New secret once, `previous_valid_until` 24 h out |
| POST | `/api/v1/webhooks/{id}/pause`, `/resume` | Pause and resume; resume clears the failure state |
| GET | `/api/v1/webhooks/deliveries?limit=` | Recent deliveries, newest first, each with a derived `state`: queued, delivered, retrying, parked, skipped |
| POST | `/api/v1/webhooks/deliveries/{id}/retry` | Sends a failed, parked or skipped notice now; 409 if already delivered |

**Console.** The board's right column: an add form (URL with "HTTPS only. Private IP
ranges are refused." as the person types, event chips, "Add and send test"), endpoint
rows with a Healthy / Failing / Paused badge and Send test / Rotate secret / Pause /
Remove, the one-time secret panel after a create or rotate, and a Recent deliveries table
with a `200 · 180 ms` / `503 · retry 3 of 5` / `503 · parked` / `skipped · paused` pill
and Retry now on failed rows. Pure helpers in `web/console/src/lib/webhooks.ts`.

### Receiver check
`webhooks.Verify` (`internal/server/webhooks`) checks one secret: the timestamp
is a unix second within five minutes of the receiver's clock, and
`X-Dataspace-Signature` matches HMAC-SHA256 over the timestamp, a dot, and the
raw body. A bad clock and a bad signature are the same error. During the 24
hours after a rotation the receiver calls it again with the previous secret
and `X-Dataspace-Signature-Previous`. The body is the bytes that arrived.

## Related pillars

- [12-integrations.md](12-integrations.md) -- SIEM forwarding and ticketing, the two
  other outbound connectors, which share this feature's address guard and signing scheme
- [05-incident-response-risk.md](05-incident-response-risk.md) -- the incidents and
  approvals these notices are about
