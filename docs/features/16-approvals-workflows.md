# Approvals and workflows

Two things that decide what happens without a person doing every step by hand: an
**approval engine** that routes every kind of request to the right people in the right
order, and **workflows** that run actions on a schedule or when something happens, with a
risk level on every action that decides how much human sign-off it needs.

PRD items 17 (approvals) and 18 (automation); migrations 0520 and 0523.

## Status

| Status | Items |
| --- | --- |
| Shipped | 8 |
| Partial | 2 |
| Not started | 0 |

## Shipped

### `[x]` One approval engine for every request type
Request types: temporary access, DLP exception, USB access, sensitive data transfer, patch,
driver, firmware, configuration change, administrative privilege, and automation action.
Two-person changes (the change-approval flow) and requests from devices (the `approve`
verdict) also go through it, inside their own handlers, which keep their own checks.

### `[x]` Approval policies: stages, parallel approvers, quorum
A policy per request type has one to five stages, decided in order. In each stage the
approvers act in parallel, and the stage completes when **any K** of them approve or when
**all** of them do. Approvers are named by role, by directory (SCIM) group, by department,
or by person. Policy versions are kept. With no policy saved, a request type behaves
exactly as it did before the engine: one approval by whoever could already approve it.

### `[x]` SLAs, reminders and escalation
A stage can have an SLA. Reminders go out as it nears, and once it lapses an escalation
approver may complete the stage alone. The sweep runs on the console replicas and notifies
through the normal notification channels.

### `[x]` Rejection, resubmission and history
A rejection needs a reason. The requester can resubmit, which files a new version linked
to the old one. Every act is kept in an append-only history.

### `[x]` Emergency approval
Owner-only, needs a fresh second factor (step-up) and a reason of at least 20 characters,
and only where the policy allows it. Audited as `approval.emergency_override` and sent to
every owner and admin.

### `[x]` Workflows: triggers, conditions and actions
A workflow starts on a schedule (five-field cron in a named time zone; daylight-saving gaps
and repeats fire once) or on an event: incident created or changed, device coverage gap,
known-exploited patch missing, patch install failed, approval decided. Conditions are typed
(equals, not equals, in, at least, at most, contains, exists; all-of or any-of). Actions
come from a fixed catalogue whose parameters are checked when you save: notify, create a
ticket, assign, tag, run an approved script, start a patch deployment, isolate a device,
pause a rollout, collect diagnostics.

### `[x]` Risk levels R0 to R4
Every action carries a risk level. Scripts map onto it by their tier: read-only scripts are
R2, change scripts R3, high-tier scripts R4.

- **R0 to R2** run.
- **R3** runs only under a pre-authorisation that someone other than the workflow's author
  recorded on that version (one action, a bounded number of targets), or under an approval.
- **R4** runs only under an approval through the engine (request type "automation action").
  The approver can be neither the author nor whoever triggered the run, and the action must
  have a recovery plan saved on it.

### `[x]` Bulk safety, dry runs and run history
Targets are bounded per action and per risk level. Runs and per-target steps are
idempotent, so a retry never acts twice. A stop rule ends a run after too many failures,
and every executor checks its own effect afterwards. A dry run shows the targets and which
gates would apply without doing anything. Versions are immutable; each run keeps per-step
state, per-target outcomes and a log.

## Partial

### `[~]` Approving does not itself carry out every request
For native requests (driver, firmware, patch, USB access and similar) the engine records the
decision and fires the "approval decided" workflow trigger, but does not install anything
or grant access by itself; those actions stay in their own flows (or in a workflow you
build on that trigger). Endpoint requests cannot be resubmitted from the console: the
person at the device files them again. There is no console field for a member's
department; it comes from SCIM, LDAP or the API.

### `[~]` Workflow gaps
"Collect diagnostics" runs on the server side only: there is no on-device diagnostics
command for workflows yet. A pre-authorisation can be withdrawn only by saving a new
version of the workflow.

## Where in the console

- **Incidents › Approvals** (`/approval-inbox`): one inbox for every request, with its
  stage progress; decide, use an emergency approval, withdraw, or resubmit. A change or a
  device request links to its own page to be decided.
- **Settings › Approval policies** (`/settings/approval-policies`): the stage editor.
  Owners and admins edit; analysts and auditors read.
- **Settings › Integrations › Workflows** (`/workflows`): the builder with risk badges and
  dry run, the run history, and each run's page (`/workflows/runs/{id}`). Owners, admins
  and analysts.
- **Settings › Integrations › Playbooks** (`/playbooks`): the older, smaller rule for
  incidents only (notify, ticket, assign, tag), kept beside Workflows.

## API

Approvals: `GET /api/v1/approval-inbox`, `POST /api/v1/approval-requests`,
`POST /api/v1/approval-requests/{id}/decide|cancel|resubmit|emergency`,
`GET/PUT/DELETE /api/v1/approval-policies/{type}`.
Workflows: `GET/POST /api/v1/workflows`, `POST /api/v1/workflows/{id}/versions`,
`POST /api/v1/workflows/{id}/versions/{version}/preauthorise`,
`POST /api/v1/workflows/{id}/dry-run|run|enable|disable`, `GET /api/v1/workflows/catalogue`,
`GET /api/v1/workflow-runs`, `GET /api/v1/workflow-runs/{id}`.

## Related

- [05-incident-response-risk.md](05-incident-response-risk.md): playbooks and incident
  triggers.
- [10-identity-access-administration.md](10-identity-access-administration.md): the
  two-person change approvals.
- [17-reports-insights.md](17-reports-insights.md): Insights proposals are submitted
  through this engine.
