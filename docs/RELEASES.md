# Release notes

What changed in the control plane and the console, newest first. This file is
embedded in the server binary and served as `GET /api/v1/releases`, which is
what the console's "What changed" panel reads -- so an entry here describes the
build it ships in, and nothing else.

Format, which `internal/server/releases` parses:

- `## <version> — <YYYY-MM-DD>` opens a release. Versions are calendar-based:
  year, month, and a counter within the month.
- `### [<kind>] <title>` opens an entry. Kind is one of `feature`, `fix`,
  `security`, `deprecation`.
- The lines after it, up to the next heading, are the body. A final line of
  the form `Link: </console/path> | <label>` points at the page to try it on.

Agent releases are not listed here. They roll out per ring, a fleet is often on
several versions at once, and the Software page already reports which.

Release channels: an entry whose title starts with `[beta]` (after the kind)
is on the beta channel and is shown only to workspaces on beta; everything
else is stable. A workspace chooses its channel with `PUT
/api/v1/release-channel` once the operator has offered beta to it. Agent
builds follow the same rule: a pre-release version (`-beta`, `-rc`) or a
`CHANNEL` file reading `beta` is offered only to beta workspaces.

**API deprecations.** A deprecated route keeps answering until its sunset
date and carries `Deprecation`, `Sunset` and `Link: rel="successor-version"`
headers meanwhile; `GET /api/v1/deprecations` returns this list as JSON.

| Route | Deprecated | Sunset | Use instead |
|---|---|---|---|
| `POST /api/v1/account/suspend` | 2026-12-10 | 2027-06-30 | `POST /api/v1/platform/tenants/{slug}/suspend` |
| `POST /api/v1/account/unsuspend` | 2026-12-10 | 2027-06-30 | `POST /api/v1/platform/tenants/{slug}/unsuspend` |

## 2026.12.3 — 2026-12-11

### [feature] All activity, beside Events
Investigate has a new "All activity" tab, and each device page an "Activity"
tab: every operation the agent checked, flagged or not, counted per day and
channel, and listed record by record where the activity archive is on. Use it
to audit what happened and to find what a policy should have caught. Only
metadata is shown; contents never leave the device.
Link: /activity | Open All activity

### [feature] Update the agents from a pop-up
"Update the agents" in the strip at the top of every page opens a pop-up
that starts the update in one step: pilot devices first (recommended) or
all devices now, with an option to update future versions automatically.
A device's own "Update to" button asks for confirmation first, and an
upgraded device no longer keeps telling you to install a version by hand.
Link: /rollout | Open Rollout

### [feature] Restart the agent without restarting the computer
A device's Agent tab has "Restart agent": only the DSS ONE agent restarts,
at its next check-in, and the computer and the person's work are left alone.
The Patches card's button, which restarts the whole computer, is now called
"Restart computer…" and says so, and asks before it does.

### [fix] Connected computers no longer ask to be connected at sign-in
A Linux computer that was already connected showed "Connect this computer"
every time someone signed in. And an agent that met a brief server or
database outage no longer believes its certificate was revoked and goes
quiet for a quarter of an hour: it tries again within seconds.

### [security] The Windows installer no longer logs the enrolment code
With verbose logging on, the Windows installer wrote the enrolment code, and
the password in a PROXY address, into its log as part of the agent's install
command; the uninstall code likewise on removal. Those command lines are now
hidden from the log. If you installed with verbose logging, delete those
logs and rotate the enrolment code.

### [security] Fixes from the December code review
A local user can no longer redirect the agent's quarantine and move notes
through a planted link; app control no longer trusts a file's modified time
when it remembers what it checked; sign-in and password attempt limits hold
when the database is unreachable, and changing your password has its own
limit. Local password sign-in works again. Server background jobs recover
from a fault instead of stopping the server. The full list, with what was
found not to be a problem, is in docs/REVIEW_2026-12.md.

### [feature] Console sign-ins last a day
A console sign-in now lasts up to 24 hours instead of 8, and the default
idle sign-out is 24 hours instead of 30 minutes. Workspaces still on the old
30-minute default move to 24 hours; a workspace that chose its own idle
timeout keeps it, and Settings → Sign-in now accepts anything from 5 minutes
to 24 hours. Operator, support and break-glass sessions are unchanged.
Link: /settings/sign-in | Open sign-in settings

### [feature] Package-installed agents update in one click
Update on the agent card, and the new Update now on a device's page, now
reach agents installed from the .deb, .rpm, MSI or macOS .pkg as well. Such
an agent downloads the release's package for its architecture, checks it
against the signed release, and installs it with the system's own installer
(apt/dpkg or dnf/yum/zypper/rpm from a transient systemd unit, msiexec, or
installer) outside its service, so nobody has to run the package manager by
hand for each release. The device shows downloading, installing, then
updated; an install that fails says why, the old agent keeps running, and
the version is not retried for 30 minutes. Agents released before this
still need the new package installed once by hand.
Link: /rollout | Open Rollout

### [feature] Automatic agent updates
A switch on the agent card starts each new agent release by itself: pilot
ring first, then ring by ring on the usual soak and health checks, inside
the promotion window, halting on failures. A halted or rolled-back version
is never started again automatically. New workspaces have it on; existing
workspaces keep starting updates by hand until someone turns it on. Each
device can follow the workspace, update automatically always, or hold its
version, and its page says which version it gets next and roughly when.
Link: /rollout | Open Rollout

### [feature] The console asks when an update should start
When an agent release the fleet has not been offered yet is waiting, or an
approved security patch some live device still lacks (Patcher tenants), a
strip at the top of every console page names what is waiting and gives the
one action that starts it: Update the agents, which lands on the agent card
on Rollout, or Deploy the patches, which lands on the Patches page. The
Dashboard's needs-you list carries the same two rows, so the strip and the
dashboard say the same thing. A dismiss lasts the day; a newer release or a
worse patch position brings the strip back the same day.
Link: /rollout | Open Rollout

## 2026.12.2 — 2026-12-10

### [feature] Retry API calls safely with an Idempotency-Key
Send an `Idempotency-Key` header with any POST, PUT, PATCH or DELETE and a
retry with the same key gets the first response back, marked
`Idempotent-Replayed: true`, instead of doing the work twice. Keys last 24
hours and are separate for each user and API key.
Link: /developers | Open Developers

### [feature] Support bundles, prepared only with the owner's consent
An owner can prepare a diagnostic bundle for support under Settings: choose
what goes in, agree to the statement, and download the zip. Secrets and email
addresses are removed first, the consent and every download are in the audit
log, and nothing is sent anywhere unless you send it.
Link: /settings | Open Settings

### [feature] Editions: DLP, Patch & Vulnerability, and Unified
Billing lists the editions with their price per endpoint per month.
Vulnerability management is now its own product, sold with patching as Patch
& Vulnerability. Unified joins DLP to Patch & Vulnerability and adds risk that
combines sensitive data with exploitable vulnerabilities; it appears when your
account team turns it on.
Link: /billing | Open Billing

### [feature] [beta] Choose the beta channel for agent updates
A workspace offered beta can move its agent updates and these notes to the
beta channel and back again at any time.
Link: /rollout | Open Rollout

### [deprecation] Account suspension moves to the platform plane
`POST /api/v1/account/suspend` and `/unsuspend` answer with Deprecation and
Sunset headers and stop answering after 2027-06-30. Use
`/api/v1/platform/tenants/{slug}/suspend` and `/unsuspend`.

## 2026.12.1 — 2026-12-02

### [feature] Create a workspace from your name and work email
The create form no longer asks for the organisation, the workspace address, the data
region or the plan. It asks for your name and a work email, then emails a code. The
organisation and the address come from the email's domain, the first workspace keeps its
data in India, and the plan starts as a 15-day Team trial. After the code signs you in,
rename the workspace, change the plan under Billing, or create another workspace in a
different region.
Link: /signup | Create a workspace

### [deprecation] Region and plan are no longer chosen on the create form
The create form used to collect the data region and the plan before the workspace
existed. It no longer does. The API still requires both, and the page sends India and
Team. A workspace in another region is created from Workspaces once you are signed in.
An older console build still shows the old fields; rebuild the console to pick this up.
Link: /signup | Create a workspace

### [feature] Sign-in lists only the doors this deployment can open
The card is the work email and Continue. Password, a passkey, owner recovery and the
development access token sit under More options, and only when this server actually has
that door. Continue with Google appears only when a Google client id and secret are
configured. The help page lists every door and what support checks when the code email
does not arrive.
Link: / | Sign in

## 2026.11.1 — 2026-11-26

### [security] Break-glass two-person rule
Under Sign-in settings, an owner can make a break-glass request wait for a
second person: while the rule is on, a break-glass request is queued in
Change approvals and takes effect only when a different, step-up-proven
owner or admin approves it; every owner and admin is told at the request
and again at the activation. Turning the rule on (or shortening the
session limit below) asks for nothing; turning it off, or lengthening the
session limit, asks for step-up with the other sign-in weakenings. The
session still ends on its own, capped by the owner's limit, 30 to 120
minutes; a request longer than the limit is refused, and an approval that
finds a longer limit than the request did only ever shortens the grant.
Link: /settings/security | Open Sign-in settings

### [security] SSO required
While on, the emailed one-time code is refused for members: single
sign-on, the owner recovery code, and an open break-glass window stay
open, and those are the only ways in. Turning the setting on tightens
sign-in and asks for nothing; turning it off reopens the email code and
asks for step-up.
Link: /settings/sign-in | Require single sign-on

### [security] Vendor support access is off until an owner grants it
Dataspace support can enter a workspace only while one of its owners has
granted access, for 1 hour, 1 day or 3 days, with a reason and a second-factor
check, under Sign-in settings. Revoking it, or the grant running out, ends any
support session at once. This upgrade turns support access off in every
workspace and ends any support session live at the time; a workspace support
had already entered gets an audit row saying so.
Link: /settings/sign-in | Review vendor support access

### [security] The Outlook add-in does not yet verify the sender
Correcting an earlier change description: the add-in does not verify which
mailbox is sending. The mailbox it reports is recorded on the event as an
unverified mailbox, never as the event's user; it is hidden behind a
pseudonym like any other user when pseudonyms are on, and it never opens an
incident against a named person. Checks are also rate limited per add-in
token. Verified attribution, through the Office nested app authentication
(SSO) token, is planned.
Link: /events | See recorded events

### [security] A longer idle timeout asks for step-up
Saving a longer sign-in idle timeout now asks you to confirm with your second
factor and say why. A shorter one asks for nothing.
Link: /settings/security | Open Security controls

### [security] An IP allow-list is refused behind an untrusted load balancer
While the console is reached through a load balancer the server is not told
to trust (-trusted-proxies), saving any non-empty IP allow-list is refused:
the list would be managed against the balancer's address, and through it
everyone behind it. Saving an empty list (admit everyone) still works, and
the response keeps saying the address in play is the balancer's.
Link: /settings/security | Open Security controls

### [security] Weakening sign-in asks for step-up
A sign-in settings save that weakens sign-in now asks you to confirm with your
second factor and say why: asking fewer roles for a second factor (including
turning the requirement off), starting to accept the identity provider's MFA,
or widening the IP allow-list (adding an entry, widening a range, or clearing
it). Tightening any of these asks for nothing.
Link: /settings/security | Open Security controls

### [security] A week-long offline exception code asks for step-up
Generating an offline exception code for a week now asks for step-up, the same
as approving an exception for a week. Codes for an hour or a day do not.

### [security] Weakening a policy by import or edit asks for step-up
Weakening a policy that is on (enabled, at Notify or Enforce) now asks you to
confirm with your second factor and say why, wherever it is done: switching it
off from its row, moving it to a weaker stage from the Stage menu, saving it in
the editor switched off, with a weaker verdict or with a narrower match (a
detector, dataset, fingerprint, channel or destination taken out), or applying
a policies-as-code file that does any of these. A policies-as-code apply that
prunes policies asks too. Creating a policy, strengthening one, or editing one
that is switched off or in Simulate asks for nothing.
Link: /policies | Review your policies

### [feature] "Open an incident" decides whether a match opens an incident
Until now only the verdict decided: Warn and stronger opened an incident, Allow
and Log did not, whatever the policy's "Open an incident" box said. The box now
decides, from the first publish after this upgrade. The upgrade sets every
stored policy's box to what its verdict already did, so nothing changes until
someone changes the box, and the bundle live at the upgrade keeps the verdict
rule until a new publish replaces it. A policy in Simulate or Notify still
follows its verdict. A publish approval that was waiting for a second person
across the upgrade no longer matches what it was asked for and has to be
requested again.
Link: /policies | Review your policies

## 2026.10.1 — 2026-10-01

### [feature] Grouped sidebar, workspace chip and a split sign-in
Fleet and Protection stay open; Governance, Integrations, Organization and More
fold, and the fold state is remembered per person. The workspace chip names the
tenant on every page, and the sign-in page is a split screen with the three
methods the deployment actually offers.

### [feature] AI response inspection
A new `ai_response` channel: what an AI assistant sends back is captured by the
browser extension and run through detection the same way a prompt is. A policy
on this channel cannot use the `justify` verdict, since there is nobody to ask.
Link: /policies | Review your policies

### [feature] Policy conditions can name a document fingerprint
A condition can now select a fingerprint by name rather than matching any
fingerprinted document, so one policy can treat the board pack differently from
the price list.
Link: /fingerprints | Open Fingerprints

### [feature] A tenant can define its own label hierarchy
Custom labels beyond the four built-in ones, ordered, so a policy can say
"anything at Confidential or above" in the tenant's own vocabulary.
Link: /settings | Open Sign-in settings

### [feature] Escalation contacts
An SLA breach now notifies a tenant-configured list -- a manager, an on-call
rotation -- in addition to the incident's assignee.
Link: /settings | Set escalation contacts

### [feature] Document fingerprints reach the at-rest scanner
Discovery findings now say which fingerprinted document a file matched, not
only that it matched something.
Link: /inventory | Open Data at rest

### [feature] Redaction and sanitization are reported back
When an endpoint rewrites content or strips macros, the event records that it
did, so the console can show what actually left the machine.

### [security] Every authenticated console endpoint is rate limited
A per-principal limit on the console API, alongside the existing throttle on
sign-in. Ordinary use never meets it; a script in a tight loop does.

### [fix] `redact_content` is refused where nothing can rewrite
A policy that asked for redaction on a channel with no rewrite machinery used
to save and silently do nothing. It is now refused at save time.

## 2026.9.30 — 2026-09-30

### [feature] Document fingerprinting
Upload a document and the fleet recognises it, and documents derived from it,
wherever it moves -- without the document itself ever leaving the control
plane in the clear.
Link: /fingerprints | Open Fingerprints

### [security] Sign-in endpoints are rate limited
The unauthenticated single sign-on start and callback endpoints are throttled
per client address.

## 2026.9.24 — 2026-09-24

### [feature] Active sessions and per-session revoke
See every console session you hold and end any one of them, without ending
them all.
Link: /settings | Review your sessions

### [feature] Attachment sanitization as a policy verdict
`sanitize_attachment` strips macros and active content from an outbound
document rather than blocking it outright.

### [fix] `sanitize_attachment` reaches the browser extension
The verdict was computed and never delivered to the browser channel. It is now.

### [feature] Decided approvals
The Approvals page keeps the history: who decided each request, when, and why.
Auditors can read it.
Link: /approvals | Open Approvals

### [feature] Policy version history
Every save of a policy is kept and listed, with who made it and when.
Link: /policies | Open Policies

### [feature] Auto-filed tickets are visible on Incidents
When the risk threshold files a ticket on its own, the incident says so and
links to it.
Link: /incidents | Open Incidents

### [fix] Reopening an incident clears its risk-threshold mark
An incident reopened after a risk breach kept the breach timestamp, so the
threshold could not fire for it again.
