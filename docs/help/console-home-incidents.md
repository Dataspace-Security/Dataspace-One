# Console help: Home and Incidents

The console has six sections in the sidebar: Home, Incidents, Protect, Devices, Reports and
Settings. Each section's pages are tabs across the top. This page covers **Home** and
**Incidents**. The others: [Protect](console-protect.md), [Devices](console-devices.md),
[Reports](console-reports.md), [Settings](console-settings.md). A page that names roles is
listed only for those roles; the server is what actually refuses.

## Home

### Home (`/`)
The workspace at a glance: open incidents, devices and their health, what needs a decision.
The first time an owner or admin signs in to an empty workspace, Home hands over once to
**Get started** (`/welcome`): install the agent on one laptop, publish a starter bundle in
monitor mode, watch the first events, invite the team. Each tick is read from what the
workspace has actually done.

## Incidents

### Incidents (`/incidents`)
What the agents reported that a policy says needs a person. Statuses: new, triaged,
investigating, waiting, escalated, resolved and closed; the status menu offers only the
moves the server allows, and each move is kept in the incident's status history. An
incident shows its events, the person's and file's chain across channels, whether the
person is a repeat offender, the risk score and its factors, and, where the workspace uses
pseudonyms, a **Reveal** request a second person must approve. Create a ticket or download a
CERT-In report (with the 6-hour deadline shown) from here; isolating the device is on the
device's page.

### Events (`/events`)
Every event the agents sent, including those that raised no incident: channel, operation,
verdict, data types, the context it was decided in (time, network, location), the true file
type, and "one of N events in this action" when several events belong to one user action.

### Requests (`/requests`)
Exception requests: operations held by an `approve` verdict on a device (a browser upload,
an AI prompt or a print job) waiting for someone to decide, and two-person change approvals
(`/change-approvals`).

### Approvals (`/approval-inbox`)
The approval engine's single inbox: every kind of request (temporary access, DLP exception,
USB access, data transfer, patch, driver, firmware, configuration change, admin privilege,
automation action) with its stage progress. Decide, use an emergency approval (owner, with
step-up and a reason), withdraw, or resubmit. Every role sees the page; you see what you may
decide and what you asked for. See
[features/16-approvals-workflows.md](../features/16-approvals-workflows.md).

### Self-service (`/service-requests`)
Owners, admins, analysts and auditors. What employees asked for in the portal: USB access,
a DLP exception or software. Someone other than the requester decides. Approving records the
decision and tells the person; it does not itself unblock the device or install anything.

### Insider risk (`/insider-risk`)
Owners, admins, analysts and auditors. Repeat offenders, unusual volume against each
person's own baseline, and cross-channel chains, with per-person and per-file timelines
(`/timeline`). Indicators only: you can mark one reviewed or dismissed, and nothing here
changes a device or a person's access. See
[features/21-insider-risk-self-service.md](../features/21-insider-risk-self-service.md).

## For employees

A person with the employee role sees only their own pages:

- **My activity** (`/my-activity`): their own recent events in plain words, unless the
  workspace hides them. (A false positive is reported from the notice on the device itself.)
- **My requests** (`/my-requests`): ask for USB access, a DLP exception or software, follow
  it, withdraw it. A browser block or warn prompt links here with the rule filled in.

Both are available in English, Hindi, Marathi, Tamil, Telugu, Bengali, Kannada and Gujarati.
