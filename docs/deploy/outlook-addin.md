# The DSS ONE Outlook add-in: email policy in desktop Outlook

> **Status: built, not yet tested against a real Outlook.** The add-in's logic
> is tested against a stand-in for Office.js, and the server endpoint end to
> end against a real database. Nobody has yet loaded it into Outlook for
> Windows, Outlook for Mac, the new Outlook or Outlook on the web. Treat the
> first deployment as a pilot: deploy to a test group first (below).

The browser extension covers Gmail and Outlook on the web. Mail written in a
desktop client never passes through a browser, so the email channel there is
an Outlook add-in: when someone presses **Send**, Outlook runs the add-in
(Smart Alerts, `OnMessageSend`), the add-in posts the message to DSS ONE, and
DSS ONE answers with what the tenant's email policies say:

| Verdict | What the person sees |
| --- | --- |
| allow, log | Nothing; the message is sent. |
| warn | The policy's message, with **Send anyway** and **Don't send**. |
| justify | The policy's message and **Give a reason**, which opens the DSS ONE pane: the person picks or writes a business reason, it is recorded, and the next Send goes through. |
| block (and approve, which has no queue an add-in can wait on) | The policy's message; the message is not sent. |

The check is the endpoint's own: `POST /api/v1/mail/check` runs
`internal/agent/decision` over the tenant's latest published bundle, so the
same rule blocks the same PAN to the same outside recipient in Gmail and in
Outlook, with the same message. Events are recorded as channel `email`
against a stand-in device called **Outlook add-in** (retired from the moment it is created: it takes no
seat and raises no coverage gap). Only messages a policy matched, or that
carry confidential or restricted data, are recorded -- not every message the
organisation sends.

The sending mailbox is **not** the event's user. The add-in sends the address
Outlook reports, but nothing it sends lets DSS ONE verify it (see "The token"
below), so the event records no user and shows the address as **unverified
mailbox**; an incident the event opens names nobody. The policy is still
evaluated against that mailbox, so a rule scoped to a person decides that
person's send the same way.

## What leaves Outlook

- the subject and the body as plain text;
- the recipients' **domains** (To, Cc, Bcc), never their addresses;
- file attachments up to 5 MB each, at most ten (larger ones by name and size
  only; attached Outlook items and cloud links are not read);
- the sending mailbox's address.

Nothing is kept beyond the event the policy produces, which carries no message
content -- the same rule as every other channel. Messages are not stored.

## Requirements

- A DSS ONE server reachable from every mailbox over HTTPS, with its public
  address set (`-base-url`). The add-in's pages and script are served from
  that origin (`/api/v1/mail/addin/assets/`), and Office requires HTTPS.
- Outlook with Mailbox requirement set **1.12** (Smart Alerts): Outlook on the
  web, the new Outlook on Windows, classic Outlook on Windows (Microsoft 365,
  version 2206 or later), Outlook on Mac (new UI). Set **1.14** adds the
  **Give a reason** button and **Send anyway** for warnings; on a client
  without it, a justify holds the message without the button, and a warning
  is not shown.
- Microsoft 365 with permission to deploy add-ins (Global admin, or Exchange
  admin with the Integrated apps role).

## Deploying

1. **Issue the token.** In the DSS ONE console: **Settings → Outlook add-in →
   Issue token**. Download the manifest it offers. It is
   `web/outlook-addin/manifest.xml` with this server's address and the token
   filled in, and it is the only time the token is shown.
2. **Deploy it centrally.** In the [Microsoft 365 admin centre](https://admin.microsoft.com):
   **Settings → Integrated apps → Upload custom apps** (the older route is
   **Settings → Add-ins → Deploy Add-in → Upload custom apps**). Choose
   *Office Add-in*, upload `dssone-outlook-manifest.xml`, and assign it:
   start with a pilot group, then the whole organisation. Choose
   **Fixed (Default)** so users cannot remove it.
3. **Wait.** Centralised deployment reaches Outlook within a few hours (up to
   24). The add-in then shows as **DSS ONE** in the compose ribbon, and the
   token's "last checked a message" line in the console starts to move.

Microsoft's reference: *Deploy add-ins in the Microsoft 365 admin center* and
*Smart Alerts and OnMessageSend walkthrough*. Smart Alerts add-ins cannot be
published to AppSource with `SendMode` other than `PromptUser`; this one uses
`SoftBlock` and is deployed centrally only, which is what that mode is for.

## The token

- Scoped to `POST /api/v1/mail/check` and nothing else: it cannot read events,
  devices, policies or anything in the console.
- It is in the manifest every mailbox loads, so it is **not a secret from the
  organisation's own staff**. What someone holding it can do is submit a
  message for checking -- which records at most an event in this workspace's
  console, carrying whatever mailbox they claim as an unverified mailbox,
  never as the event's user -- and learn the verdict for that message. The
  server bounds how many checks one workspace runs at once, and how many one
  token makes per minute (past that, the check is answered 429 and the add-in
  lets the message go).
- **Rotate** it in the console when it may have leaked or a person with access
  leaves: the old token stops working at once, so deploy the new manifest
  straight away (until then Outlook sends without checking). **Revoke** stops
  checking altogether.
- The token travels in the add-in's URLs (`?k=`). The DSS ONE server does not
  log query strings; a reverse proxy in front of it may, and should be told
  not to for `/api/v1/mail/`.

## Failing open

`SendMode="SoftBlock"`: a message a policy blocks is not sent, but if the
add-in cannot run, Outlook lets the person send. If DSS ONE does not answer
within 20 seconds, answers with an error, or the token is revoked, the add-in
lets the message go. That is the same stance every other DSS ONE channel takes:
a mail outage caused by the DLP product is not a trade anyone accepts.

## What it does not cover

- Mail sent from other clients (Apple Mail, Thunderbird, mobile apps) or from
  a mailbox the add-in is not deployed to.
- Mail sent by scripts, connectors or transport rules (no Send button).
- Text inside image attachments (the server has no OCR), encrypted or
  password-protected attachments (reported as such by extraction, not read).
- `Send anyway with a reason` is recorded per message; someone determined to
  bypass it can edit the add-in's per-message note. The reason they gave, or
  the fact that they gave none, is still the record.

## Files

| File | |
| --- | --- |
| `web/outlook-addin/manifest.xml` | the add-in-only manifest template (`{{ORIGIN}}`, `{{TOKEN}}`) |
| `web/outlook-addin/launchevent.js` | the on-send handler; one file, because classic Outlook on Windows loads it alone in a JavaScript-only runtime |
| `web/outlook-addin/commands.html` | the event runtime page for the web and new Outlook |
| `web/outlook-addin/taskpane.html`, `taskpane.js` | the "Give a reason" pane |
| `internal/server/api/mail_addin.go` | the endpoint, the token, serving the files |
| `internal/server/mailcheck` | the check |

Tests: `node --test web/outlook-addin/test/launchevent.test.js`,
`go test ./internal/server/mailcheck/`, and the DB-backed
`TestACheckRecordsTheEventAgainstTheAddinDeviceAndRotationRevokes` in
`internal/server/api`.
