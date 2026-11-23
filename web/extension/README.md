# Dataspace DLP browser extension

The web half of the endpoint agent. ADR-0005 chose an extension over local TLS
interception; this is that decision made concrete.

## What it does

- **File uploads.** A file chosen in a picker or dropped into a page is held,
  inspected, and either attached or refused with a notice saying why.
- **Paste.** Text pasted into an input, textarea, or contenteditable is held and
  inspected the same way. This is the case no file collector can ever see — a
  customer list pasted into a webmail compose window never touches the disk.
- **Health.** It announces itself to the agent on browser start and every thirty
  minutes. An agent that stops hearing from it reports the device as having no
  browser coverage, which is how a user disabling the extension becomes visible
  rather than silent.

## What it does not do

- It cannot see native applications. A desktop client posting a file is covered
  only by the file collector seeing the read, which is weaker, and ADR-0005 says
  so in the RFP language rather than hiding it.
- It cannot block at the network layer. Manifest V3 removed blocking
  `webRequest`, so interception is at the DOM level: `change`, `paste`, and the
  form's own submission. A page that constructs an upload entirely inside a
  worker and a `fetch` is not intercepted today.
- It makes no decisions. It has no policy, no detectors, and no way to reach
  either — everything it knows comes back from the agent as allow or deny. See
  the package comment on `internal/agent/browser` for why the decision is not
  allowed to happen in browser-adjacent code.

## Layout

| File                        | Role                                                          |
| --------------------------- | ------------------------------------------------------------- |
| `manifest.json`             | MV3 manifest. Content script at `document_start`, all frames. |
| `background.js`             | Service worker. The only part that speaks native messaging.   |
| `content.js`                | Runs in the page. Intercepts, asks, replays or refuses.       |
| `account.js`                | Reads which kind of account the page is signed in with.       |
| `explain.js`                | The "why, instead, ask for an exception" panel.               |
| `native-host-manifest.json` | Registers `dssone-browser-host` with the browser.                |

## Installing it

The extension is deployed by group policy in a managed fleet — `ExtensionInstallForcelist`
on Chrome and Edge — so that a user cannot remove it without that being visible.
Loading it unpacked is for development only.

The native host manifest has to be registered separately, because the browser
will not launch a host it has not been told about:

- **Windows:** write the manifest path to
  `HKLM\Software\Google\Chrome\NativeMessagingHosts\com.dataspace.dlp`
  (and the `Microsoft\Edge` equivalent).
- **macOS:** place it in
  `/Library/Google/Chrome/NativeMessagingHosts/com.dataspace.dlp.json`.
- **Linux:** `/etc/opt/chrome/native-messaging-hosts/com.dataspace.dlp.json`.

`allowed_origins` must name the extension's real ID. Left as published, it is a
placeholder and the browser refuses to start the host — deliberately: an
`allowed_origins` wildcard would let any extension the user installs drive the
DLP channel.

## Verification status

The Go side of this channel — framing, the decision path, the fail-open
behaviour, and what reaches policy — is covered by tests in
`internal/agent/browser`.

`content.js` itself is now executed: `make extension-test` loads the real content
script into a real DOM (happy-dom, driven by vitest) and dispatches real events at
it. That covers the interception logic for all three channels — a file chosen in a
picker, text pasted into a box, a prompt submitted with Enter — and asserts on what
the page is left looking like: whether the event was cancelled, whether the
composer was cleared, whether refused content was kept out, and whether the agent
was asked at all. Running it for the first time found a real defect: any throw
while inspecting a selection became an unhandled rejection *after* the files had
been taken out of the input, so the user's attachment vanished with no notice.

**Three things are still not executed, and a green suite is not evidence about
any of them:**

- **Chrome itself.** Nothing here loads the extension as an extension. The
  manifest, the service worker's lifecycle, `document_start` timing, and whether
  Chrome accepts the `input.files` assignment at all are unverified — happy-dom
  makes `input.files` read-only, so the tests define it per element and the
  extension writes to a property descriptor rather than the real setter.
- **Native messaging.** `background.js` is not exercised. The Go end of the wire
  is tested; the browser end of it is not.
- **The justification dialog's buttons.** They live in a closed shadow root by
  design, so no test can reach in and click them. That is a deliberate trade:
  a page cannot forge a click on them either.

Treat those three as unverified until someone loads it in Chrome and watches a
file picker, exactly as `docs/AGENT.md` does for the Windows collectors.

## AI assistants

Prompts to ChatGPT, Claude, Gemini, Copilot and the rest are intercepted at
**submission** — Enter, or the send button — not at every keystroke. Watching
input events would mean a round trip per character and a decision made on half a
sentence; submission is the last moment the text is still ours and the first
moment it is complete.

This is deliberately separate from the paste handler. Paste already caught a
customer list dropped into a chat box; what a bank actually worries about is
somebody _typing_ an account description one sentence at a time, which no paste
handler ever sees.

The host list comes from the agent on the first hello and is cached in
`chrome.storage.local`, so a newly sanctioned internal LLM is watched on the next
browser start rather than after a store review. A built-in copy ships with the
extension so it works before it has ever reached the agent. The list decides
where the extension _looks_; what happens is a policy matching on the
destination domain, the same as any other channel.

A refused prompt is **not** put back in the composer. Leaving it there is one
Enter away from being sent again, and the user has already been told why.

## Explaining a stop, and asking for an exception

When the agent's answer names a policy (`policy_name`, `data_types`, `instead`,
`approved_tool_url`, `exception_token`), a block, warning, redaction or justification
prompt shows **why** (the policy and the data in plain words), **what to do
instead**, and **Ask for an exception**: a reason and 1 hour / 1 day / 1 week, sent
to the agent as `kind: "exception"` quoting the token. It lands in the console's
Exception requests queue. Approving it there records the decision; it does not yet
lift the policy on this device, and the panel never claims it will. An answer from
an older agent carries none of these fields and gets the plain notice as before.

The panel is a closed shadow root, like the justification dialog. `explain.js`
takes the shadow mode as an option so `test/explain.test.js` can open it and click
through the request; `content.js` never passes it.

## Which account is signed in

`account.js` sends the agent the **domain** of the account a page shows (never
the address), or that the site only hosts personal accounts, and only when the
data is going to the page's own site. Per site, what it reads, and what it cannot,
is in the file's header comment and in `docs/POLICY_MODEL.md` §10. It reads Gmail's
and Drive's account button, OneDrive/SharePoint and outlook.live.com hosts, and
Outlook-for-work login hints; everything else is unknown, and unknown matches no
account rule.

**Not verified in a browser:** the Google and Microsoft markup this relies on is
described in the tests as data, not loaded from the real sites. A redesign of
either can make an account unknown (never wrongly corporate). `background.js`
forwarding the new fields is, like the rest of `background.js`, not executed by
the suite.
