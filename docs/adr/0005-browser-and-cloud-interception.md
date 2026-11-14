# ADR-0005: Browser extension for web/cloud channels, not TLS interception

**Status:** accepted · **Date:** 2026-09-09 · **Implemented:** 2026-09-11

## Context

USB, clipboard, print, and file copy are local operations we can see directly. Browser
uploads, webmail, and cloud storage are TLS-encrypted streams to third parties. There are
only three ways to inspect them, and the choice shapes the product, the sales cycle, and
the support load. This is a fork in the architecture, not a feature to schedule.

## Decision

**A managed browser extension** for Chrome, Edge, and Firefox, plus file-level control of
cloud-sync client folders (OneDrive, Google Drive, Dropbox) via the file collector.

Local TLS interception is **not** in the product. Network-level inspection is a different
product we are not building (ARCHITECTURE.md §1).

## The three options

**Browser extension** — deployed by group policy, sees form submissions, file pickers, and
paste events with page context (destination origin, tab URL) before the request is made,
which is exactly what a policy wants to reason about. Cannot see non-browser applications.
Requires per-browser implementations. In an unmanaged browser or a browser we don't
support, we see nothing at this layer — though the file collector still sees the file being
read, which is a useful backstop.

**Local TLS interception** — install a trusted root CA on the endpoint and MITM the
machine's own TLS. Sees everything, including native apps. Also: breaks certificate
pinning (Slack, Teams, banking apps, many installers), degrades the security posture of the
machine to make it more inspectable, creates a high-value key on every endpoint, and
triggers a long security-review argument with exactly the customers we are targeting. For a
*bank*, "we install a root CA and decrypt all your TLS" is a conversation that can lose the
deal outright.

**Network proxy / CASB** — different product, different buyer, no endpoint context (which
user, which file, which process), and useless for remote workers off the corporate network.

## Consequences

- We are honest in RFPs that browser coverage is extension-based and enumerate the
  supported browsers. Do not mark "Browser upload ✅" in a feature table without that
  footnote; the gap surfaces during the POC and costs more credibility then.
- A user who disables the extension is detectable (the agent verifies extension presence
  and health via native messaging) and that becomes a policy condition and a device-health
  alert. Detection is the goal, not prevention.
- Native-app uploads (a desktop client posting a file) are covered only by the file
  collector seeing the read, plus process/destination context. Weaker, and we say so.
- Manifest V3 constrains what extensions can block and how. Design for the MV3 model from
  the start rather than porting an MV2 design.
- If a large deal genuinely requires native-app inspection, the answer is a WFP-based
  network callout with metadata-only visibility (destination, volume, process) — not TLS
  decryption. Revisit this ADR if that becomes a repeated blocker.

## Implementation status

Built 2026-09-11. `internal/agent/browser` (protocol, decision path, platform listeners),
`cmd/dssone-browser-host` (the relay), `web/extension` (MV3).

| Consequence above | Where it landed |
| --- | --- |
| Extension sees pickers and pastes with page context | `content.js`; `Request.PageURL` / `TargetURL` |
| A disabled extension is detectable | `KindHello` → `Health.ExtensionOK` → `devices.health_extension_ok` → the console's **Web channel** column |
| Native-app uploads are covered only by the file collector | Unchanged; still true, still stated |
| Design for MV3, not a ported MV2 design | No blocking `webRequest`; interception is `change`, `paste`, and the form's own submission |

Three things this ADR did not anticipate, decided during the build:

- **The relay process is not optional.** The browser spawns its native-messaging host as
  the logged-in user, and the decision needs the policy bundle, the exact-match indexes,
  and the spool key — all of which live in the service's directory precisely so that an
  ordinary user cannot read them. So the host decides nothing and forwards everything.

- **The agent's endpoint for it is reachable by that user, and cannot not be.** No secret
  helps: whatever the host holds, the user can read. The mitigation is to make the
  endpoint worth nothing to hold. The protocol is strictly additive — no message
  suppresses an event, lowers a verdict, retrieves policy, or reads anything back about
  the tenant — the caller cannot assert a user, and its self-reported browser name is
  allowlisted rather than passed through, because that string reaches `ApplicationSel`
  and a free-text value there would satisfy an exception scoped to a trusted application.

- **The destination is the upload target, not the tab.** An upload widget on a corporate
  page that posts to a third-party bucket is the case that matters, and reasoning about
  the tab's origin would get it exactly backwards.

**The extension has not been run in a browser.** The Go side is tested; the MV3
interception points are written and reviewed, not executed — the same standing caveat the
Windows collectors carry in docs/AGENT.md.

_Amended 2026-09-13:_ `content.js` is now executed against a real DOM by
`make extension-test`, which narrows this caveat but does not retire it. What remains
unverified is Chrome itself — the manifest, the service worker, native messaging, and
whether the browser accepts the `input.files` assignment. Running the interception logic
for the first time found a defect the review had passed: a throw while inspecting a
selection discarded the user's attachment silently.

## Addendum, 2026-09-12: the browser is where the user is

Warn and justify were built on this channel first, and not by accident. They are the two
verdicts that need somewhere to ask a question, and the extension is the only surface the
product has that is already in front of the person doing the thing. The Windows shim has
no dialog yet; the browser has a page.

That ordering has a consequence worth stating: a justify policy is enforceable on web
uploads and pastes today and nowhere else. On the file and USB channels the same policy
still resolves as though nobody could be asked. Say so in an RFP rather than letting the
verdict list imply otherwise.
