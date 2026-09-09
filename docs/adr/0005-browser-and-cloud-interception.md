# ADR-0005: Browser extension for web/cloud channels, not TLS interception

**Status:** accepted · **Date:** 2026-09-09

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
