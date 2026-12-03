# AI-native DLP

The fastest-moving pillar and the one with the most planned depth, because AI usage is
becoming the primary exfiltration vector faster than any other channel — and because most
of it is invisible to a product built only around files and USB drives.

## Status

| Status | Items |
| --- | --- |
| Shipped | 7 |
| Partial | 1 |
| Not started | 9 |

## Shipped

### Browser-tab AI assistant interception
`internal/agent/browser/assistants.go`, `web/extension/content.js`. Both typed prompts
(intercepted at submission — Enter or the send button, the last moment the text is still
recallable) and pastes into a chat box. The assistant-host list
(`DefaultAssistantHosts`) ships with the extension so it works before the extension has
ever spoken to the agent, and the agent's own copy — served on the extension's `hello` — is
authoritative, so a bank rolling out its own internal LLM sees prompts to it on the next
browser start rather than after a Chrome Web Store review. Matching is suffix-anchored on a
label boundary (`chatgpt.com` matches every subdomain, not `notchatgpt.com`). Executed, not
just reviewed: `make extension-test` drives a real DOM through both paths and asserts what
the page is left looking like.

### Redact-and-allow verdict
`internal/policy` (`Action.RedactContent`), `internal/agent/decision/redact.go`,
`internal/agent/browser` (`ReasonRedacted`). A policy pairs `redact_content: true` with an
existing verdict — typically `block` — and the event still records that verdict; what
changes is that the endpoint masks the matched spans (using the same
`detection.Match.Redacted` mask `capture_evidence` already uses) and sends the rest
through, instead of stopping the whole operation. Only the browser channel can act on it
today, because answering with different content than was sent needs a synchronous caller.
Full detail in [docs/POLICY_MODEL.md](../POLICY_MODEL.md), section 7. Tested end to end,
including the extension side via a real DOM.

### AI response inspection
`internal/policy/model.go` (`Channel.AIResponse`), `internal/agent/collector/collector.go`
(`ChannelAIResponse`, `OpResponse`), `internal/agent/browser/protocol.go` (`KindResponse`),
`internal/agent/browser/server.go` (`Handle`'s response branch), `internal/server/ingest`
and `internal/server/risk/score.go` (weighted the same as `ai_prompt`), `web/extension/content.js`.
A new channel for an AI assistant's reply, the direction opposite `ai_prompt` — the case
this closes is an internal RAG-backed assistant whose answer to one user surfaces another
user's confidential document, where the prompt itself was entirely clean and only the
response is the leak. `content.js` watches an assistant tab for the reply settling (a
debounced `MutationObserver`, armed after a prompt this same extension helped send) and
reports it through the new `KindResponse` protocol request, sent after the reply has
already rendered on the user's screen. Full content inspection runs on it — the same
detector, exact-match and fingerprint pipeline every other channel shares — so it is not a
dumb "did anything change" signal the way `fim` is; only the enforcement side is limited.
Policy-author detail, including the `block`/`warn` verdict table and the YAML example, is
in [docs/POLICY_MODEL.md](../POLICY_MODEL.md), section 9.

Detective, not preventive, and deliberately so rather than by oversight:

- **No pre-render blocking.** There is no interception point before render the way there
  is for a prompt, paste or upload — the extension sees the reply only once the page has
  already shown it to the user. `Handle`'s response branch sets `Allow` to `true`
  unconditionally; `Reason` is `allowed` / `warn` (message shown, nothing enforced) /
  `flagged` (recorded, and opens an incident if the policy asks for one, but could not be
  withheld) / `suppressed` (kill switch). A `block` or `quarantine` verdict is recorded,
  never enforced, the same shape file-integrity monitoring's own channel already has.
- **No `approve`, `sanitize_attachment`, `redact_content`, or `justify` on this channel.**
  The first three need a caller still waiting on an answer to act on it; this channel's
  request completes after the content it describes has already been shown, so there is no
  answer left to send back that the page would still honor. `internal/server/api/policies.go`'s
  `approvalSafeChannels`, `sanitizeSafeChannels` and `redactSafeChannels` all omit it, and
  a policy naming it with any of those three is refused at publish time rather than stored
  and silently inert. `justify` is refused for a sharper reason: there is no user action
  left to hold behind a business-reason prompt, and `internal/agent/shim.go`'s
  `browserDecider` defers recording a justify verdict until an answer that never comes --
  so a `justify` rule on this channel would not just be unenforced, it would silently lose
  the event. `conditionCanReachChannel` refuses it at publish time instead.
- **Best-effort text diffing, not DOM-structure-aware.** Different chat UIs render
  completely differently, so `content.js` captures the settled reply as text rather than
  parsing each vendor's markup.
- **Armed only right after a prompt sent through this same extension.** A response
  triggered some other way — clicking a suggested-follow-up chip, regenerating an answer,
  a reply to a prompt typed before the extension loaded — may not be watched for and so may
  be missed.

### Local model programs
`IsLocalModelProcess` names Ollama, LM Studio and `llama-server` by the whole
process name. On Windows, a clipboard change while one of those is the
foreground process is reported as an AI prompt, the same way a ChatGPT desktop
copy is. It is recorded, not blocked. The collector does not open the model
file or the documents that program has open. `python.exe` is not on the list.

### AI prompt volume
Fifty or more AI prompts from the same person in an hour add 10 points,
including the prompt being scored. Fewer than 50 adds nothing. A count that
could not be read adds nothing: that is unknown, not a quiet hour. The factor
does not say the prompts were different files. General behaviour analytics
remains unbuilt.

### Indexed repositories
`internal/server/indexed`, migration `0385_indexed_repos.sql`, Settings → Indexed repositories.
The workspace names a host. The only read is `GET /v1/indexed-repos?limit=100`,
which returns `{"names":[...]}`. Up to 100 repository names are kept. File
bytes and embeddings are not fields of that response, so they are not stored.
A failed read keeps the previous names. This is not a Copilot or Cursor client.

### AI host tiers
Settings → AI host tiers. The workspace labels a hostname enterprise or
consumer, at most 40. An AI prompt whose destination is a consumer host adds
10 points. An enterprise host adds none. A host that is not on the list adds
none: that is unknown, not enterprise. The list is not read from a vendor.

## Partial

### Desktop AI clients
`internal/agent/collectors/aidesktop.go`, `internal/agent/collectors/foreground_windows.go`,
wired into `ClipboardCollector` (`clipboard_windows.go`). A standalone desktop AI client
(ChatGPT desktop, Claude desktop) never touches a browser DOM, so the extension-based
interception that already covers `chatgpt.com` has nothing to hook. What this closes: when
the clipboard changes while one of a short, named list of AI-client executables
(`DefaultAIDesktopProcesses` -- `ChatGPT.exe`, `Claude.exe`, `Copilot.exe`) has input focus,
the event is reported as `ai_prompt` instead of plain `clipboard`, reaching the same
policies, risk weighting, and audit trail a browser-based prompt already gets, rather than
being invisible or lost in the generic clipboard channel.

Deliberately narrow, in the ways this entry states rather than lets a reader assume away:

- **A copy-only signal, not a paste-into signal.** `GetClipboardSequenceNumber` (the same
  mechanism the existing clipboard collector already polls) fires on every write to the
  clipboard, not specifically on a paste into a target window -- so "content about to be
  pasted into the AI client" and "content just copied out of it" look identical from here.
  `Operation` stays `clipboard_copy` rather than borrowing `OpPrompt`
  (`internal/agent/collector/collector.go`'s own comment defines that as "a prompt
  submitted," a claim this collector cannot make).
- **Detective, not preventive**, the same shape file-integrity monitoring's own channel
  already has: the copy has already completed by the time this fires, so `block` and
  `quarantine` verdicts on this signal are recorded, not enforced -- there is no
  interception point to hold a clipboard write at.
- **"Copilot inside Word/Excel/Outlook" is not covered.** `WINWORD.EXE`, `EXCEL.EXE` and
  `OUTLOOK.EXE` are the foreground process for the overwhelming majority of ordinary office
  work that has nothing to do with an AI assistant; putting them on the process list would
  flood `ai_prompt` with false positives on every unrelated copy-paste in Word.
  Distinguishing an actual Copilot-pane interaction from ordinary use of the same host
  application needs an in-application signal this agent does not have today, not a
  process-name list -- `aidesktop_test.go`'s
  `TestDefaultAIDesktopProcessesExcludesOfficeHosts` asserts this exclusion directly rather
  than leaving it to be discovered later.
- **Windows only**, matching the rest of this agent's platform coverage for kernel- and
  desktop-level signals.
- **The foreground window is sampled up to 500ms after the copy, not at it.** The collector
  polls the clipboard's sequence number (`clipboardPollInterval`) rather than hooking the
  write itself, so a copy made while an AI client is focused can report as plain `clipboard`
  if the user alt-tabs within that window, and the reverse (an unrelated copy followed by
  quickly focusing the AI client) can report `ai_prompt` for content that never touched it.
  Closing this needs a synchronous hook at the write itself, not a polled counter -- a larger
  change than this slice attempts.

The foreground-process lookup (`GetForegroundWindow` → `GetWindowThreadProcessId` →
`OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` → `QueryFullProcessImageName`, all via
`golang.org/x/sys/windows`'s existing typed wrappers rather than raw syscalls) is compiled
and vetted for `windows/amd64` and `windows/386` -- the same verification status as the rest
of this agent's Windows-native code (see
[docs/AGENT.md](../AGENT.md#verification-status)), not executed on real hardware.
`IsAIDesktopProcess`, the actual matching decision, is a plain cross-platform function with
no such caveat: tested and executed on every CI run (case-insensitivity, exact- not
substring-matching -- `NotChatGPT.exe` and `ChatGPT.exe.bak` must not match, the same
discipline `browser.IsAssistant` already applies to hostnames -- an empty/nil list, and the
Office-host exclusion above). Mutation-tested: substituting a substring match for the exact
one is caught by a dedicated test before being reverted.

## Not started

### Egress proxy for direct LLM API calls
The single biggest remaining gap. A script or tool calling `api.openai.com` or
`api.anthropic.com` directly bypasses the browser channel entirely, as does IDE-embedded AI
(Copilot, Cursor) traffic. This is the same forward-proxy layer general network DLP would
need — one subsystem, deliberately built for AI traffic first rather than as a general
network-DLP product. Needs: an explicit-proxy or transparent-proxy component the agent runs
or the endpoint is configured to route through, TLS interception scoped narrowly to a
named set of AI-vendor destinations (not a general MITM capability), and the same
detection/policy pipeline every other channel already shares.

### Autonomous AI browser agents / computer-use tools
An agent that drives a browser itself across many pages and clicks, rather than one prompt
in one tab. Neither a single paste event nor a single prompt event describes this shape,
and today's interception is built entirely around those two discrete moments. Needs
detection of the driving pattern itself (rapid, scripted multi-page navigation and
interaction) rather than a single interceptable action.

### MCP and plugin/tool-call policy
The concrete, already-common form of the agent-as-actor gap below: an MCP server or a
ChatGPT/Claude plugin is itself a channel a connected assistant reads and writes through,
with zero DLP visibility today. Worth naming on its own rather than folding into the
general agent-as-actor item, because it is not a future format — it is the integration
surface a growing share of enterprise AI deployments already run production traffic
through, this very session's own tool-calling included.

### An agent-as-actor policy model
Every policy here evaluates a human's operation. An AI agent reading files and calling
tools with nobody typing anything in the moment has no actor identity or trigger to
evaluate against today — `policy.Subject` is built for a human user, not a service
principal. Includes defending against prompt-injection-driven exfiltration through an
agent's own legitimate tool access, which content matching alone does not catch, because
nothing "sensitive-looking" was typed by a person. This is the largest, least-scoped item
in this pillar and the one most deserving its own design pass before implementation
starts.

### Shadow-AI discovery
Which AI vendors are actually in use, before they can be governed. Needs the egress proxy
above — today's assistant-host list only sees what it is told to watch, so an
undocumented vendor is invisible by construction rather than merely unsanctioned.

### A live AI-vendor risk feed
Rather than a static host list. `assistant_hosts` says where to look, not whether that
destination's enterprise tier actually has zero-data-retention configured right now for
this specific tenant. A real version reads the vendor's own admin API for that customer's
contracted status rather than trusting a configuration assumption.

### DSPM against RAG/training data
Vector stores, fine-tuning sets. Tied to the cloud/database DSPM gap in
[02-data-channels.md](02-data-channels.md) — the same missing subsystem, a different
target, not a separate one to build from scratch.

### Pre-screening of training and fine-tuning datasets
Before they are used, not only discovering after the fact that sensitive data reached a
vector store or a training job. Preventive rather than the DSPM item above, which is
detection after the data already landed.

### Full transcript capture for AI-governance evidence
Distinct from `redact_content`, which changes what is sent — this is an audit-grade,
separately retained and access-controlled record of prompts and responses, for the
AI-governance framework in [09-compliance-governance.md](09-compliance-governance.md), the
way `capture_evidence` already is for ordinary incidents.

## Suggested build order within this pillar

Desktop AI clients (above) was this list's own smallest-lift item and is now partial — a
clipboard-copy signal for standalone clients, not the file-collector or Office-embedded-
Copilot half of the same gap. AI response inspection (above) was this list's own top-ranked
item and has now shipped — detective only, not the pre-render blocking this pillar would
still need to withhold a leaking response rather than just record it.

1. **Egress proxy** — the one piece almost everything else in this pillar depends on
   (shadow-AI discovery, destination risk-tiering, local/self-hosted runtimes, IDE traffic,
   MCP/plugin visibility for anything not routed through the browser).
2. **MCP/plugin policy, agent-as-actor model** — the largest, most architecturally novel
   item; deserves its own design pass once the egress proxy exists to feed it real traffic.

## Related pillars

- [01-detection-classification.md](01-detection-classification.md) — the engine every AI
  interception point runs content through
- [02-data-channels.md](02-data-channels.md) — the egress proxy this pillar needs is the
  same subsystem general network DLP would need
- [09-compliance-governance.md](09-compliance-governance.md) — the AI-governance framework
  this pillar's transcript capture and vendor-risk feed would evidence
