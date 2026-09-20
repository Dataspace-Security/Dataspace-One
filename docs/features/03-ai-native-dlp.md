# AI-native DLP

The fastest-moving pillar and the one with the most planned depth, because AI usage is
becoming the primary exfiltration vector faster than any other channel — and because most
of it is invisible to a product built only around files and USB drives.

## Status

| Status | Items |
| --- | --- |
| Shipped | 2 |
| Not started | 15 |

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

### AI response inspection, not only the prompt
Everything shipped so far governs what goes *into* an assistant. Nothing inspects what
comes back — the sharper case being an internal RAG-backed assistant whose answer to one
user surfaces another user's confidential document, where the prompt itself was entirely
clean and only the response is the leak. Needs the response body on the same synchronous
path the prompt already has (`browser.Response` would need to carry the assistant's own
reply back through for inspection before it renders, which is a materially harder
integration than intercepting a request the extension controls).

### Local and self-hosted model runtimes
Ollama, LM Studio, an on-prem inference server. A different shape of risk from a cloud
vendor: the exposure is a local model file or a local port, not a destination domain, so
the assistant-host list and the planned egress proxy both miss it entirely. Needs a
collector that recognises a local inference server process and the files it reads (a
model checkpoint, an internal document mounted as a RAG source for it).

### Desktop AI clients
ChatGPT desktop, Claude desktop, Copilot inside Word/Excel/Outlook — none of these touch a
browser DOM. Needs the existing clipboard/file collectors taught to recognise an AI-client
destination process, reusing `collector.Actor.Process` matching that already exists for
other purposes.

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

### Destination risk-tiering
An enterprise, zero-data-retention AI tenant is a different policy risk than the same
vendor's consumer product. Needs the egress proxy above, since today's interception has no
concept of "which contract tier is this destination" — only "is this host on the list."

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

### AI-usage volume and pattern anomaly detection
Fifty prompts summarising fifty different customer files in an hour is a real signal even
when every individual prompt passes content inspection clean — an AI-specific instance of
the general UEBA gap in [05-incident-response-risk.md](05-incident-response-risk.md),
narrow enough to be tractable well before general UEBA is.

### Coding-assistant index/embedding visibility
Copilot- and Cursor-class tools index an entire codebase into their own cloud
continuously, which is a different leak shape from a live prompt and is not covered by
intercepting chat traffic at all. Needs visibility into what has been indexed, likely via
the vendor's own admin/audit API rather than local interception.

## Suggested build order within this pillar

1. **Desktop AI clients** — smallest lift, extends collectors that already exist.
2. **AI response inspection** — high value, contained to the existing browser channel's
   protocol, no new subsystem.
3. **Egress proxy** — the one piece almost everything else in this pillar depends on
   (shadow-AI discovery, destination risk-tiering, local/self-hosted runtimes, IDE traffic,
   MCP/plugin visibility for anything not routed through the browser).
4. **MCP/plugin policy, agent-as-actor model** — the largest, most architecturally novel
   item; deserves its own design pass once the egress proxy exists to feed it real traffic.

## Related pillars

- [01-detection-classification.md](01-detection-classification.md) — the engine every AI
  interception point runs content through
- [02-data-channels.md](02-data-channels.md) — the egress proxy this pillar needs is the
  same subsystem general network DLP would need
- [09-compliance-governance.md](09-compliance-governance.md) — the AI-governance framework
  this pillar's transcript capture and vendor-risk feed would evidence
