# ADR-0004: Agent safety, fail-open, and staged rollout

**Status:** accepted · **Date:** 2026-09-09

## Context

We intend one agent to carry multiple Dataspace products (DLP, asset management, patching).
That is the right product architecture and it concentrates risk: a defect in the DLP path
takes down every other product on the endpoint, on every customer, simultaneously.

A kernel-mode component that crashes or hangs does not degrade a laptop — it bricks it. The
industry has a recent, expensive demonstration of what a bad content update pushed to a
fleet of kernel agents does to a vendor. Content updates are exactly what a DLP product
pushes constantly.

## Decision

Five controls, all required before the first enforcement release. Not later.

**1. Thin shim, thick user mode.** The kernel/ES component intercepts, forwards, and
applies a verdict. It parses nothing, matches nothing, and evaluates no policy. All parsing
of untrusted content — the highest-risk code in the product — runs in a user-mode process
that can crash and restart harmlessly.

**2. Fail open by default.** The shim applies a hard timeout (5 s) on the user-mode round
trip and permits the operation on expiry, on crash, and on service absence. Fail-closed is
available as a per-policy tenant setting for customers who demand it; it is never the
default and the console warns when it is enabled.

**3. Content and policy updates are staged, always.** No update reaches a full fleet
directly:

```text
Dataspace internal fleet ─► 1% canary ─► 10% ─► 50% ─► 100%
        each ring must hold for a minimum soak period, and
        automated health signals halt promotion:
          · agent crash rate
          · verdict timeout rate
          · CPU/RSS regression
          · block-rate anomaly (a spike = probable false-positive storm)
```

This applies to detector updates and policy bundles, not only agent binaries. Detector
updates are the highest-frequency change and therefore the highest risk.

**4. A kill switch that does not need the agent to be healthy.** A signed
"disable enforcement" directive that the shim honours independently of the user-mode
service, plus a documented offline procedure (safe-mode registry key / boot argument) that
support can walk a customer through by phone when the machine will not boot. Write this
runbook before the first customer install, not during the first outage.

**5. Watchdog and self-heal, bounded.** The service restarts on crash with exponential
backoff and a cap. After N crashes in a window it stays down and reports, rather than
crash-looping forever. A crash-looping security agent is worse than a stopped one.

## Consequences

- Verdict latency increases by the shim↔user-mode hop. Accepted; the latency budget in
  ARCHITECTURE.md §4 is set with the hop included.
- Staged rollout means detector updates take hours to reach a full fleet rather than
  minutes. Accepted. There is no DLP emergency that justifies an unstaged fleet-wide push.
- The kill switch is itself a security-sensitive control: it must be signed, tenant-scoped,
  audited, and it must never be reachable by a local user.

## Patching is the opposite posture: fail-safe

The fail-open rule above is for the DLP core, where failing closed would block a user's work.
Patch installation is the reverse: withholding a patch is safe, installing an unverified one is
not. `internal/agent/patch` therefore runs as a separate set of goroutines with its own recover,
and installs nothing unless the signed ticket verifies (pinned key, device, expiry, approval,
entitlement) and the staged file re-hashes clean. A patch error or panic never reaches the DLP
loops. The two-phase flow (stage and download in the background, install on an admin trigger,
the user's choice or the deadline) is described in `docs/AGENT_PROTOCOL.md`, "The agent's
two-phase engine".

## Implementation status

| Control | State |
|---|---|
| 1. Thin shim, thick user mode | **User-mode half done.** `internal/agent/verdict` is the service side of the split: the wire contract, the decision path, and the counters. It parses a fixed binary frame and answers allow/deny, and the driver is told about nothing else. The kernel minifilter itself is not written, and cannot be until the EV certificate lands (M0) — unsigned drivers do not load. **Linux user-mode enforcement built (UNVERIFIED: no Go toolchain on the build host, never compiled or run):** a fanotify `FAN_OPEN_PERM` enforcer (`internal/agent/verdict/fanotify_*.go`) shares this package's Decider, budget and counters; see [../ENFORCEMENT_LINUX.md](../ENFORCEMENT_LINUX.md). |
| 2. Fail open by default | **Done on our side.** Every path out of `verdict.Server.decide` that is not a clean policy decision permits: budget expiry, panic, evaluation error, overload past 64 in flight, unparseable frame, unknown protocol version. The service holds itself to a 2 s budget inside the shim's 5 s so the fail-open is *ours* — recorded, counted, and visible in the console — rather than the driver's and invisible. Per-policy fail-closed is **built in the agent and the policy model (UNVERIFIED)**: `policy.Action.FailClosed`, honoured only when the 2 s budget expires for an applicable fail-closed blocking policy while enforcement is applied; every other failure still permits. The API refuses it on a non-blocking verdict. **The console warning when it is enabled is deferred** (no console UI built yet). |
| 3. Staged updates | **Done for policy bundles.** `internal/server/rollout` + `policy_rollouts`. Every publish starts at the internal ring; promotion is gated on crash rate, verdict-timeout rate, RSS, and CPU against a 30-minute soak. Block-rate anomaly is not yet a gate. Detector and binary updates are not staged because they are not yet distributed at all. |
| 4. Kill switch | **Done in the half that can exist now.** Per-tenant, admin-only, reason required, audited; delivered on the heartbeat and honoured by the decision loop, which keeps inspecting and reporting while suppressed. The two parts still outstanding both need the shim: honouring the switch independently of an unhealthy user-mode service, and signing the directive. Until then the switch is authenticated by mTLS rather than signed, which is weaker: it trusts the control plane's TLS identity, not a key the agent pinned. |
| 5. Watchdog and self-heal | Partly. `recoverLoop` keeps one failing goroutine from taking the process down and counts crashes into the heartbeat, which is what feeds control 3. The service-level restart cap belongs with the Windows service work. |

Two consequences of building 3 and 4 before the shim are worth recording, because both are
visible to a customer today:

- A device holding **no** policy at all is exempt from staging (`internal/server/agentapi/policy.go`).
  Rings protect a fleet from a change; a machine with nothing has no position to protect, and
  making it wait out four soaks for its first bundle is a real gap in coverage traded against a
  regression it cannot suffer.
- Halting a rollout stops the bundle spreading; it does not recall it from rings that already
  have it. Pulling it back means pushing another change to machines that are, so far as anyone
  knows, fine. Rolling back is a separate, deliberate act and is not built yet — the
  `rolled_back` status exists in the schema and nothing sets it.
- `verdict_timeouts` and `shim_healthy` are promotion gates, and until the verdict channel
  existed nothing produced either of them — the gate was comparing a constant zero against a
  threshold and passing every time. A health signal nothing emits is worse than no gate,
  because it reads as evidence.

**Stage 5 final status (UNVERIFIED).** Control 1: Linux user-mode enforcement built;
Windows minifilter/WFP and macOS Endpoint Security remain scaffolding only
([../ENFORCEMENT_SHIMS.md](../ENFORCEMENT_SHIMS.md), [0016](0016-enforcement-shim-scope.md)),
so Windows and macOS are detect-only. Control 2: per-policy fail-closed built, console
warning deferred. Controls 3-5: unchanged by Stage 5. Nothing in Stage 5 was compiled or
run; the lab plan that would exercise these controls on real machines is
[../validation/README.md](../validation/README.md) and has **not been executed**.

**None of the enforcement path has run on Windows.** The verdict channel's semantics are
tested — budget, fail-open, overload, framing, and the kill switch end to end through a real
control plane — over a loopback transport, because the named pipe is the one piece nobody
on this team can execute. `Listen()` compiles and vets for `windows/amd64` and
`windows/386` on every change and has never been run. See docs/AGENT.md.
