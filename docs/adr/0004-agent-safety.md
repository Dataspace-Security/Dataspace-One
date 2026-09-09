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
