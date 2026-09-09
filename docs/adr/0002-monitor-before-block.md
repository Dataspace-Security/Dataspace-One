# ADR-0002: Ship a monitor-only agent before any enforcement

**Status:** accepted · **Date:** 2026-09-09

## Context

Blocking requires a Windows kernel minifilter driver (EV cert + attestation signing) and,
on macOS, an Apple Endpoint Security entitlement that must be granted before any code can
run. Both are long-lead-time dependencies with outcomes we do not control.

Separately, no enterprise turns on DLP blocking at go-live. Every real deployment runs in
monitor mode for weeks first, because blocking a partner's contract upload during quarter
close costs more than the leak it prevented.

## Decision

M1 ships a **user-mode, monitor-only Windows agent** with no kernel component. Enforcement
lands in M2, after the detection engine's false-positive rate has been measured against
real customer traffic.

## Consequences

- Time to a sellable product drops from roughly a year to a few months. "Show me where our
  sensitive data is and where it's going" is a product people pay for.
- The false-positive rate gets measured on real data before a false positive can stop
  someone's work. This is the difference between an enforcement launch and an enforcement
  incident.
- Kernel work starts against a detection engine that is already stable, so driver debugging
  isn't tangled up with detection-logic debugging.
- The Apple entitlement application and driver signing proceed in parallel on the calendar,
  off the critical path.
- Risk: competitors will call monitor-only "not real DLP" in bake-offs. Accepted — we have
  an enforcement roadmap with dates, and every honest buyer knows they're starting in
  monitor mode anyway.
- Risk: the agent architecture must not assume monitor-only. The decision loop returns a
  verdict from day one; in M1 the verdict is recorded rather than applied. Enforcement is
  wiring the shim to an existing decision, not retrofitting decisions.
