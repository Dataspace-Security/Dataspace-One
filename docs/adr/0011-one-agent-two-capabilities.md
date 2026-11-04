# ADR-0011: One agent, two capabilities: DLP fails open, patch fails safe

**Status:** accepted · **Date:** 2026-10-31

## Context

[ADR-0004](0004-agent-safety.md) anticipated one agent carrying several Dataspace
products and set the rule that follows from it: a defect in one capability must not take
down the endpoint. For DLP that rule is fail-open, because a DLP product that wedges a
bank's endpoints is worse than one that misses a copy.

Patching points the other way. Its worst failure is not a missed action, it is an
unwanted one: installing a package that is unverified, unapproved, or not licensed for
that device changes what runs on a customer machine. "Fail open" would mean "install
anyway".

## Decision

A single `dssone-agent` carries both capabilities, and the two enforcement directions are
deliberately opposite:

- **DLP fails open.** Unchanged from ADR-0004: shim timeouts, a missing shim or an
  inspection error allow the operation, log it, and raise a health counter.
- **Patch fails safe.** The patch engine installs nothing unless the package signature
  verifies, the package is approved for that device's rollout ring, and the device is
  entitled to the patch feature. Any doubt (bad signature, missing approval, unknown
  entitlement, no bundle) means do nothing and report.

The OS install engine lives in `internal/agent/patch`. The agent's effective feature set
is computed server-side and carried in the signed policy bundle, so an agent cannot turn
a feature on by editing local state, and a feature withdrawn by the server stops on the
next verified bundle.

## Consequences

- Operators must not assume one agent-wide failure mode. The console and docs say which
  direction each capability fails.
- A crash or hang in the patch engine must not stop DLP collection, and the reverse; the
  two run as separate loops inside the agent.
- Entitlement for patch on a device is enforced at the agent as well as the server, using
  the same signed bundle the agent already verifies.

**UNVERIFIED:** the install engine has not been run on real hardware, and the combined
agent has not been installed from the merged MSI. The fail-safe behaviour is covered by
tests that have not been executed on this branch. Deferred to CI and to a real-endpoint
pilot.

## Alternative rejected

**Ship patching as a second agent.** Isolation between the two is stronger and each can
fail in its own direction without sharing a process. Rejected because it doubles the
install footprint, the enrolment, the certificate rotation and the tamper-protection
surface on every endpoint, which is the cost customers complain about most. Process-level
separation inside the one agent gives most of the isolation for none of that cost.
