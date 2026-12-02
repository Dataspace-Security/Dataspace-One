# ADR-0018: Three modules on one agent

**Status:** accepted · **Date:** 2026-12-02

## Context

[ADR-0013](0013-dssone-naming.md) named one platform and two products, endpoint
DLP and the Patcher, on one server, one agent and one CLI. The console and the
agent already do a third job that was never given a name: device inventory,
agent lifecycle, grouping, device and USB identity, posture and remote
diagnostics. Calling that "part of DLP" hides it. Calling it an MDM would
claim Jamf and Intune.

## Decision

- The platform has three modules: **Endpoint**, **DLP** and **Patch**.
- One binary, `dssone-agent`, runs all of them on the machine, plus
  vulnerability assessment and recovery. There is no second agent.
- [ADR-0011](0011-one-agent-two-capabilities.md) still sets the failure
  directions. DLP fails open. Patch fails safe. Vulnerability assessment
  only reports. Recovery does nothing when the artifact is missing.
- They share that agent, one inventory, one identity system, one policy
  distribution path, one audit trail and one console.
- Endpoint does not enrol a machine the way an MDM does, and it does not lock
  or wipe. Those stay integrations.
- USB identification belongs to Endpoint. Whether a file may leave on that USB
  device belongs to DLP. The installed version belongs to Endpoint. Deploying
  an update belongs to Patch.
- The licence file is unchanged. It grants `dlp` and `patcher`. Endpoint is not
  a third key. [ADR-0012](0012-per-endpoint-feature-entitlement.md) still
  decides which features a device may run.
- [ADR-0013](0013-dssone-naming.md) still decides the binary names and the
  `DLP_*` configuration names. This record only changes the product count.
- The console keeps six sections. Endpoint is Devices. DLP is Protect and
  Incidents. Patch is the Patches tabs inside Devices.

## Consequences

- Docs that say "two products" as the current shape are updated. ADR-0013 is
  not rewritten.
- A catalogue row is still not an installer. Firmware, BIOS and Kubernetes
  are deployed only when this agent, or a named integration, has a method.
  Queue item 23 in [ENTERPRISE_PLATFORM.md](../ENTERPRISE_PLATFORM.md) is the
  recovery rule: we keep the previous image ourselves when the vendor has no
  downgrade.
- A later licence key for Endpoint would be a new decision, not a consequence
  of this one.
