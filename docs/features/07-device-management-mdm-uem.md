# Device management (MDM/UEM)

Deliberately out of scope as a product boundary — see
[docs/ARCHITECTURE.md](../ARCHITECTURE.md). The plan is integration with a customer's
existing Jamf, Intune, or Workspace ONE, not this product becoming one of them. Included
here as its own pillar precisely so that boundary is a decision on record, not a gap nobody
chose.

## Status

| Status | Items |
| --- | --- |
| Shipped | 0 |
| Not started | 3 |

## Why integrate rather than build

MDM/UEM (device enrollment profiles, OS configuration, conditional access, lock/wipe, app
deployment) is a different product with a different buyer — an IT operations team, not a
security/compliance team — and a mature, entrenched competitive set (Jamf Pro,
Workspace ONE, Intune, all covered in earlier discussion of this catalogue's scope). This
product already has the one piece that would matter if it did build native MDM — a
per-tenant PKI ([11-platform-deployment.md](11-platform-deployment.md)) — but building
enrollment profiles, conditional access, and app deployment on top of it is a multi-quarter
program competing directly with entrenched vendors, for a capability this product's actual
buyer does not need it to own.

## Not started

### Deploy the agent through a customer's existing MDM
Packaging work, not a new subsystem. A Jamf policy, an Intune Win32/LOB app, an SCCM
package, so a bank's existing device team pushes this agent the way they push everything
else. `cmd/dssone-agent`'s single unattended `install` command already anticipates this shape
(see the code comment at `cmd/dssone-agent/main.go` naming Jamf directly as an example
deployment mechanism) — what's missing is the actual packaging artifact for each tool
beyond the raw MSI.

### Read device compliance posture from Jamf/Intune APIs
As a risk-scoring input: disk encryption on/off, OS patch level, jailbreak/root state,
pulled from the Graph API (Intune) or the Jamf Pro API. Feeds directly into
[05-incident-response-risk.md](05-incident-response-risk.md)'s additive risk model —
"unencrypted, unpatched laptop just tried to copy a customer file to USB" is a materially
higher-risk incident than the same event on a compliant machine, and today's risk score has
no way to know the difference.

### Native enrollment profiles, OS configuration, conditional access, lock/wipe
Only if the product boundary above is deliberately revisited. Not planned. Listed here so
the option is visible rather than silently foreclosed, not because it is recommended.

## Related pillars

- [11-platform-deployment.md](11-platform-deployment.md) — the per-tenant PKI a native MDM
  build would reuse, if this boundary is ever revisited
- [06-fleet-visibility.md](06-fleet-visibility.md) — device inventory this pillar's
  compliance-posture read would sit alongside
