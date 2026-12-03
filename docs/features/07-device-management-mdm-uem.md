# Device management (MDM/UEM)

Deliberately out of scope as a product boundary — see
[docs/ARCHITECTURE.md](../ARCHITECTURE.md). The plan is integration with a customer's
existing Jamf, Intune, or Workspace ONE, not this product becoming one of them. Included
here as its own pillar precisely so that boundary is a decision on record, not a gap nobody
chose.

## Status

| Status | Items |
| --- | --- |
| Shipped | 1 |
| Partial | 2 |
| Not started | 0 |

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

## Shipped

### Read device compliance posture from Jamf or Intune
Settings → MDM stores one connection, Intune or Jamf. A read uses the Graph
managed-device list or the Jamf computer inventory, and matches the hostname
the MDM sent to a device here. The device page quotes that state. It says
when MDM is not connected, when no read has run, and when this device was
not in the last read. The client accepts only those two read addresses. It
does not enrol, lock, or wipe. The risk score does not use this reading yet.

## Partial

### Deploy the agent through a customer's existing MDM
Packaging work, not a new subsystem. A Jamf policy, an Intune Win32/LOB app, an SCCM
package, so a bank's existing device team pushes this agent the way they push everything
else. `cmd/dssone-agent`'s single unattended `install` command already anticipates this shape
(see the code comment at `cmd/dssone-agent/main.go` naming Jamf directly as an example
deployment mechanism) — what's missing is the actual packaging artifact for each tool
beyond the raw MSI.

### Native enrollment profiles, OS configuration, conditional access, lock/wipe
Only if the product boundary above is deliberately revisited. Not planned. Listed here so
the option is visible rather than silently foreclosed, not because it is recommended.

## Related pillars

- [11-platform-deployment.md](11-platform-deployment.md) — the per-tenant PKI a native MDM
  build would reuse, if this boundary is ever revisited
- [06-fleet-visibility.md](06-fleet-visibility.md) — device inventory this pillar's
  compliance-posture read would sit alongside
