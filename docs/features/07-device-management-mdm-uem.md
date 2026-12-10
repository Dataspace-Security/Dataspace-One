# Device management (MDM/UEM)

Deliberately out of scope as a product boundary — see
[docs/ARCHITECTURE.md](../ARCHITECTURE.md). The plan is integration with a customer's
existing Jamf, Intune, or Workspace ONE, not this product becoming one of them. Included
here as its own pillar precisely so that boundary is a decision on record, not a gap nobody
chose.

## Status

| Status | Items |
| --- | --- |
| Shipped | 4 |
| Partial | 1 |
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

### Deploy the agent through a customer's existing MDM
`[x]`. Packaging for the customer's existing MDM, not a subsystem we host:
`cmd/dssone-agent`'s unattended `install` is the shared enrol path every guide drives.

- **Intune:** [docs/deploy/intune.md](../deploy/intune.md) — wrap the released MSI with
  Microsoft's Win32 Content Prep Tool into `.intunewin`, install/uninstall commands,
  detection rules (file, registry, MSI, script), extension forcelist, supersedence notes.
- **Jamf Pro:** [docs/deploy/jamf.md](../deploy/jamf.md) — `.pkg`,
  `deploy/macos/jamf/install-agent.sh` / `uninstall-agent.sh`, PPPC / login-items /
  extension `.mobileconfig` profiles under `deploy/macos/profiles/` (parsed in
  `deploy/macos_profiles_test.go`).
- **GPO / SCCM:** [docs/deploy/gpo-sccm.md](../deploy/gpo-sccm.md) and
  `deploy/gpo/*.ps1` for extension deploy and related policy.

We do not run the Intune Content Prep Tool in CI (Windows-only Microsoft binary); the
customer produces `.intunewin` from our MSI. That is the packaging shape Intune expects,
not a missing product feature.

### Disk encryption: status, key escrow and enforcement
Added December 2026 (PRD 41). BitLocker, FileVault and LUKS status; BitLocker recovery
passwords escrowed sealed (reading one needs `encryption.recovery_key.read`, a reason, and
is audited); a "require encryption" policy gives unencrypted devices a coverage gap; on
Windows an administrator may ask to turn BitLocker on and a second approves, with the
recovery password escrowed first. FileVault keys are not escrowed (the agent cannot read
them; use MDM escrow). The encryption state is a DLP policy condition.

### Configuration baselines
Added December 2026 (PRD 7.20). CIS-style checks per OS (firewall, SMBv1, screen lock,
password length, disk encryption, automatic updates, SSH root login, Gatekeeper and others),
evaluated every 4 hours, drift kept, remediation only for named devices an administrator
approved, with rollback. Devices › Baselines. Not a complete or certified CIS benchmark.

## Partial

### Native enrollment profiles, OS configuration, conditional access, lock/wipe
Only if the product boundary above is deliberately revisited. Not planned — stay `[~]`.
Native lock/wipe and enrollment profiles would make this product an MDM, which the
architecture deliberately is not; integration with a customer's Jamf/Intune remains the
shipped path above. Listed so the option is visible rather than silently foreclosed.

## Related pillars

- [11-platform-deployment.md](11-platform-deployment.md) — the per-tenant PKI a native MDM
  build would reuse, if this boundary is ever revisited
- [06-fleet-visibility.md](06-fleet-visibility.md) — device inventory this pillar's
  compliance-posture read would sit alongside
