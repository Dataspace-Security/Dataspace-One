# App control and device groups

**App control** decides which programs may run on a device, records who holds local
administrator rights, and flags privileged and portable launches. **Device groups** decide
which devices a policy, a patch ring, a maintenance window or a report applies to, either
by hand or by a rule.

PRD items 12 (app control, commits b38fc99a, e5d88e6e, migration 0570) and 11 (dynamic
device groups, commit 8d59ee77, migration 0571).

## Status

| Status | Items |
| --- | --- |
| Shipped | 8 |
| Partial | 2 |
| Not started | 0 |

## What blocks and what only records

Read this table before you switch on enforce mode. Windows and macOS have no
before-launch block from the agent itself, because its kernel components are not signed.

| | Linux | Windows | macOS |
|---|---|---|---|
| Stops a disallowed program **before** it runs | Yes (fanotify exec gate) | Only through the AppLocker or WDAC policy the console generates (see below), audit first | No |
| Ends it just **after** it starts (about one second) | Only where fanotify is unavailable | Yes (launch monitor) | Yes (`eslogger` where the agent may run it, else one-second sampling) |
| Publisher rules | Owning package (dpkg/rpm), its vendor or maintainer | Authenticode signer or certificate thumbprint | Team ID or Developer ID name |
| Local admins, privileged and portable launches, learning | Yes | Yes | Yes |

The generated Windows policy is AppLocker (Enterprise, Education or Server, with the
Application Identity service running) or WDAC (block lists, path rules). Hash, name and
thumbprint rules are not put into the Windows policy; the launch monitor handles them, and
the console lists them per device as "not in the Windows policy".

## Shipped

### `[x]` Rules by hash, path, name and publisher
A rule matches a SHA-256, a path, a file name, or a publisher (see the table). Each rule
blocks or allows.

### `[x]` Block lists and allow lists
The list is a block list or an allow list. Under an allow list the operating system's own
root-owned programs always run, and on Windows so do AppLocker's default folders. An
enforce-mode allow list with no allow rule in it is sent out as audit, so a mistake cannot
stop every program.

### `[x]` Learning, audit and enforce modes
Learning records every program and blocks nothing; **Learning results** turns what was seen
into allow rules by publisher or by file. Audit records what would be stopped. Enforce acts,
as the table above says per system.

### `[x]` Local administrators
Members of Administrators (by SID) on Windows, and admin, sudo or wheel groups on macOS and
Linux, with every addition and removal recorded. Administrators granted through a directory
group in sudoers are not expanded.

### `[x]` Privileged and portable launches, unauthorised software
Privileged launches: sudo, su, doas, pkexec, run0, and elevated Windows processes started
by a person. Portable launches: programs started from Downloads, temporary folders or
removable media. Unauthorised software: installed programs checked against the software
catalogue's approved and blocked lists.

### `[x]` Temporary authorisation
Let one blocked program run on one device for one hour, one day or one week, through the
exception grants.

### `[x]` Static and dynamic device groups
A group is static (you place devices by hand) or dynamic (a rule places them). A rule is
all-of or any-of up to 20 conditions on: OS and version, host name, agent version and mode,
tag, site, department and location (from directory or CMDB imports), criticality, ring, hardware maker and model, memory and cores, installed
software, health and coverage gaps, and days since last seen. Membership is re-evaluated
when the rule changes, when a device's tag changes or it reports its software, and every
ten minutes. The editor shows a live count and a sample.

### `[x]` Groups scope everything static groups did
Dynamic groups scope policy bundles, enrolment, maintenance windows, file-integrity
watches, patch rings and reports exactly as static groups do.

## Partial

### `[~]` No before-launch block on Windows or macOS from the agent
As in the table: Windows relies on the generated AppLocker/WDAC policy for prevention;
macOS terminates after launch. WDAC allow lists are not generated. Linux "package origin"
is the package database's record, not the repository it came from. The AppLocker/WDAC
apply path, the Authenticode and codesign lookups and `eslogger` have been tested through
their parsers and generators, not on a real Windows or macOS machine.

### `[~]` One group per device
A device belongs to one group at a time. A device placed in a static group by hand stays
there; the rest join the first matching dynamic group by priority.

## Where in the console

- **Settings › App control** (`/settings/app-control`): Rules, Learning results, Local
  administrators, Privileged and portable, Enforcement by device, Unauthorized software.
  Mode, list kind and the Windows policy choice are under **Settings › Security controls**.
- **Settings › Device groups** (`/settings/device-groups`): the rule builder.

## API

`GET/POST /api/v1/app-control/rules`, `DELETE /api/v1/app-control/rules/{id}`,
`GET /api/v1/app-control/learning|local-admins|launches|status|unauthorized-software`,
`POST /api/v1/app-control/authorizations`;
`GET/POST /api/v1/device-groups`, `PUT /api/v1/device-groups/{id}/rule`,
`POST /api/v1/device-groups/preview|evaluate`, `GET /api/v1/device-groups/fields`.

## Related

- [SUPPORT_MATRIX.md](../SUPPORT_MATRIX.md): the per-OS table for every DLP channel.
- [06-fleet-visibility.md](06-fleet-visibility.md)
- [19-servers-infrastructure-patching.md](19-servers-infrastructure-patching.md)
