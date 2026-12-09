# Tamper protection

Tamper protection makes removing or reconfiguring the DSS ONE agent a
deliberate, visible act instead of a quiet one. While it is on, the agent
refuses unsigned changes to its own settings, refuses to uninstall without a
per-device code from the console, keeps its Windows service locked against
ordinary administrator commands, and reports every attempt to the console.

It is not a defence against a determined local administrator. There is no
kernel driver or protected process behind it, and an administrator or root
user who is prepared to take unusual steps can still stop or remove the
agent. The point is that the ordinary steps need the code, and that the
unusual ones are visible. Each section below says what a control does not
stop as well as what it does.

**Status.** The Windows service hardening has not been run on a real Windows
machine: it compiles for Windows and the descriptors it writes are tested
constants, but the effect on a real service control manager (that an
elevated `sc stop` is refused, and that the release path lifts it) is
unproven. Pilot it on a few machines before relying on it.

Code: `internal/agent/tamper` and `internal/agent/service/harden*.go` on the
agent, `cmd/dssone-agent/uninstall.go` for the uninstall decision,
`internal/server/tamper` and `internal/server/api/tamper.go` on the control
plane, `internal/uninstallcode` for the code itself.

## Turning it on

In the console: **Settings → Security controls**. Through the API:
`PUT /api/v1/security/agent` with `{"tamper_protection": true}` (or `false`).
Switching it needs the `enforcement.kill_switch` permission and is audited.

The switch is per workspace, not per device. The first time it is used it
also creates the workspace's uninstall key. Nothing here works on a
deployment with no key encryption key configured: the API answers 503, and
`GET /api/v1/security/agent` reports `"available": false`.

The change reaches each device as a new signed settings document on its next
heartbeat (within about three minutes). A device that is off, offline or retired does not
get it until it checks in, and a retired device never does.

## What it does on each platform

### Windows (the system service, as the MSI or `install` sets it up)

- The service's security descriptor is rewritten so that local
  Administrators may query and start the service and send it the one
  user-defined control the uninstall uses, but may not stop, pause,
  reconfigure or delete it. Only SYSTEM may. `sc stop`, `net stop`,
  `sc config ... start= disabled` and `sc delete` from an elevated prompt are
  refused with "Access is denied".
- The recovery actions restart the service after any failure (10 s, 30 s,
  then 60 s), including a clean exit with a failure code, so killing the
  process brings it back.
- The agent checks the descriptor before every heartbeat. If it finds the
  hardening removed it puts it back and reports `service_tampered`.
- `msiexec /x` and `dssone-agent uninstall` refuse without the device's code.

It does not stop an administrator who kills the process (they hold
SeDebugPrivilege; the service comes back after the recovery delay), takes
ownership of the service object and rewrites the descriptor, runs a process
as SYSTEM, boots another operating system, or removes the files offline.

### Linux (systemd)

Nothing is hardened at runtime. Turning protection on gives you:

- `dssone-agent uninstall`, and therefore `apt remove` / `dnf remove` of the
  package, refuses without the device's code. The package's pre-remove fails
  the removal and the package stays installed. The pre-remove always runs
  `/usr/bin/dssone-agent`: it takes no path from the environment, so
  `DSSONE_AGENT=/bin/true apt remove` no longer stands in for the agent.
- If the binary is already gone when the package is removed on an enrolled
  machine, the removal goes ahead (refusing would leave a package nobody can
  remove) but a `service_tampered` report is queued in the data directory and
  the install log says so. It reaches the console if the agent is reinstalled
  with the same identity; until then the console sees the device go quiet.
- Unsigned edits to the pinned fields of `config.json` are refused and
  reported (see [Signed agent settings](#signed-agent-settings)).

The unit restarts the agent whenever it exits (`Restart=always`,
`RestartSec=10`), whether or not protection is on. Root can still
`systemctl stop` or `systemctl disable` the service, delete the unit or the
binary, or remove the package by other means, with no code and no report;
the console only sees the device stop checking in. The agent does not write
a systemd drop-in to prevent that on purpose: its own sandbox
(`ProtectSystem=strict`) stops it writing unit files, and an agent that could
write them could escape that sandbox.

### macOS (launchd)

The same as Linux: the uninstall command refuses without the code, and
unsigned changes to the pinned settings are refused and reported. `KeepAlive`
restarts the daemon when it exits. Root can still `launchctl bootout` it or
delete it; nothing more is available without a system extension.

The Jamf script `deploy/macos/jamf/uninstall-agent.sh` takes the device's
code as parameter 5 (or `DSSONE_UNINSTALL_CODE` in its environment) and never
prints it. Without a valid code on a protected Mac the policy fails at the
uninstall step and leaves the agent in place.

### Per-user installs (`install -user`)

No service hardening: a per-user agent is the user's to stop. The uninstall
code and the signed-settings check still apply.

## Signed agent settings

What the control plane tells an agent about protecting itself is signed, not
just sent over TLS, so that anything able to answer for the server (a stolen
certificate, a proxy someone controls, a forgotten `-insecure`) cannot switch
protection off or hand the agent an uninstall verifier of its choosing.

- The document carries the workspace and device IDs, a sequence number, the
  tamper-protection switch, the verifier for this device's uninstall code,
  and the pinned values of `server_url` and `mode`.
- It is signed with the workspace's Ed25519 bundle signing key, the key the
  agent pinned at enrolment, over a fixed context prefix and the payload, so
  a settings signature can never be passed off as a policy bundle's.
- The agent applies a document only if it verifies under the pinned key,
  names this device, and has a higher sequence number than the one it holds.
  An old document that said protection was off cannot be replayed. A document
  that fails is refused and logged; the agent keeps what it has.
- The document is stored verbatim in `config.json` as `signed_settings`, and
  written to disk before it is acted on.
- The highest sequence number the device has held is its floor, kept in
  `identity.json` as `settings_seq` and raised before a document is acted on.
  Deleting `signed_settings` does not lower it: a document below the floor is
  refused, whether it arrives from the network or is written into
  `config.json`. Removing `identity.json` (or the whole data directory)
  un-enrols the device; it then needs a new enrolment token, and starts with
  no floor until its first heartbeat.
- With the floor, in the same write, `identity.json` keeps the document's
  pinned `server_url` and `mode` and its tamper-protection switch, as
  `settings_pin`.
- While the document held is missing or below the floor, the agent checks no
  uninstall code (offline or running) and lifts no hardening. If the last
  verified document had protection on, it also holds `config.json` to that
  pin: it keeps using the pinned `server_url`, and runs at least as strictly
  as the pinned `mode` (`enforce` is stricter than `monitor`; a stricter local
  mode stands). A different `server_url` or a weaker `mode` is refused,
  written back and reported as `config_tampered`, at start-up and before every
  heartbeat. An identity written before the pin existed holds only the floor
  until its next verified document.
- Whether protection is on comes only from the verified document, or while
  it is missing from the pin; `config.json` has no switch of its own. The
  only way to say "off" there is an older signed document, which is below
  the floor and refused. So deleting the document, putting an older
  protection-off one in its place and then weakening `mode` leaves everything
  pinned, and the report names both edits. Turning protection off takes a
  new verified document.
- The agent reports the older sequence number it holds, so the server sends
  its current document, which is taken at the floor and restores it. A
  verified document always wins: its pinned values replace the pin, go into
  `config.json`, and are what the agent runs with from its next start.
- The server sends a new document only when the device reports an older
  sequence number than the workspace's current one. Switching protection and
  rotating secrets both raise it.

Before every heartbeat, while protection is on, the agent compares
`config.json` with the signed copy it holds. If the signed document or a
pinned field has changed, it refuses the change, writes the signed values
back, and reports `config_tampered`. Signed settings on disk that do not
verify at start-up are ignored and reported, and the agent then reports
holding none, so the server sends a fresh document.

The pinned values are the ones the device reported using when the document
was signed; the console does not set them. To change the server address or
mode on a protected device, turn protection off, make the change, and turn it
back on. The proxy is deliberately not pinned: a laptop moving between
networks has to be able to change it.

What this does not stop: a local administrator who rewrites `identity.json`
to pin a key of their own, replaces the binary, or removes the agent offline.

## Uninstall codes

### How a code is made and checked

No code is stored anywhere. Each workspace has one random 256-bit uninstall
key, sealed under the deployment's key encryption key. A device's code is
derived from that key, the device ID and the current code generation
(HMAC-SHA256, the first 80 bits written as 16 Crockford base32 characters,
`XXXX-XXXX-XXXX-XXXX`). Showing a code is a computation; rotating every code
is one new key and a generation bump.

The agent never receives the code either. Its signed settings carry a
verifier: a SHA-256 hash over the device ID, the generation and the code. The
agent checks a typed code against it with no network. Codes are forgiving to
type: case, dashes and spaces do not matter, and O, I and L are read as 0, 1
and 1. One device's code does not work on another.

### Getting a device's code

On the device's page in the console, **Show uninstall code**. It asks for a
reason and shows the code once. Through the API:
`POST /api/v1/devices/{id}/uninstall-code` with `{"reason": "..."}`. It needs
`enforcement.kill_switch`. The reveal is audited with the reason, the
hostname and the generation shown; the code itself is never audited or
logged. If protection has never been configured for the workspace the answer
is 409: the device needs no code.

After a rotation, a device that has not checked in still expects its previous
code, and the console shows that one, with a note. A device that has missed
more than one rotation is shown the current code, which it will only accept
after it next checks in; its old code can no longer be shown.

### Removing a protected agent

| Route | How to give the code |
| --- | --- |
| Command line (any platform) | `dssone-agent uninstall -code XXXX-XXXX-XXXX-XXXX` |
| MSI | `msiexec /x {PRODUCT-CODE} UNINSTALLCODE=XXXX-XXXX-XXXX-XXXX /qn /norestart` |
| deb / rpm | `sudo DSSONE_UNINSTALL_CODE=XXXX-XXXX-XXXX-XXXX apt remove dssone-agent` (or `dnf remove`) |

`UNINSTALLCODE` is a hidden MSI property and is kept out of the installer
log. Without the right code the MSI removal fails with 1603 and rolls back,
the deb or rpm removal fails and the package stays, and in every case the
agent keeps running and the attempt is reported. With the right code the
uninstall lifts the service hardening first (on Windows by asking the running
agent, which checks the code itself) and is reported as authorised.

To remove the agent from many machines, turn protection off for the
workspace, wait for the devices to check in, remove the agent, then turn
protection back on if any machines keep it. Intune and similar tools cannot
put a different code on each device's command line. See the deployment
guides in [deploy/](deploy/README.md).

#### The uninstall tombstone

An authorised uninstall leaves a record the console can show, so a device that
was removed on purpose reads **Uninstalled** rather than going silent. The agent
writes `<data-dir>/uninstalled.json` after the code check and before the
service is removed, then reports it once (immediately, or on the next
heartbeat if the control plane was unreachable). The server records the time on
the device (`uninstalled_at`) and the console shows "Uninstalled · <time>",
leaves the device out of the enrolled and protected counts, and offers an
Uninstalled filter. A heartbeat more than five minutes later, or a
re-enrolment, clears it.

Limits:

- **No tamper protection, no tombstone.** Without protection no code is
  checked, so an uninstall is indistinguishable from the agent stopping; the
  device goes silent.
- **`-purge` while offline loses it.** `uninstall -purge` deletes the data
  directory. If the control plane cannot be reached at that moment, the
  unreported tombstone is deleted with it and the device goes silent.

### When no code is needed

These are the escape hatches the uninstall command allows:

- **Never protected.** A device that never enrolled, or whose signed settings
  never turned protection on, uninstalls without a code. So does any device
  once a document turning protection off has reached it.
- **Retired devices.** A retired device still accepts its code, and the
  console shows codes for retired devices for exactly this reason: a retired
  machine can no longer reach the server to be told protection is off, so its
  code is the only way to remove the agent from it.
- **Upgrades.** An MSI upgrade needs no code because it removes nothing: a
  protected service stays registered and the new version takes it over. If the
  settings on disk do not verify, an upgrade treats the device as protected.
  A deb or rpm upgrade does not run the uninstall at all.

If the signed settings on disk do not verify, the uninstall command cannot
check a code from disk. On Windows it hands the code to the running agent,
which holds the verified settings in memory and decides; only the agent
lifting its own hardening counts as a yes, and the uninstall never lifts it
itself on this path, not even as SYSTEM. On Linux and macOS there is no
agent to ask, so the uninstall is refused and reported. Either way the
running agent writes its signed settings back before its next heartbeat,
after which the code can be checked from disk again: wait a minute and retry.

Two cases have no escape through the console. A machine that is offline, or
retired and unreachable, through two or more rotations accepts only a code
the console can no longer show; it can be removed only by the unusual means
listed under each platform above. And a machine whose settings no longer
verify and whose agent is not running cannot have a code checked at all.

## Rotating all agent secrets

**Settings → Security controls → Rotate all agent secrets**, or
`POST /api/v1/security/agent/rotate` with an optional `{"reason": "..."}`.
Use it after a suspected compromise of the console, a code that leaked, or an
administrator leaving.

It does three things in one transaction with its audit row:

- replaces the workspace's uninstall key and raises the code generation, so
  every old code stops working as each device checks in and receives its new
  verifier. The previous key is kept for one generation, so a device that has
  not checked in yet can still be removed with the code it expects;
- raises the settings sequence number, so every device gets a new signed
  document on its next heartbeat;
- marks every certificate issued before the rotation for renewal. A device
  presenting one is told to renew on its next heartbeat, and renews with a new
  key pair; the renewal supersedes the old certificate.

It works whether or not tamper protection is on (the certificates are worth
rotating either way), and it does not switch protection on. It does not
change the workspace's bundle signing key.

The Security controls page shows progress against active devices: how many
hold a certificate issued since the rotation, how many report the current
code generation, and how many hold the current settings document. Devices
that are off or offline catch up when they next check in.

Only the workspace **owner** can start a rotation. If the workspace puts
`agent.secrets.rotate` behind two-person approval (it is direct by default),
the request needs a reason of at least 10 characters and is applied only when
a second person approves it. The approver must hold `approval.decide` and
`approval.configure` (an administrator) and cannot be the requester. The
rotation is then audited against the approver, with the request and the
requester recorded.

## What is detected and reported

| Kind | Meaning | Raised by |
| --- | --- | --- |
| `config_tampered` | The signed settings or a pinned field in `config.json` was changed, or the signed settings did not verify. The agent refused the change. | The running agent |
| `service_tampered` | The Windows service's hardening was found removed. The agent put it back. | The running agent |
| `uninstall_refused` | Someone tried to uninstall without a valid code. The agent is still running. | The uninstall command, or the running agent |
| `uninstall_authorized` | The agent was uninstalled with a valid code. | The uninstall command |

How they reach the console:

- The running agent flags a detection in its next heartbeat. The server files
  a report when a device's flag turns on or its reason changes, not on every
  beat. Once the heartbeat is answered the agent clears the flag, so the
  device's "tampered" state normally lasts one heartbeat; the report stays.
- The uninstall command files its report directly, waiting up to 10 seconds.
  If the control plane cannot be reached it queues the report in the data
  directory (at most 50) for the running agent to send with its next
  heartbeat. A refused uninstall leaves the agent running, so that report
  still arrives. An authorised uninstall that could not reach the server is
  delivered only if the agent is reinstalled with its identity kept.

Every report is written to the audit log as `device.tamper.<kind>`, with the
device as the target and no person as the actor. Every kind except
`uninstall_authorized` also raises an **Agent tampering** notification
through your notification routes.

In the console, open reports and the count of tampered devices appear in the
"Needs you" summary (`GET /api/v1/security/tamper`), and the device page
shows the device's last 20 reports and what it last said about its settings
(`GET /api/v1/devices/{id}/tamper`). Both are read by owners, admins and
auditors only, like the Security controls page; analysts get 403 and the
device page leaves the section out for them. Acknowledging marks a device's open
reports, or every device's, as dealt with
(`POST /api/v1/security/tamper/acknowledge`, optionally with
`{"device_id": "..."}`). Acknowledging needs `enforcement.kill_switch` and is
audited.

On Linux and macOS a device never reports itself as tamper protected, because
that flag means the service hardening is in place, and only the Windows
system service has any.

## Who can do what

| Action | Who |
| --- | --- |
| Read Security controls and rotation progress | Administrators and auditors |
| Read tamper reports and a device's tamper state | Anyone signed in to the console |
| Switch tamper protection on or off | `enforcement.kill_switch` |
| Show a device's uninstall code | `enforcement.kill_switch`, with a reason |
| Acknowledge tamper reports | `enforcement.kill_switch` |
| Rotate all agent secrets | The owner, plus an approving administrator under two-person approval |

Switching protection, revealing a code and acknowledging a report each either
take protection off a machine or decide that a warning about one has been
dealt with, which is the same weight as the kill switch, so they share its
permission. Every action in this table that changes something is audited
(`agent.tamper_protection`, `device.uninstall_code.reveal`,
`device.tamper.acknowledge`, `agent.secrets.rotate`). An uninstall code is
never written to the audit log or any log.
