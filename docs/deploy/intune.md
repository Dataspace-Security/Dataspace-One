# Deploying the agent to Windows with Microsoft Intune

The agent goes out as a **Win32 app** wrapping the MSI. A Win32 app, rather
than a line-of-business MSI, because it gives you a detection rule you choose,
return codes, retries and ordering, and because the install has to run in the
device (SYSTEM) context with properties on its command line.

Read [README.md](README.md) first: it has the settings every route shares, the
"not yet verified on a real fleet" note, and the fact that the MSI is not yet
Authenticode-signed.

## Prerequisites

- Windows 10 or 11, **x64**. The MSI is x64 only (it installs into
  `C:\Program Files`, never `Program Files (x86)`).
- Devices enrolled in Intune. That also matters for the browser extension:
  Chrome and Edge honour an off-store force-install only on managed machines,
  and Intune enrolment counts.
- The MSI: `DataspaceOneAgent.msi` from `scripts/build-msi.sh`, or the
  console's `/downloads/agent/DataspaceOneAgent-x64.msi` when your server
  publishes it.
- The **Microsoft Win32 Content Prep Tool** (`IntuneWinAppUtil.exe`).
- An enrolment code from **Devices → Add devices** (`dsone1.…`). Give it a
  finite **Max uses** (your device count plus a margin) and an expiry that
  covers the rollout; revoke it afterwards. The code ends up in the app's
  install command, which any Intune administrator can read.
- The extension's update URL, if the console serves the extension:
  `https://<console>/downloads/extension/update.xml`.
- Outbound HTTPS from the devices to the control plane's agent port, directly
  or through a proxy (see [Proxy](#proxy)).

## 1. Package the MSI

Put the MSI alone in a folder, then:

```powershell
IntuneWinAppUtil.exe -c C:\pkg\dssone -s DataspaceOneAgent.msi -o C:\pkg\out
```

This writes `DataspaceOneAgent.intunewin`. Note the MSI's **product code**,
which Intune reads from the package and shows on the app; it changes with
every build (the MSI uses a new product code per version so each one
upgrades the last), so each new version is a new app or a supersedence, not
an edit of the old one.

## 2. Create the app

**Apps → Windows → Add → Windows app (Win32)**, upload the `.intunewin`, then:

**Program**

| Field | Value |
| --- | --- |
| Install command | `msiexec /i "DataspaceOneAgent.msi" TOKEN=dsone1.… EXTENSION_UPDATE_URL=https://one.example.com/downloads/extension/update.xml /qn /norestart /l*v "%WINDIR%\Temp\dssone-install.log"` |
| Uninstall command | `msiexec /x {PRODUCT-CODE} /qn /norestart` (Intune fills this in from the package; see [Uninstall](#uninstall) for tamper protection) |
| Install behavior | **System** |
| Device restart behavior | Determine behavior based on return codes |

Add `SERVER=https://dlp.bank.example:8443` only when the token is a plain
`dsdlp_ent_…` token rather than a `dsone1.` code, and `PROXY=proxy.corp:3128`
only if the devices need a proxy the WinHTTP setting does not already give.
`TOKEN`, `PROXY` and `UNINSTALLCODE` are kept out of the installer's own log
(`MsiHiddenProperties`); they are still in the Intune app definition.

**Return codes**: keep Intune's defaults (0 success, 1707 success, 3010 soft
reboot, 1641 hard reboot, 1618 retry). **1603** is the one to expect when
something is wrong: the agent's install step failed (most often enrolment —
a wrong, used-up or expired code, or no route to the control plane), and the
MSI rolled everything back, so the machine is left as it was and Intune will
retry.

**Requirements**: Operating system architecture **x64**; minimum OS as your
estate requires.

## 3. Detection rules

Any one of these works; they are what `scripts/test-msi.ps1` checks after an
install.

| Rule type | Configuration | Means |
| --- | --- | --- |
| File | Path `C:\Program Files\Dataspace One`, file `dssone-agent.exe`, **File or folder exists**, 32-bit app on 64-bit clients: **No** | installed. The MSI rolls back on a failed enrolment, so the file is only there after one succeeded. |
| Registry | `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\DataspaceDLPAgent`, **Key exists**, 32-bit: **No** | the service is registered (the agent's `install` writes this, not the MSI) |
| MSI | the product code Intune shows | this exact MSI version is installed |
| Script | below | installed, service registered, and enrolled |

The script rule is the strictest. Upload it as a `.ps1`, with *Run script as
32-bit process on 64-bit clients* **No** and *Enforce script signature check*
as your policy requires:

```powershell
$exe = Join-Path $env:ProgramFiles 'Dataspace One\dssone-agent.exe'
if (-not (Test-Path $exe)) { exit 1 }
if (-not (Get-Service DataspaceDLPAgent -ErrorAction SilentlyContinue)) { exit 1 }
if ((& $exe status 2>$null) -match '^device_id:') { Write-Output 'Dataspace One agent enrolled'; exit 0 }
exit 1
```

Avoid the MSI rule if you rely on self-update (below): it stays true while
the agent updates itself, which is fine, but it becomes false the moment you
upload the next MSI as a new app, so plan supersedence when you use it.

## 4. Assign

Assign as **Required** to a pilot device group first, a handful of machines.
Check each one in the console (step 6) before assigning to wider groups. If
you also use the console's **pilot** ring for policy and agent updates, the
same machines make a good pilot here.

## 5. The browser extension

With `EXTENSION_UPDATE_URL` set, the agent's install writes Chrome's and
Edge's `ExtensionInstallForcelist` under `HKLM\SOFTWARE\Policies` (in the
first free numbered slot, never replacing someone else's entry) and registers
the native messaging host for Chrome, Edge, Chromium and Brave. Intune-managed
machines count as managed, so the browsers install it.

If you already manage `ExtensionInstallForcelist` from Intune (Settings
catalog, or an ADMX-backed profile), do not let two owners write the same
list: install with `EXTENSION_UPDATE_URL=none` and add this entry to your
Intune policy instead:

```
kjmlincpmmlchhfolkpeodjfbdbfedah;https://<console>/downloads/extension/update.xml
```

The native host is registered either way. Details, and what Firefox needs:
[browser-extension.md](browser-extension.md).

## 6. Verify in the console

Open **Devices**: each machine appears under its hostname within a minute or
so of the service starting. Open one and check **Protection on this device**
reads *Protected*, or read the line that says what is missing. Check
**Browser extension** in particular once a user has opened Chrome or Edge.
More in [README.md](README.md#checking-a-machine-in-the-console).

On the machine itself:

```powershell
& "$env:ProgramFiles\Dataspace One\dssone-agent.exe" status   # device_id: …
Get-Service DataspaceDLPAgent                                     # Running
```

## Upgrades

Two routes, which coexist:

- **Self-update** (preferred once enrolled). The control plane offers a new
  version ring by ring; the agent downloads it, checks its signature and
  hash, swaps it in and restarts, keeping the previous binary for a rollback.
  Nothing in Intune changes: a file or registry detection rule stays true. See
  [README.md](README.md#upgrades-self-update-through-the-rollout-rings).
  Self-update does not replace `dssone-browser-host.exe`.
- **A new MSI** through Intune, as a new app that supersedes the old one
  (*Supersedence → Uninstall previous version: No*: the MSI's MajorUpgrade
  removes the old one itself). An upgrade needs no token and no uninstall
  code: the enrolled identity is kept, and a protected service is left
  registered for the new version to adopt. A downgrade is refused.

## Uninstall

While tamper protection is off, the uninstall command above works as is.

While it is **on**, `msiexec /x` without the device's code fails with 1603,
rolls back, leaves the agent running, and reports the attempt to the console.
A single machine is removed with its own code:

```
msiexec /x {PRODUCT-CODE} UNINSTALLCODE=XXXX-XXXX-XXXX-XXXX /qn /norestart
```

The code is per device: `POST /api/v1/devices/{id}/uninstall-code` returns it
(the console's device page, where your version shows it). A retired device
still accepts its code. Intune cannot put a different code on each device's
command line, so to remove the agent from many machines:

1. Turn tamper protection off for the tenant (`PUT /api/v1/security/agent`
   `{"tamper_protection": false}`, which needs the `enforcement.kill_switch`
   permission and is audited).
2. Wait for the devices to check in; the change reaches each one on its next
   heartbeat, within about three minutes.
3. Assign the app as **Uninstall**.
4. Turn tamper protection back on if any machines keep the agent.

Uninstall keeps the enrolled identity in `C:\ProgramData\DSSONE`, so a
reinstalled machine comes back as the same device. To retire a device, retire
it in the console; to make it enrol as a new one, delete that folder after
uninstalling.

## Proxy

The agent picks the first of:

1. `PROXY` (saved at install, so it survives restarts and upgrades), or the
   machine-wide environment variable `DSSONE_PROXY`. `none` forces a direct
   connection.
2. `HTTPS_PROXY` / `HTTP_PROXY` with `NO_PROXY`, from the **service's**
   environment, which is the machine environment, not a user's.
3. The **WinHTTP** proxy, with its bypass list: `netsh winhttp show proxy` to
   see it, `netsh winhttp set proxy proxy.corp:3128 "<local>;*.corp.example"`
   to set it. This is what a LocalSystem service is meant to use, and is
   usually the right one to configure.

PAC files: set `PROXY=pac:https://wpad.corp.example/proxy.pac` (or
`PROXY=wpad`), or rely on the WinHTTP auto-config URL / auto-detect flag or the
machine-wide `AutoConfigURL` policy, which the agent follows when no explicit
proxy is set. If the PAC cannot be fetched the agent connects directly, then
through the fixed WinHTTP proxy. `NO_PROXY` is honoured even with an explicit
proxy. A proxy that inspects TLS will break the agent's mutual-TLS connection
to the control plane: exempt the agent port from inspection.

To change the proxy on enrolled machines, re-running the MSI does nothing (an
installed MSI does not run its install action again). Run the agent's own
command as SYSTEM instead, from an Intune platform script or remediation:

```powershell
& "$env:ProgramFiles\Dataspace One\dssone-agent.exe" install -proxy proxy.corp:3128
```

No token is needed: the machine is already enrolled. The setting is saved in
the agent's configuration and used from the agent's next start (the next
reboot, upgrade or service restart).

## Troubleshooting

| What | Where |
| --- | --- |
| Install / uninstall | the `/l*v` log you passed (`%WINDIR%\Temp\dssone-install.log` above); search for `RunAgentInstall` and the line after it. Intune's own: `C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\IntuneManagementExtension.log` |
| Is it enrolled? | `dssone-agent.exe status` |
| Service | `Get-Service DataspaceDLPAgent`; **Event Viewer → Windows Logs → System**, source *Service Control Manager*, for starts, stops and crashes |
| Agent log | the system service logs to standard error, which Windows does not keep. Its heartbeat in the console (Last check-in, Agent stability, Event delivery) is the running record. To watch it live on one machine, stop the service (tamper protection must be off) and run `dssone-agent.exe run` in an elevated console. A per-user install writes `agent.log` in `%LOCALAPPDATA%\Dataspace\DLP`. |
| Browser extension | `chrome://policy` or `edge://policy` for the forcelist entry; `chrome://extensions` for the extension; the native host is `HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.dataspace.dlp` (and the Edge, Chromium and Brave equivalents) pointing at `C:\Program Files\Dataspace One\com.dataspace.dlp.json`. The host talks to the agent on `\\.\pipe\dataspace-dlp-browser`. |

Common failures:

- **1603 on install**: read the `/l*v` log. `install: -server and -token are
  required` means the properties did not reach the custom action (check the
  property names are `TOKEN`/`SERVER`, upper case). A TLS or connection error
  means the device cannot reach the control plane: check the proxy.
- **Device enrolled but *Browser extension* not reporting**: the extension
  is not installed (check `chrome://policy`), or the user has not opened the
  browser since. On a machine that is not domain- or MDM-managed, Chrome
  ignores the policy.
- **SmartScreen or EDR blocks the binaries**: they are not signed yet; allow
  by hash from `SHA256SUMS`.
