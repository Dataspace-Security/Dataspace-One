# Deploying the agent to Windows with Group Policy or Configuration Manager

Three routes for an Active Directory estate, all installing the same MSI:

- **Configuration Manager (SCCM / MECM)**: an Application with a Windows
  Installer deployment type. The best fit if you have it: detection, return
  codes, retries and reporting come with it.
- **Group Policy**: a computer startup script, or Software Installation with
  a transform. No extra infrastructure, less feedback.
- **A push from an admin workstation**: `deploy/gpo/deploy-endpoints.ps1`
  over psexec or WinRM, with a per-machine report. Good for a pilot.

Read [README.md](README.md) first: it has the settings every route shares, the
"not yet verified on a real fleet" note, and the fact that the MSI is not yet
Authenticode-signed (allow it by hash in AppLocker or WDAC until it is).

## Prerequisites

- Windows 10 or 11, or Windows Server, **x64**. The MSI is x64 only.
- The MSI: `DataspaceOneAgent.msi` from `scripts/build-msi.sh`, or the
  console's `/downloads/agent/DataspaceOneAgent-x64.msi` when your server
  publishes it. Put it on a share the computer accounts can read
  (*Domain Computers*: Read): installs run as SYSTEM, which reaches the
  network as the computer account.
- An enrolment code from **Devices → Add devices** (`dsone1.…`) with a finite
  **Max uses** and an expiry; revoke it when the rollout is done.
- The extension's update URL if the console serves the extension:
  `https://<console>/downloads/extension/update.xml`. Domain-joined machines
  count as managed, so Chrome and Edge honour the force-install.
- Outbound HTTPS from the machines to the control plane's agent port,
  directly or through a proxy ([Proxy](#proxy)).

The silent install command every route below runs:

```
msiexec /i "\\fs01\deploy$\dssone\DataspaceOneAgent-x64.msi" TOKEN=dsone1.… ^
    EXTENSION_UPDATE_URL=https://one.example.com/downloads/extension/update.xml ^
    /qn /norestart /l*v "%WINDIR%\Temp\dssone-install.log"
```

Add `SERVER=` only with a plain `dsdlp_ent_…` token, and `PROXY=` only if the
WinHTTP proxy is not already right. Exit code 0 is success; **1603** means the
agent's install step failed (usually enrolment: a bad or used-up code, or no
route to the control plane) and everything was rolled back.

## Configuration Manager

1. **Software Library → Application Management → Applications → Create
   Application**, type *Windows Installer (\*.msi file)*, pointing at the MSI
   on your content share. ConfigMgr reads the product code and fills in a
   detection method from it.
2. On the deployment type, **Programs**:
   - Installation program: the `msiexec /i` command above with the local
     name, `msiexec /i "DataspaceOneAgent-x64.msi" TOKEN=… /qn /norestart /l*v "%WINDIR%\Temp\dssone-install.log"`
   - Uninstall program: `msiexec /x {PRODUCT-CODE} /qn /norestart` (see
     [Uninstall](#uninstall))
3. **Detection method**: the product code ConfigMgr filled in is fine for
   one version. If you would rather it stay true across self-updates and new
   MSIs, replace it with one of:
   - File system: `%ProgramFiles%\Dataspace One\dssone-agent.exe` exists
     (*This file or folder is associated with a 32-bit application on 64-bit
     systems*: **unchecked**).
   - Registry: `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\DSSOneAgent`
     exists (the agent's `install` writes it; *64-bit*).
   - Script (PowerShell), installed **and enrolled**:
     ```powershell
     $exe = Join-Path $env:ProgramFiles 'Dataspace One\dssone-agent.exe'
     if ((Test-Path $exe) -and (Get-Service DSSOneAgent -ErrorAction SilentlyContinue) -and
         ((& $exe status 2>$null) -match '^device_id:')) { Write-Output 'installed' }
     ```
4. **User Experience**: *Install for system*, *Whether or not a user is
   logged on*, *Hidden*. **Return codes**: the defaults (0, 1707, 3010,
   1641, 1618) are right; 1603 is a failure.
5. Deploy as **Required** to a pilot collection, check the machines in the
   console, then widen.

New versions: create a new Application (or deployment type) for the new MSI
and set **Supersedence** on the old one *without* "Uninstall": the MSI's
MajorUpgrade replaces the old version itself, keeps the enrolled identity and
needs neither token nor uninstall code.

## Group Policy

### Option A: a computer startup script

Simple and transparent. The script runs as SYSTEM at boot, installs once, and
does nothing on later boots.

Keep the enrolment code out of SYSVOL, which every domain user can read. Put
it in a file on a share only the computer accounts can read, for example
`\\fs01\dssone$\token.txt` with *Domain Computers: Read* and no user groups,
and have the script read it:

```bat
@echo off
rem DSS ONE agent: install once. Computer Configuration > Policies >
rem Windows Settings > Scripts (Startup/Shutdown) > Startup.
if exist "%ProgramFiles%\Dataspace One\dssone-agent.exe" exit /b 0
set /p DSSONE_TOKEN=<\\fs01\dssone$\token.txt
msiexec /i "\\fs01\deploy$\dssone\DataspaceOneAgent-x64.msi" TOKEN=%DSSONE_TOKEN% ^
    EXTENSION_UPDATE_URL=https://one.example.com/downloads/extension/update.xml ^
    /qn /norestart /l*v "%WINDIR%\Temp\dssone-install.log"
exit /b 0
```

Link the GPO to a pilot OU first. Startup scripts run only at boot, and only
once the network is up: enable *Computer Configuration → Administrative
Templates → System → Logon → Always wait for the network at computer startup
and logon* if machines report nothing after a reboot.

### Option B: Software Installation with a transform

*Computer Configuration → Policies → Software Settings → Software
installation* assigns an MSI but cannot pass properties on a command line, so
`TOKEN` has to go into a transform (`.mst`):

1. Open the MSI in **Orca** (Windows SDK), **Transform → New Transform**.
2. In the **Property** table add `TOKEN` (and `EXTENSION_UPDATE_URL`, and
   `SERVER`/`PROXY` if you need them).
3. **Transform → Generate Transform**, save beside the MSI.
4. New package → *Advanced* → **Modifications** tab → add the `.mst`.

The transform holds the code in clear text and the share must be readable by
the computers; any user who can read the share can read the code, so keep the
code's **Max uses** tight and revoke it once machines have enrolled. Be aware
that Software Installation uninstalls a package when the GPO stops applying
to a machine, and while tamper protection is on that removal is refused and
fails; take machines out of scope only after turning protection off.

### The browser extension through Group Policy

If browser policy in your domain already comes from GPO, let it keep owning
`ExtensionInstallForcelist`: install the MSI with `EXTENSION_UPDATE_URL=none`
and create the policy with `deploy/gpo/create-extension-deploy-gpo.ps1`
(`-UpdateXmlUrl https://<console>/downloads/extension/update.xml`, `-Slot` a
free number in your list). The agent's install still registers the native
messaging host. See [browser-extension.md](browser-extension.md) and
[deploy/gpo/README.md](../../deploy/gpo/README.md).

## A push from an admin workstation

`deploy/gpo/deploy-endpoints.ps1` runs the same silent install on every
machine in a CSV, over psexec (as SYSTEM) or WinRM, then runs
`dssone-agent status` on each and writes a PASS/ERROR report:

```powershell
$env:DLP_ENROLLMENT_TOKEN = 'dsone1.…'
.\deploy\gpo\deploy-endpoints.ps1 -MsiUrl '\\fs01\deploy$\dssone\DataspaceOneAgent-x64.msi' `
    -ServerUrl 'https://dlp.bank.example:8443' -Machines pilot.csv -DryRun
```

Drop `-DryRun` once the preview looks right. Parameters and prerequisites:
[deploy/gpo/README.md](../../deploy/gpo/README.md).

## Verify in the console

Open **Devices**: each machine appears under its hostname within a minute or
so of the service starting. Open one and check **Protection on this device**
reads *Protected*, or read the line that says what is missing; check
**Browser extension** once someone has used Chrome or Edge on it. More in
[README.md](README.md#checking-a-machine-in-the-console).

On a machine: `"%ProgramFiles%\Dataspace One\dssone-agent.exe" status` prints
`device_id: …`, and `sc query DSSOneAgent` shows `RUNNING`.

## Upgrades

- **Self-update**, once machines are enrolled: the control plane offers new
  versions ring by ring and the agent replaces itself, keeping the previous
  binary for a rollback. Your detection rule keeps matching (file, registry or
  script). It does not replace `dssone-browser-host.exe`. See
  [README.md](README.md#upgrades-self-update-through-the-rollout-rings).
- **A new MSI**: supersedence in ConfigMgr, or replace the package in the GPO
  (*Upgrades* tab, *Package can upgrade over the existing package*). No token
  or uninstall code needed. A downgrade is refused.
- **From an agent before the DSS One name** (service `DataspaceDLPAgent`,
  state in `C:\ProgramData\Dataspace\DLP`): the MSI stops and deletes that
  service, and the new agent moves the folder to `C:\ProgramData\DSSONE` and
  the enrolment record from `HKLM\SOFTWARE\Dataspace\DLP` to
  `HKLM\SOFTWARE\DSSONE`, then runs as `DSSOneAgent` (DSS One Agent). The
  device keeps its identity and is not enrolled again; tamper protection
  carries over. Update detection rules that name the old service.

## Uninstall

Tamper protection off: `msiexec /x {PRODUCT-CODE} /qn /norestart`, or remove
the ConfigMgr deployment with an uninstall deployment.

Tamper protection **on**: removal without the device's code fails with 1603,
rolls back, and is reported to the console. For one machine:

```
msiexec /x {PRODUCT-CODE} UNINSTALLCODE=XXXX-XXXX-XXXX-XXXX /qn /norestart
```

or `"%ProgramFiles%\Dataspace One\dssone-agent.exe" uninstall -code XXXX-XXXX-XXXX-XXXX`
followed by the MSI removal. The code is per device
(`POST /api/v1/devices/{id}/uninstall-code`, or the device's page in the
console where your version shows it). For many machines, turn tamper
protection off for the tenant (`PUT /api/v1/security/agent`
`{"tamper_protection": false}`), wait a heartbeat (within about three minutes), then
uninstall, then turn it back on if machines keep the agent.

The enrolled identity in `C:\ProgramData\DSSONE` is kept, so a
reinstalled machine comes back as the same device. Retire devices in the
console.

## Proxy

The agent uses the first of: `PROXY` (saved at install) or a machine-wide
`DSSONE_PROXY`; then `HTTPS_PROXY`/`HTTP_PROXY` with `NO_PROXY` from the
machine environment; then the **WinHTTP** proxy and its bypass list. On a
domain, WinHTTP is usually the one to set, by GPO preference or a startup
script:

```
netsh winhttp set proxy proxy.corp:3128 "<local>;*.corp.example"
```

`PROXY=none` forces a direct connection. A site that publishes a proxy
auto-config file sets `PROXY=pac:https://wpad.corp.example/proxy.pac` (or
`PROXY=wpad` to discover it); without an explicit setting the agent also
follows the WinHTTP auto-config URL or auto-detect flag, and the machine-wide
`AutoConfigURL` policy. A PAC that cannot be fetched means DIRECT, then the
fixed WinHTTP proxy. Exempt
the agent port from TLS inspection: the agent uses mutual TLS and an
inspecting proxy breaks it. To change the proxy on enrolled machines, run
`dssone-agent.exe install -proxy <proxy>` as SYSTEM (re-running the MSI does
not run its install action again); it is used from the agent's next start.

## Troubleshooting

| What | Where |
| --- | --- |
| Install / uninstall | the `/l*v` log (`%WINDIR%\Temp\dssone-install.log` above); search for `RunAgentInstall` / `RunAgentUninstall`. ConfigMgr: `AppEnforce.log` and `AppDiscovery.log` in `C:\Windows\CCM\Logs`. GPO Software Installation: Event Viewer → Application, source *Application Management Group Policy*. |
| Is it enrolled? | `dssone-agent.exe status` |
| Service | `sc query DSSOneAgent`; Event Viewer → **System**, source *Service Control Manager* |
| Agent log | the system service logs to standard error, which Windows does not keep; its heartbeat in the console is the running record. On one machine, with tamper protection off, stop the service and run `dssone-agent.exe run` in an elevated console to watch it. |
| Browser extension | `chrome://policy`, `edge://policy`, `chrome://extensions`; native host registration under `HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.dataspace.dlp` (and Edge, Chromium, Brave) |

- **1603 with `install: -server and -token are required`** in the log: the
  properties did not reach the agent. The names are `TOKEN` and `SERVER`, not
  `ENROLLMENT_TOKEN` or `SERVER_URL`.
- **1603 with a TLS or connection error**: the machine cannot reach the
  control plane; check the proxy and the firewall.
- **Startup script never runs**: `gpresult /h report.html` on the machine,
  and the network-wait policy above.
