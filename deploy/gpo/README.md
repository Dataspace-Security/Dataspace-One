# GPO Provisioning Scripts

Four PowerShell scripts for the Dataspace One Windows fleet rollout, each
covering one section of [IMPLEMENTATION.md](../../IMPLEMENTATION.md).

## Scripts

| Script | IMPLEMENTATION.md section | What it does |
| --- | --- | --- |
| [create-storage-mapping-gpo.ps1](create-storage-mapping-gpo.ps1) | §2.2 | Creates GPO `DSSOne-StorageMapping`: persistent drive-letter mappings (`Z:`→`\\srv-loc1\designs`, `Y:`→`\\srv-loc2\designs`, `X:`→`\\srv-loc3\designs`, `W:`→`\\srv-loc4\designs`, `AlwaysReconnect`) so the Windows volume collector can watch the studio file servers. |
| [create-hardware-guard-gpo.ps1](create-hardware-guard-gpo.ps1) | §5.1 | Creates GPO `DSSOne-HardwareGuard`: registry preference items under `HKLM\SYSTEM\CurrentControlSet\Control\DevicePolicies` — `DenyWriteRemovableStorage = 3` (USB write block), `DenyWPDAccess = 3` (phone MTP write block), plus CD-ROM auto-run off. |
| [create-extension-deploy-gpo.ps1](create-extension-deploy-gpo.ps1) | §5.2 | Optional: the agent's own install now does this (see [docs/deploy/browser-extension.md](../../docs/deploy/browser-extension.md)). Creates GPO `DSSOne-ExtensionDeploy`: Chrome + Edge `ExtensionInstallForcelist` force-install (numbered value `-Slot` in the list key), native-messaging-host registration under `HKLM\SOFTWARE\{Google\Chrome,Microsoft\Edge}\NativeMessagingHosts\com.dataspace.dlp` (value points at `C:\Program Files\Dataspace One\com.dataspace.dlp.json`, which the agent's install writes), and the extension-update URL. For fleets where browser policy must come from GPO; install the MSI with `EXTENSION_UPDATE_URL=none` so the two do not both manage the list. |
| [deploy-endpoints.ps1](deploy-endpoints.ps1) | §6 | Fleet rollout: silent MSI install (`SERVER=`/`TOKEN=` properties) and the `dssone-agent status` health check across a machine-list CSV, via psexec (default) or WinRM, with a per-machine report. |

## Key parameters

* **create-storage-mapping-gpo.ps1** — `-LocationServers` (mandatory; ordered, one share per server) and `-DriveLetters` (default `@('Z','Y','X','W')`; must be 1:1 with the server list). Optional: `-ShareName` (default `designs`), `-ShareUser`/`-SharePassword` (credentialed shares — never embedded as literals), `-AsScriptPreference` (Windows Server 2016 fallback).
* **create-hardware-guard-gpo.ps1** — `-RemovableDisksPolicy`, `-WpdDevicesPolicy` (both `0`=allow read/write, `1`=read only, `2`=no access, `3`=deny write; defaults `3`), `-CdRomAutoRun` (default `0`), `-AsRegItem -OutputRegFile <path>` (Server 2016 `.reg` fallback), `-Remove` (tear down the GPO).
* **create-extension-deploy-gpo.ps1** — `-UpdateXmlUrl` (mandatory, `https://<console>/downloads/extension/update.xml`), `-ExtensionId` (default `kjmlincpmmlchhfolkpeodjfbdbfedah`, the extension's fixed ID), `-Slot` (default `1`; the next free number if another GPO already force-installs extensions), `-NativeHostManifestPath` (default `C:\Program Files\Dataspace One\com.dataspace.dlp.json`), `-NativeHostName` (default `com.dataspace.dlp`).
* **deploy-endpoints.ps1** — `-MsiUrl`, `-ServerUrl`, `-Machines` (CSV, one host per line) all mandatory; `-EnrollmentToken` (or the `DLP_ENROLLMENT_TOKEN` env var), `-Transport Psexec|Winrm` (default Psexec, `-PsexecPath` to point at `psexec.exe`), `-DryRun` to preview.

## Prerequisites

* Run on a **domain-joined admin workstation** with the **RSAT Group Policy**
  module installed, or on a **domain controller**. `New-GPORegistryValue` /
  `Add-GPODriveMap` come from **GPOToolbox**, which ships in the GroupPolicy
  module from Windows Server 2019 / RSAT 2019 onward; on Server 2016 use the
  `-AsScriptPreference` / `-AsRegItem` fallbacks noted above.
* **AD privileges required: "Group Policy Managed" delegated role** (or
  Domain Admin) to create and link GPOs in the target OU; additionally, the
  workstation or DC account needs write access to the GPO objects in AD.
* `deploy-endpoints.ps1` additionally needs the target machines to be
  reachable — SMB share access to the MSI, **and** either SYSTEM-level
  psexec access (`-accepteula -s`) or WinRM (an elevated `Invoke-Command`
  session).
* The three "create" scripts only **author** GPOs; **linking** them to the
  studio OUs is a manual AD admin step afterwards (`gpupdate /force` on a
  test machine to confirm).

## Caveat

These scripts are **Windows-only** (they target AD GPO and Windows
endpoints) and have **not been syntax-checked**: `pwsh` is not available on
the host that authored them, so none of the four has been run through a
PowerShell parser. Run them on an AD workstation first — a syntax check with
`powershell -NoProfile -Command $null = [System.Management.Automation.Language.Parser]::ParseFile('<script>.ps1', [ref]$null, [ref]$null)`
or simply dot-scoping with `-DryRun` / a test machine — before relying on a
fleet rollout.

## Trusting your own signing CA

[trust-signing-ca.ps1](trust-signing-ca.ps1) puts the root of your own code-signing CA in
Trusted Root and the signing certificate in Trusted Publishers on the machine it runs on
(administrator; safe to re-run; `-Remove` undoes it). It checks the root's SHA-256 against
the one you pass before trusting it. Use it as a GPO computer startup script, an Intune
script, or by hand. See [docs/deploy/internal-signing.md](../../docs/deploy/internal-signing.md).
It has not been run on a Windows machine.
