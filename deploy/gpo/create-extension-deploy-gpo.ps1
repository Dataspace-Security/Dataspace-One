# create-extension-deploy-gpo.ps1
#
# IMPLEMENTATION.md 5.2 -- force-install the Dataspace DLP browser extension
# and register the native messaging host so the browser can talk to the agent.
#
# An alternative, not a requirement. `dssone-agent install` (the MSI's install
# action, or the one-line installer run as administrator) now writes the same
# registry values itself, with the extension's real ID
# (kjmlincpmmlchhfolkpeodjfbdbfedah) and the server's update URL; see
# docs/deploy/browser-extension.md. Use this where policy is meant to come from
# a GPO instead -- and then install the agent with
# EXTENSION_UPDATE_URL=none (MSI) so the two do not both manage the list.
#
# Three pieces, all in one GPO "DSSOne-ExtensionDeploy":
#
#  1. Chrome + Edge force-install: a numbered REG_SZ value ("id;update.xml
#     URL") under ...\ExtensionInstallForcelist, which is a key, not a value.
#     Chrome reads values 1, 2, ... and stops at the first gap, so -Slot must
#     be the next number after any other GPO's entries in the same list.
#
#  2. Native messaging host registration. The repo ships
#     web/extension/native-host-manifest.json with a placeholder in
#     allowed_origins (chrome-extension://REPLACE_WITH_EXTENSION_ID/) --
#     deliberately, so the shipped file cannot be driven by a random
#     extension the user installs. This script writes the registry key
#
#        HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.dataspace.dlp
#        HKLM\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.dataspace.dlp
#
#     with the default (REG_SZ) value pointing at the manifest file. The
#     agent's install writes that file, com.dataspace.dlp.json beside the
#     agent, with allowed_origins set to the extension's real ID.
#
#  3. Update URL. Parameter -UpdateXmlUrl; a value the extension-update
#     infrastructure serves -- the GPO value is just the URL the browser
#     polls: https://<console>/downloads/extension/update.xml on a DSS ONE
#     server whose -agent-dist-dir holds dssone.crx.
#
# Chrome and Edge honour an off-store force-install only on machines joined
# to the domain (or Entra ID / MDM-enrolled), which every machine this GPO
# reaches is.
#
# Where to run: a domain-joined admin workstation with the RSAT Group Policy
# module or a domain controller. No secrets in this file.
#
# Still an AD admin's job after this:
#   * Link DSSOne-ExtensionDeploy to the studio OUs.

param(
    [string]$GpoName = 'DSSOne-ExtensionDeploy',
    [string]$ExtensionId = 'kjmlincpmmlchhfolkpeodjfbdbfedah',  # fixed by web/extension/manifest.json's key
    [Parameter(Mandatory)][string]$UpdateXmlUrl,     # e.g. https://one.example.com/downloads/extension/update.xml
    [string]$Slot = '1',                             # numbered value in ExtensionInstallForcelist
    [string]$NativeHostManifestPath = 'C:\Program Files\Dataspace One\com.dataspace.dlp.json',
    [string]$NativeHostName = 'com.dataspace.dlp'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$extensionEntry = $ExtensionId + ';' + $UpdateXmlUrl
$hostKeyValue   = $NativeHostManifestPath   # the default (REG_SZ) value points at the manifest

# --- Chrome values -----------------------------------------------------------

$chromePolicy = 'HKLM\SOFTWARE\Policies\Google\Chrome'
$edgePolicy   = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'
$chromeNmh    = 'HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts'
$edgeNmh      = 'HKLM\SOFTWARE\Microsoft\Edge\NativeMessagingHosts'

$items = @(
    # Force-install: one string with "<id>;update.xml" for Chrome and Edge.
    @{ Scope = 'Chrome'; Item = "$chromePolicy\ExtensionInstallForcelist"; Value = $Slot; Data = $extensionEntry; Note = 'force-installed extension ID + update.xml URL' },
    @{ Scope = 'Edge';   Item = "$edgePolicy\ExtensionInstallForcelist";   Value = $Slot; Data = $extensionEntry; Note = 'force-installed extension ID + update.xml URL' },

    # Native messaging host registration: Chrome + Edge.
    @{ Scope = 'Chrome'; Item = "$chromeNmh\$NativeHostName"; Value = 'default'; Data = $hostKeyValue; Note = 'native messaging host manifest path' },
    @{ Scope = 'Edge';   Item = "$edgeNmh\$NativeHostName";   Value = 'default'; Data = $hostKeyValue; Note = 'native messaging host manifest path' }
)

# --- get or create the GPO ---------------------------------------------------

Import-Module GroupPolicy
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $GpoName
    Write-Host "created GPO $GpoName"
} else {
    Write-Host "reusing existing GPO $GpoName"
}

$haveNewGPORegistryValue = Get-Command New-GPORegistryValue -ErrorAction SilentlyContinue

if ($haveNewGPORegistryValue) {
    foreach ($i in $items) {
        New-GPORegistryValue -GPO $gpo -Key $i.Item -Name $i.Value `
            -Type String -Value $i.Data
        Write-Host ("  [{0}] {1}\{2} = {3}  ({4})" -f $i.Scope, $i.Item, $i.Value, $i.Data, $i.Note)
    }
} else {
    # Server 2016: no New-GPORegistryValue. Emit a .reg the admin imports under
    # a GPO registry preference item by hand.
    $out = Join-Path $env:TEMP "$GpoName.reg"
    $reg = @('Windows Registry Editor Version 5.00', '')
    $seen = @{}
    foreach ($i in $items) {
        if (-not $seen[$i.Item]) {
            $reg += '[' + $i.Item + ']'
            $seen[$i.Item] = $true
        }
        $reg += '"' + $i.Value + '"="' + $i.Data + '"'
        $reg += ''
    }
    Set-Content -Path $out -Value ($reg -join "`r`n") -Encoding ascii
    Write-Host "New-GPORegistryValue unavailable (GPOToolbox < 2.0); wrote $out"
    Write-Host "Import it as a GPO Registry preference item on $GpoName, then link the GPO."
    exit 0
}

Write-Host ""
Write-Host "Link $GpoName to the studio OUs, gpupdate /force on a test machine, and"
Write-Host "open Chrome: chrome://policy should show ExtensionInstallForcelist = $extensionEntry."
Write-Host "The native-host key needs com.dataspace.dlp.json, which the agent's install writes."
Write-Host "See deploy/gpo/README.md."
