# create-extension-deploy-gpo.ps1
#
# IMPLEMENTATION.md 5.2 -- force-install the Dataspace DLP browser extension
# and register the native messaging host so the browser can talk to the agent.
#
# Three pieces, all in one GPO "DSSOne-ExtensionDeploy":
#
#  1. Chrome + Edge force-install. The ExtensionInstallForcelist /
#     ExtensionUpdate URL values (REG_SZ, "id;update.xml URL").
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
#     with the default (REG_SZ) value pointing at the manifest file the
#     operator lays down per machine. Note: the current MSI
#     (deploy/msi/dataspace-dlp-agent.wxs) ships only the two .exe files,
#     not the JSON manifest; see deploy/gpo/README.md before relying on
#     the native host at all.
#
#  3. Update URL. Parameter -UpdateXmlUrl; a value the extension-update
#     infrastructure serves -- the GPO value is just the URL the browser
#     polls.
#
# Where to run: a domain-joined admin workstation with the RSAT Group Policy
# module or a domain controller. No secrets in this file.
#
# Still an AD admin's job after this:
#   * Link DSSOne-ExtensionDeploy to the studio OUs.
#   * Make sure the MSI (deploy/msi/dataspace-dlp-agent.wxs) writes
#     com.dataspace.dlp.json with its allowed_origins filled with the real
#     extension ID -- the .wxs currently ships no manifest file; the
#     native-host-registration is in a second GPO, so it works regardless.

param(
    [string]$GpoName = 'DSSOne-ExtensionDeploy',
    [Parameter(Mandatory)][string]$ExtensionId,     # the Chrome/Edge extension ID
    [Parameter(Mandatory)][string]$UpdateXmlUrl,     # e.g. https://dlp.internal.company.in/extension/update.xml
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
    @{ Scope = 'Chrome'; Item = $chromePolicy; Value = 'ExtensionInstallForcelist'; Data = $extensionEntry; Note = 'force-installed extension ID + update.xml URL' },
    @{ Scope = 'Edge';   Item = $edgePolicy;   Value = 'ExtensionInstallForcelist'; Data = $extensionEntry; Note = 'force-installed extension ID + update.xml URL' },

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
Write-Host "The native-host key only works once the MSI has written com.dataspace.dlp.json."
Write-Host "See deploy/gpo/README.md."
