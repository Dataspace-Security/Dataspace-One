# create-hardware-guard-gpo.ps1
#
# IMPLEMENTATION.md 5.1 -- deny write access to removable storage, keeping
# read access (so reference material can still be pulled off a thumb drive).
#
#   Removable Disks (USB mass storage):  Deny write
#   WPD Devices (phone MTP / tablet):    Deny write
#   CD/DVD:                              default read
#
# The doc's step 2 names the GPO GUI path "Administrative Templates \
# System \ Removable Storage Access", but that node has no shipped ADMX on
# Win10/11: it is enforced through the registry. This script writes the
# values under GPO registry preference items, which is equivalent to editing
# them by hand under
#
#   Computer Configuration -> Preferences -> Windows Settings -> Registry
#
# but repeatable and diff-able. The values, in the registry:
#
#   HKLM\SYSTEM\CurrentControlSet\Control\DevicePolicies
#     DenyWriteRemovableStorage  = 3   (DWORD)  deny write
#     DenyWPDAccess              = 3   (DWORD)  deny write
#   HKLM\SYSTEM\CurrentControlSet\Control\CDRom
#     AutoRun                    = 0   (DWORD)  off, the OS default
#     AutoRunTimeout             = 0   (DWORD)
#
# DevicePolicies value meanings: 0 = allow read/write, 1 = allow read only,
# 2 = allow no access, 3 = deny write access (read still permitted).
# The doc leaves CD-ROM at "default read", which is exactly the default
# registry state; we write it anyway so the GPO says it outright rather
# than relying on the absence of a value.
#
# Where to run: a domain-joined admin workstation with the RSAT Group Policy
# module or a domain controller. New-GPORegistryValue comes from GPOToolbox
# (Server 2019+); -AsRegItem covers the Server 2016 branch. No secrets in
# this file.
#
# Still an AD admin job after this: link DSSOne-HardwareGuard to the studio
# OUs (Computer Configuration, so it applies to the machine at startup).

param(
    [string]$GpoName = 'DSSOne-HardwareGuard',
    [ValidateSet(0, 1, 2, 3)]
    [int]$RemovableDisksPolicy = 3,
    [ValidateSet(0, 1, 2, 3)]
    [int]$WpdDevicesPolicy = 3,
    [ValidateSet(0, 1)]
    [int]$CdRomAutoRun = 0,
    [switch]$AsRegItem,
    [string]$OutputRegFile,
    [switch]$Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$devicePolicies = 'HKLM\SYSTEM\CurrentControlSet\Control\DevicePolicies'
$cdRomKey       = 'HKLM\SYSTEM\CurrentControlSet\Control\CDRom'

$entries = @(
    @{ Item = $devicePolicies; Value = 'DenyWriteRemovableStorage'; Data = $RemovableDisksPolicy; Note = 'USB removable storage: write blocked' },
    @{ Item = $devicePolicies; Value = 'DenyWPDAccess';             Data = $WpdDevicesPolicy;     Note = 'WPD device (phone MTP) access blocked' },
    @{ Item = $cdRomKey;        Value = 'AutoRun';                 Data = $CdRomAutoRun;        Note = 'CD/DVD AutoRun off' },
    @{ Item = $cdRomKey;        Value = 'AutoRunTimeout';          Data = 0;                    Note = 'CD/DVD AutoRun off' }
)

if ($Remove) {
    Import-Module GroupPolicy
    $gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
    if (-not $gpo) {
        Write-Host "GPO $GpoName does not exist; nothing to remove"; exit 0
    }
    # GPOToolbox 2.0: Remove-GPORegistryValue. On older toolboxes without it,
    # delete the whole GPO -- this script created all of its values.
    if (Get-Command Remove-GPORegistryValue -ErrorAction SilentlyContinue) {
        foreach ($e in $entries) {
            Remove-GPORegistryValue -GPO $gpo -Key $e.Item -Name $e.Value
        }
        Write-Host "removed the hardware-guard values from $GpoName"
    } else {
        Write-Host "Remove-GPORegistryValue unavailable on this module version."
        Write-Host "This GPO was created entirely by this script, so the supported"
        Write-Host "removal is: Remove-GPO -Name $GpoName -- then re-run without -Remove"
        throw
    }
    exit 0
}

if ($AsRegItem) {
    # Older GPOToolbox (Server 2016) has no registry-preference cmdlets. The
    # equivalent is a .reg file the admin imports under a Registry preference
    # item by hand in the GPO editor; -OutputRegFile writes it.
    $out = if ($OutputRegFile) { $OutputRegFile } else { Join-Path $env:TEMP "$GpoName.reg" }
    # Group by key path; within a path, values come after its [path] line.
    $reg = @('Windows Registry Editor Version 5.00', '')
    $seen = @{}
    foreach ($e in $entries) {
        if (-not $seen[$e.Item]) {
            $reg += '[' + $e.Item + ']'
            $seen[$e.Item] = $true
        }
        $hex = '{0:X}' -f $e.Data
        $reg += '"' + $e.Value + '"=dword:' + $hex
        $reg += ''
    }
    Set-Content -Path $out -Value ($reg -join "`r`n") -Encoding ascii
    Write-Host "wrote $out"
    Write-Host "Import it as a GPO Registry preference item on $GpoName, then link the GPO."
    Write-Host "Confirm no other values live under DevicePolicies / CDRom on your domain before importing."
    exit 0
}

Import-Module GroupPolicy
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $GpoName
    Write-Host "created GPO $GpoName"
} else {
    Write-Host "reusing existing GPO $GpoName"
}
if (-not (Get-Command New-GPORegistryValue -ErrorAction SilentlyContinue)) {
    throw "New-GPORegistryValue is missing (GPOToolbox < 2.0, e.g. Server 2016). Re-run with -AsRegItem and import the .reg by hand."
}

foreach ($e in $entries) {
    # GPOToolbox 2.0/3.0 spelling. If this module version's parameter names
    # differ (older builds used -Data instead of -Value), check
    # 'Get-Help New-GPORegistryValue' and adjust the one flag.
    New-GPORegistryValue -GPO $gpo -Key $e.Item -Name $e.Value `
        -Type DWord -Value $e.Data
    Write-Host ("  {0}\{1} = {2}  ({3})" -f $e.Item, $e.Value, $e.Data, $e.Note)
}

Write-Host ""
Write-Host "Link $GpoName to the studio OUs, run 'gpupdate /force' on a test machine, and"
Write-Host "verify: insert a USB stick and confirm writes are refused but reads work."
Write-Host "See deploy/gpo/README.md for what still needs an AD admin."
