# create-storage-mapping-gpo.ps1
#
# IMPLEMENTATION.md 2.2 -- map the four studio file servers to persistent drive
# letters so the Windows volume collector can watch them. The collector
# (internal/agent/collectors/volumes_windows.go) enumerates mounted drives A:
# through Z:; a bare UNC path never appears in that enumeration.
#
#   Z: -> \\srv-loc1\designs     Y: -> \\srv-loc2\designs
#   X: -> \\srv-loc3\designs     W: -> \\srv-loc4\designs
#
# Creates the GPO "DSSOne-StorageMapping" and adds four persistent drive-map
# entries (Persistent = the mapping survives a reboot, so every logon
# re-establishes it).
#
# Where to run: a domain-joined admin workstation with the RSAT Group Policy
# module, or a domain controller. The drive-map cmdlets come from GPOToolbox
# (in the GroupPolicy module): Add-GPODriveMap is the stable cmdlet from
# Server 2019 onward; Server 2016's module has no drive-map cmdlets at all,
# so use -AsScriptPreference with a hosted batch file there. If your
# module build's parameter names differ, check 'Get-Help Add-GPODriveMap'
# and adjust the splat keys in the else-branch.
#
# Still an AD admin job after this: link DSSOne-StorageMapping to the OU that
# covers the studio workstations, and confirm the client has the Group Policy
# Preferences extension (standard on Win10/11).
#
# No secrets live in this file. Share credentials come in as -ShareUser /
# -SharePassword; the .bat variant references them through GPO script
# parameters, never as literals in the batch text.

param(
    [string]$GpoName = 'DSSOne-StorageMapping',
    [Parameter(Mandatory)][string[]]$LocationServers,   # ordered; [0] gets [0] of -DriveLetters
    [string]$ShareName = 'designs',
    [string[]]$DriveLetters = @('Z', 'Y', 'X', 'W'),
    [string]$ShareUser = '',
    [string]$SharePassword = '',
    [switch]$AsScriptPreference,                        # Server 2016: GPO startup script + hosted .bat
    [string]$GpoScriptPath = '',                         # e.g. \\corp\sysvol\scripts\dlp
    [string]$GpoScriptName = 'DSSOne Drive Mapping'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- validate ---------------------------------------------------------------

if ($LocationServers.Count -ne $DriveLetters.Count) {
    throw "need the same number of -LocationServers and -DriveLetters (got $($LocationServers.Count) and $($DriveLetters.Count))"
}
foreach ($letter in $DriveLetters) {
    if ($letter -notmatch '^[A-Z]$') { throw "drive letter '$letter' is not a single A-Z letter" }
}
if (($DriveLetters | Sort-Object -Unique).Count -ne $DriveLetters.Count) {
    throw "drive letters must be unique: $($DriveLetters -join ', ')"
}
# The doc's four letters are deliberately the last four: on a studio machine
# with a handful of local volumes, A-Z are the only letters that survive
# whatever the OS mounts.
if ($LocationServers.Count -ne 4) {
    Write-Warning "the production layout maps four locations; got $($LocationServers.Count)"
}
if ($ShareUser -ne '' -and $SharePassword -eq '') {
    $c = Get-Credential -Message "share account for $ShareName (never stored in this script)"
    $SharePassword = $c.Password
}

$mappings = for ($i = 0; $i -lt $LocationServers.Count; $i++) {
    [pscustomobject]@{
        Letter = $DriveLetters[$i]
        Host   = $LocationServers[$i]
        Unc    = '\\{0}\{1}' -f $LocationServers[$i], $ShareName
    }
}

# --- get or create the GPO ---------------------------------------------------

Import-Module GroupPolicy -ErrorAction Stop
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $GpoName
    Write-Host "created GPO $GpoName"
} else {
    Write-Host "reusing existing GPO $GpoName"
}

# --- the DriveMap items ------------------------------------------------------

if ($AsScriptPreference) {
    if ($GpoScriptPath -eq '') {
        throw "-AsScriptPreference needs -GpoScriptPath: a folder on a share the GPO engine can read"
    }
    # The GPO engine reads the .bat from $GpoScriptPath; generate it here next
    # to this script. Share credentials ride as GPO script parameters (%user%
    # / %pass%), not as literals in the batch text.
    $batName = 'drive-mapping.bat'
    $bat = Join-Path $PSScriptRoot $batName
    $lines = foreach ($m in $mappings) {
        "net use $($m.Letter): /delete >nul 2>&1"
        if ($ShareUser -ne '') {
            "net use $($m.Letter): $($m.Unc) /user:%user%:%pass% /persistent:yes"
        } else {
            "net use $($m.Letter): $($m.Unc) /persistent:yes"
        }
    }
    Set-Content -Path $bat -Value $lines -Encoding ascii
    Write-Host "wrote $bat -- copy it to $GpoScriptPath\$batName before linking the GPO"

    $scriptParams = ''
    if ($ShareUser -ne '') {
        # GPO script parameters: @user value @pass value; the .bat sees them
        # as %user% / %pass%.
        $scriptParams = "@user $ShareUser @pass $SharePassword"
    }
    New-GPOStartupShutdownScript -GPOName $GpoName -Name $GpoScriptName `
        -Path $GpoScriptPath -Parameters $scriptParams -WhenAtStartup | Out-Null
    Write-Host "added startup script item '$GpoScriptName' ($GpoScriptPath\$batName)"
} else {
    # The Drive Maps GPO preference item: Computer Configuration ->
    # Preferences -> Drive Maps. Persistent makes the mapping a PERSISTENT
    # MAPPED DRIVE, which is what the volume collector needs after a reboot.
    #
    # GPOToolbox: Add-GPODriveMap adds one drive-map entry; it creates the
    # "Drive Maps" item in the GPO on first use and takes GPOName + the drive
    # spec. New-GPODriveMap (2.0) only creates the empty container item, so
    # Add- is the right call for each mapping. The module is available from
    # Server 2019 / RSAT 2019; Server 2016 has no drive-map cmdlets, so use
    # -AsScriptPreference there.
    if (-not (Get-Command Add-GPODriveMap -ErrorAction SilentlyContinue)) {
        throw "Add-GPODriveMap is missing (GroupPolicy module predates 2.0, e.g. Server 2016). Re-run with -AsScriptPreference -GpoScriptPath ... ."
    }
    # Parameter names differ subtly across GPOToolbox builds; the 2.0/3.0
    # spelling below is the common one. If yours differs, run
    # 'Get-Help Add-GPODriveMap' and adjust the splat keys.
    foreach ($m in $mappings) {
        $splat = @{
            GPOName     = $GpoName
            HostName    = $m.Host
            ShareName   = $ShareName
            DriveLetter = $m.Letter
            Persistent  = $true
        }
        if ($ShareUser -ne '') {
            $splat.UserName = $ShareUser
            $splat.Password = $SharePassword
        }
        Add-GPODriveMap @splat | Out-Null
        Write-Host "DriveMap ${m.Letter}: -> {0} (persistent, reconnects after reboot)" -f $m.Unc
    }
}

Write-Host ""
Write-Host "Done. Next: link $GpoName to the studio OUs, run 'gpupdate /force' on a test"
Write-Host ("workstation, and verify with 'net use' that {0}: appear and reconnect after a reboot." -f ($DriveLetters -join ': '))
Write-Host "See deploy/gpo/README.md for what still needs an AD admin."
