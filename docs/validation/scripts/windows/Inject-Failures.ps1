# NEVER EXECUTED. Written without a test machine. Run only in a lab VM you can discard.
#
# Failure injection for docs/validation/FAILURE_INJECTION.md (Windows-side cases).
# Default is a dry run that prints what would happen. Every case changes the
# machine (firewall, clock, disk, agent files, the running service), so nothing
# is done without -Confirm. Use -Restore to undo the cases that can be undone;
# for everything else revert the VM snapshot.
#
# Usage (elevated, lab VM only):
#   .\Inject-Failures.ps1 -Case Offline -ServerHost staging.example
#   .\Inject-Failures.ps1 -Case Offline -ServerHost staging.example -Confirm
#   .\Inject-Failures.ps1 -Case Offline -Restore -Confirm
#
# Plain script (no [CmdletBinding()]) so -Confirm is this script's own switch.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Offline', 'ClockSkew', 'DiskFull', 'CorruptSpool', 'StagedHash', 'KillService')]
    [string]$Case,
    [string]$ServerHost = '',
    [int]$SkewMinutes = 10,          # FI-03: use 10 and -10
    [string]$StagedFile = '',        # FI-06: path of the staged package file to corrupt
    [string]$SpoolFile = '',         # FI-05: path of a spool file to corrupt (agent stopped)
    [long]$FillBytes = 0,            # FI-04: 0 = leave 1 MB free on the data-dir volume
    [switch]$Restore,
    [switch]$Confirm
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'DataspaceDLPAgent'
$DataDir     = Join-Path $env:ProgramData 'Dataspace\DLP'
$RuleName    = 'DSSONE-LAB-FI01-block-control-plane'
$FillFile    = Join-Path $DataDir 'dssone-lab-fill.bin'
$Stamp       = Get-Date -Format 'yyyyMMdd-HHmmss'
$ResultsPath = Join-Path $env:TEMP "inject-failures-$Case-$Stamp.json"

function Invoke-Step {
    param([string]$Description, [scriptblock]$Action)
    if (-not $Confirm) {
        Write-Host "DRY-RUN would: $Description"
        return $false
    }
    Write-Host "RUN: $Description"
    $null = & $Action
    return $true
}

$ran = $false
switch ($Case) {
    'Offline' {
        if ($Restore) {
            $ran = Invoke-Step "remove firewall rule $RuleName" { Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue }
        } else {
            if ($ServerHost -eq '') { throw '-ServerHost is required for Offline' }
            $addrs = [System.Net.Dns]::GetHostAddresses($ServerHost) | ForEach-Object { $_.IPAddressToString }
            $ran = Invoke-Step "block outbound to $ServerHost ($($addrs -join ', '))" {
                New-NetFirewallRule -DisplayName $RuleName -Direction Outbound -Action Block -RemoteAddress $addrs
            }
        }
    }
    'ClockSkew' {
        if ($Restore) {
            $ran = Invoke-Step 'resync time (w32tm /resync) and re-enable time service' {
                Start-Service w32time
                & w32tm.exe /resync /force
            }
        } else {
            $ran = Invoke-Step "stop w32time and shift clock by $SkewMinutes minutes" {
                Stop-Service w32time
                Set-Date -Adjust (New-TimeSpan -Minutes $SkewMinutes)
            }
        }
    }
    'DiskFull' {
        if ($Restore) {
            $ran = Invoke-Step "delete $FillFile" { Remove-Item -LiteralPath $FillFile -Force -ErrorAction SilentlyContinue }
        } else {
            $drive = (Get-Item -LiteralPath $DataDir).PSDrive
            $free = (Get-PSDrive -Name $drive.Name).Free
            $size = if ($FillBytes -gt 0) { $FillBytes } else { [math]::Max(0, $free - 1MB) }
            $ran = Invoke-Step "create $FillFile of $size bytes (volume $($drive.Name):, $free free)" {
                & fsutil.exe file createnew $FillFile $size
            }
        }
    }
    'CorruptSpool' {
        if ($SpoolFile -eq '' -or -not (Test-Path -LiteralPath $SpoolFile)) { throw '-SpoolFile must name an existing spool file' }
        $ran = Invoke-Step "stop $ServiceName, overwrite first 64 bytes of $SpoolFile with random data, start $ServiceName" {
            Stop-Service -Name $ServiceName
            $bytes = New-Object byte[] 64
            [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
            $fs = [System.IO.File]::Open($SpoolFile, 'Open', 'Write')
            try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
            Start-Service -Name $ServiceName
        }
    }
    'StagedHash' {
        if ($StagedFile -eq '' -or -not (Test-Path -LiteralPath $StagedFile)) { throw '-StagedFile must name the staged package file' }
        $ran = Invoke-Step "flip one byte in $StagedFile (install must then be refused)" {
            $fs = [System.IO.File]::Open($StagedFile, 'Open', 'ReadWrite')
            try {
                $fs.Seek([math]::Floor($fs.Length / 2), 'Begin') | Out-Null
                $b = $fs.ReadByte()
                $fs.Seek(-1, 'Current') | Out-Null
                $fs.WriteByte(($b -bxor 0xFF))
            } finally { $fs.Dispose() }
        }
    }
    'KillService' {
        $ran = Invoke-Step "force-kill the process behind $ServiceName (SCM recovery should restart it)" {
            $svcPid = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").ProcessId
            if ($svcPid -gt 0) { Stop-Process -Id $svcPid -Force }
        }
    }
}

$result = [pscustomobject]@{
    case = $Case; restore = [bool]$Restore; executed = $ran; at = (Get-Date).ToString('o')
    note = 'Observe agent log and console; record in RESULTS_TEMPLATE.md'
}
$result | ConvertTo-Json | Set-Content -LiteralPath $ResultsPath -Encoding UTF8
Write-Output ("{0} {1} {2}" -f $(if ($ran) { 'PASS' } else { 'SKIP' }), "Inject-$Case", $(if ($ran) { 'injected; judge behaviour manually' } else { 'dry-run' }))
Write-Output "results: $ResultsPath"
