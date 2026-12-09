# Antivirus coexistence check (PRD Rule 22): DSS One with Microsoft Defender
# switched on, and no exclusion for DSS One.
#
#   powershell -ExecutionPolicy Bypass -File scripts\test-av-coexistence.ps1 -BuildDir <dir>
#       lay down freshly built binaries where the MSI puts them, run them and
#       the agent's decision path (the verdict package's tests) and its AV
#       inventory against the real Defender, then check Defender left them
#       alone. <dir> holds dssone-agent.exe, dssone-browser-host.exe,
#       dssone-session.exe, verdict.test.exe and avinventory.test.exe.
#
#   ... -EnableOnly     switch Defender on (before another job's install test)
#   ... -CheckOnly      only check that Defender detected nothing of DSS One's
#
# Run by .github/workflows/ci.yml (av-coexistence) and install-matrix.yml
# (around the MSI test) on GitHub's windows-latest image, a throwaway VM.
# Do not run it on a machine you care about: it changes that machine's
# Defender settings -- it switches real-time protection on and removes
# exclusions that would hide DSS One from Defender -- and writes to Program
# Files. It never adds an exclusion and never switches a protection off.
#
# What "Defender left DSS One alone" means here: no threat detection names a
# DSS One file or folder, every binary is still there with the hash it was
# built with, the agent still runs, and the decision path's tests pass with
# Defender scanning every file they write.
param(
    [string]$BuildDir,
    [switch]$EnableOnly,
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail($msg) { Write-Host "FAIL: $msg"; exit 1 }
function Pass($msg) { Write-Host "ok   $msg" }

$InstallDir = Join-Path $env:ProgramFiles 'Dataspace One'
$DataDir    = Join-Path $env:ProgramData 'DSSONE'
$Ours       = @($InstallDir, $DataDir, (Join-Path $env:ProgramData 'Dataspace\DLP'))

function Test-Ours([string]$s) {
    foreach ($o in $Ours) { if ($s -and $s.ToLower().Contains($o.ToLower())) { return $true } }
    return $s -and ($s -match 'dssone' -or $s -match 'Dataspace One')
}

# True when Defender exclusion $e covers folder $f (same folder or a parent).
function Test-Covers([string]$e, [string]$f) {
    $e = $e.TrimEnd('\').ToLower(); $f = $f.TrimEnd('\').ToLower()
    return ($f -eq $e) -or $f.StartsWith($e + '\') -or ($f -like $e) -or ($f -like ($e + '\*'))
}

function Enable-Defender {
    $s = Get-MpComputerStatus -ErrorAction Stop
    if (-not $s.AMServiceEnabled) { Fail 'Microsoft Defender Antivirus is not running on this machine' }
    if ($s.AMRunningMode -and $s.AMRunningMode -ne 'Normal') { Fail "Defender is in '$($s.AMRunningMode)' mode, not active" }
    # The runner image switches real-time protection off for speed and
    # excludes whole drives. This check is about Defender being on and
    # looking at DSS One, so both are undone here (on a throwaway VM).
    if (-not $s.RealTimeProtectionEnabled) {
        Set-MpPreference -DisableRealtimeMonitoring $false
    }
    Set-MpPreference -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -ErrorAction SilentlyContinue
    $p = Get-MpPreference
    foreach ($e in @($p.ExclusionPath)) {
        if (-not $e) { continue }
        foreach ($o in $Ours) {
            if (Test-Covers $e $o) {
                Write-Host "     removing the runner's Defender exclusion '$e' (it would hide $o)"
                Remove-MpPreference -ExclusionPath $e
                break
            }
        }
    }
    foreach ($e in @($p.ExclusionProcess)) {
        if ($e -and (Test-Ours $e)) { Remove-MpPreference -ExclusionProcess $e }
    }
    Start-Sleep -Seconds 5
    $s = Get-MpComputerStatus
    if (-not $s.RealTimeProtectionEnabled) { Fail 'could not switch Defender real-time protection on (tamper protection?)' }
    $p = Get-MpPreference
    foreach ($e in @($p.ExclusionPath)) {
        foreach ($o in $Ours) { if ($e -and (Test-Covers $e $o)) { Fail "Defender still excludes $o ('$e')" } }
    }
    Pass "Defender is on: real-time protection enabled, mode $($s.AMRunningMode), engine $($s.AMEngineVersion), signatures $($s.AntivirusSignatureVersion); no exclusion covers DSS One"
}

function Get-Resources($t) {
    if ($t -and $t.PSObject.Properties['Resources']) { return @($t.Resources) }
    return @()
}

function Assert-NoDetections {
    $hits = @()
    foreach ($t in @(Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
        foreach ($r in (Get-Resources $t)) {
            if (Test-Ours $r) { $hits += "$r (threat $($t.ThreatID))" }
        }
    }
    foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) {
        foreach ($r in (Get-Resources $t)) {
            if (Test-Ours $r) { $hits += "$r (threat $($t.ThreatID))" }
        }
    }
    if ($hits.Count -gt 0) { Fail ("Defender detected DSS One files:`n  " + ($hits -join "`n  ")) }
    Pass 'Defender detected, blocked or quarantined nothing of DSS One'
}

if ($CheckOnly) { Assert-NoDetections; exit 0 }
Enable-Defender
if ($EnableOnly) { exit 0 }

if (-not $BuildDir) { Fail '-BuildDir is required' }
$BuildDir = (Resolve-Path $BuildDir).Path
$Repo     = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

# --- 1. Lay the binaries down where the MSI puts them ----------------------
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
$programs = @('dssone-agent.exe', 'dssone-browser-host.exe', 'dssone-session.exe', 'verdict.test.exe', 'avinventory.test.exe')
$hashes = @{}
foreach ($b in $programs) {
    $src = Join-Path $BuildDir $b
    if (-not (Test-Path $src)) { Fail "$src was not built" }
    $hashes[$b] = (Get-FileHash $src -Algorithm SHA256).Hash
    Copy-Item $src $InstallDir -Force
}
Start-Sleep -Seconds 10   # real-time protection scans each file as it lands
foreach ($b in $programs) {
    $dst = Join-Path $InstallDir $b
    if (-not (Test-Path $dst)) { Fail "$dst is gone after it was written (blocked or quarantined)" }
}
Pass "binaries written to $InstallDir with real-time protection on"

# An explicit scan of the folder, as a scheduled or on-access scan would.
Start-MpScan -ScanType CustomScan -ScanPath $InstallDir
Pass 'a Defender custom scan of the install folder finished'

# --- 2. Run them ---------------------------------------------------------------
$agent = Join-Path $InstallDir 'dssone-agent.exe'
$out = & $agent version 2>&1
if ($LASTEXITCODE -ne 0) { Fail "dssone-agent version exited $LASTEXITCODE`: $out" }
Pass "the agent runs: $($out -join ' ')"

# The decision path: the verdict server's tests decide file operations on
# content the tests write -- card numbers, national ids -- while Defender
# scans every one of those writes. Run from the install folder (the binary
# Defender judges is a DSS One binary), in the package's folder for its
# test data.
$env:DSSONE_AV_COEXIST = '1'
$env:DSSONE_INSTALL_DIR = $InstallDir
$env:DSSONE_DATA_DIR = $DataDir
$env:TMP = $DataDir; $env:TEMP = $DataDir
Push-Location (Join-Path $Repo 'internal\agent\verdict')
& (Join-Path $InstallDir 'verdict.test.exe') '-test.count=1'
$code = $LASTEXITCODE
Pop-Location
if ($code -ne 0) { Fail "the decision path's tests failed with Defender on (exit $code)" }
Pass 'the decision path (verdict server) decides with Defender scanning its files'

# The agent's own AV inventory against this real Defender: found, running,
# and -- with no exclusion added -- reporting both folders as not excluded.
Push-Location (Join-Path $Repo 'internal\agent\avinventory')
& (Join-Path $InstallDir 'avinventory.test.exe') '-test.count=1' '-test.v' '-test.run' 'TestRealDefenderIsFoundAndRead'
$code = $LASTEXITCODE
Pop-Location
if ($code -ne 0) { Fail "the agent did not read this Defender correctly (exit $code)" }
Pass 'the agent finds Defender, reads its exclusions and reports the missing ones'

# --- 3. Defender left it alone -----------------------------------------------
Start-Sleep -Seconds 20
foreach ($b in $programs) {
    $dst = Join-Path $InstallDir $b
    if (-not (Test-Path $dst)) { Fail "$dst was removed while running" }
    $h = (Get-FileHash $dst -Algorithm SHA256).Hash
    if ($h -ne $hashes[$b]) { Fail "$dst changed on disk (was $($hashes[$b]), now $h)" }
}
$out = & $agent version 2>&1
if ($LASTEXITCODE -ne 0) { Fail "dssone-agent stopped working after the run: $out" }
Pass 'every binary is still there, unchanged, and the agent still runs'
Assert-NoDetections
$s = Get-MpComputerStatus
if (-not $s.RealTimeProtectionEnabled) { Fail 'real-time protection was off at the end of the run' }
Pass 'Defender was on from start to finish'
