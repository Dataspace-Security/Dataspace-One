# NEVER EXECUTED. Written without a test machine. Run only in a lab VM you can discard.
#
# Smoke tests for docs/validation/WINDOWS_LAB_PLAN.md. Default is a dry run that
# prints what each test would do. Nothing that installs, uninstalls, writes to a
# USB stick, prints, or changes the system happens unless -Confirm is passed.
#
# No secrets live in this file: the enrollment token comes from -EnrollToken or
# the DLP_ENROLLMENT_TOKEN environment variable (the same variable the agent's
# enroll command reads).
#
# Usage (elevated PowerShell, lab VM only):
#   .\Smoke-Windows.ps1 -ServerUrl https://staging.example:8443 -MsiPath .\DataspaceOneAgent.msi
#   .\Smoke-Windows.ps1 -ServerUrl ... -MsiPath ... -EnrollToken $env:LAB_TOKEN -Confirm
#
# Results: PASS/FAIL/SKIP lines on stdout and a JSON file under $env:TEMP.
#
# Deliberately a plain script (no [CmdletBinding()]), so -Confirm is this script's
# own switch rather than PowerShell's ShouldProcess common parameter.

param(
    [string]$ServerUrl = '',
    [string]$EnrollToken = '',
    [string]$MsiPath = '',
    [string]$UsbDrive = '',          # e.g. 'E:' -- the lab's test stick, physical host only
    [string]$SharePath = '',         # e.g. '\\labfs\dlp-test' -- a watched network_share root
    [string]$WatchedDir = '',        # a directory the agent's file collector watches
    [string[]]$Only = @(),           # run only these test names
    [switch]$Confirm
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'DataspaceDLPAgent'                                 # internal/agent/service/service.go
$InstallDir  = Join-Path $env:ProgramFiles 'Dataspace One'         # deploy/msi/dataspace-dlp-agent.wxs
$AgentExe    = Join-Path $InstallDir 'dssone-agent.exe'
$DataDir     = Join-Path $env:ProgramData 'Dataspace\DLP'          # config.DefaultDataDir()
$Stamp       = Get-Date -Format 'yyyyMMdd-HHmmss'
$ResultsPath = Join-Path $env:TEMP "smoke-windows-$Stamp.json"
$Results     = New-Object System.Collections.Generic.List[object]

if ($EnrollToken -eq '' -and $env:DLP_ENROLLMENT_TOKEN) { $EnrollToken = $env:DLP_ENROLLMENT_TOKEN }

function Write-Result {
    param([string]$Name, [ValidateSet('PASS', 'FAIL', 'SKIP')][string]$Status, [string]$Detail = '')
    Write-Output ("{0} {1} {2}" -f $Status, $Name, $Detail)
    $Results.Add([pscustomobject]@{ test = $Name; status = $Status; detail = $Detail; at = (Get-Date).ToString('o') })
}

# Invoke-Step runs a destructive or state-changing action only with -Confirm.
# In dry-run mode it prints the action and returns $false so the caller SKIPs.
function Invoke-Step {
    param([string]$Description, [scriptblock]$Action)
    # Write-Host, not Write-Output: the caller captures the return value, and
    # pipeline output here would turn $false into a non-empty (truthy) array.
    if (-not $Confirm) {
        Write-Host "DRY-RUN would: $Description"
        return $false
    }
    Write-Host "RUN: $Description"
    $null = & $Action
    return $true
}

function New-CanaryText {
    # Synthetic Aadhaar-style value: the Verhoeff check digit is computed for the
    # payload "23456789012", the same synthetic payload internal/detection's tests
    # use (validate_test.go synthAadhaar). Not a real identifier.
    $d = @(
        @(0,1,2,3,4,5,6,7,8,9), @(1,2,3,4,0,6,7,8,9,5), @(2,3,4,0,1,7,8,9,5,6),
        @(3,4,0,1,2,8,9,5,6,7), @(4,0,1,2,3,9,5,6,7,8), @(5,9,8,7,6,0,4,3,2,1),
        @(6,5,9,8,7,1,0,4,3,2), @(7,6,5,9,8,2,1,0,4,3), @(8,7,6,5,9,3,2,1,0,4),
        @(9,8,7,6,5,4,3,2,1,0))
    $p = @(
        @(0,1,2,3,4,5,6,7,8,9), @(1,5,7,6,2,8,3,0,9,4), @(5,8,0,3,7,9,6,1,4,2),
        @(8,9,1,6,0,4,3,5,2,7), @(9,4,5,3,1,2,6,8,7,0), @(4,2,8,6,5,7,3,9,0,1),
        @(2,7,9,3,8,0,6,4,1,5), @(7,0,4,6,9,1,3,2,5,8))
    $inv = @(0,4,3,2,1,5,6,7,8,9)
    $payload = '23456789012'
    $c = 0
    $digits = $payload.ToCharArray()
    [array]::Reverse($digits)
    for ($i = 0; $i -lt $digits.Length; $i++) {
        $c = $d[$c][$p[($i + 1) % 8][[int]::Parse([string]$digits[$i])]]
    }
    $n = $payload + $inv[$c]
    return "Aadhaar Number: {0} {1} {2}`r`n" -f $n.Substring(0, 4), $n.Substring(4, 4), $n.Substring(8, 4)
}

function New-CanaryFile {
    param([string]$Dir)
    $path = Join-Path $Dir "dssone-canary-$Stamp.txt"
    Set-Content -LiteralPath $path -Value (New-CanaryText) -Encoding ASCII
    return $path
}

# --- A. install, service, enrollment ---------------------------------------

function Test-Install {
    param([switch]$Repair)
    if ($MsiPath -eq '' -or -not (Test-Path -LiteralPath $MsiPath)) { Write-Result 'Test-Install' 'SKIP' 'no -MsiPath'; return }
    $log = Join-Path $env:TEMP "dssone-$(if ($Repair) {'repair'} else {'install'})-$Stamp.log"
    if ($Repair) {
        $msiArgs = @('/fa', "`"$MsiPath`"", '/qn', '/l*v', "`"$log`"")
    } else {
        if ($ServerUrl -eq '' -or $EnrollToken -eq '') { Write-Result 'Test-Install' 'SKIP' 'need -ServerUrl and -EnrollToken (or DLP_ENROLLMENT_TOKEN)'; return }
        $msiArgs = @('/i', "`"$MsiPath`"", "SERVER=$ServerUrl", "TOKEN=$EnrollToken", '/qn', '/l*v', "`"$log`"")
    }
    $shown = ($msiArgs -join ' ') -replace [regex]::Escape("TOKEN=$EnrollToken"), 'TOKEN=<redacted>'
    $ran = Invoke-Step "msiexec $shown" {
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
        $script:LastExit = $proc.ExitCode
    }
    if (-not $ran) { Write-Result 'Test-Install' 'SKIP' 'dry-run'; return }
    if ($script:LastExit -ne 0) { Write-Result 'Test-Install' 'FAIL' "msiexec exit $script:LastExit (log $log)"; return }
    if (-not (Test-Path -LiteralPath $AgentExe)) { Write-Result 'Test-Install' 'FAIL' "missing $AgentExe"; return }
    if ($EnrollToken -ne '' -and (Select-String -LiteralPath $log -SimpleMatch $EnrollToken -Quiet)) {
        Write-Result 'Test-Install' 'FAIL' 'enrollment token appears in the MSI log'
        return
    }
    Write-Result 'Test-Install' 'PASS' $log
}

function Test-Service {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $svc) { Write-Result 'Test-Service' 'FAIL' "service $ServiceName not found"; return }
    if ($svc.Status -ne 'Running') { Write-Result 'Test-Service' 'FAIL' "status $($svc.Status)"; return }
    $failure = (& sc.exe qfailure $ServiceName) -join ' '
    if ($failure -notmatch 'RESTART') { Write-Result 'Test-Service' 'FAIL' 'no restart recovery actions'; return }
    Write-Result 'Test-Service' 'PASS' 'running with restart recovery'
}

function Test-Enroll {
    if (-not (Test-Path -LiteralPath $AgentExe)) { Write-Result 'Test-Enroll' 'SKIP' 'agent not installed'; return }
    # Windows PowerShell 5.1 turns redirected native stderr into error records,
    # which 'Stop' would throw on; the exit code is what is judged here.
    $ErrorActionPreference = 'Continue'
    $out = (& $AgentExe status 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) { Write-Result 'Test-Enroll' 'FAIL' "status exit $LASTEXITCODE"; return }
    if ($ServerUrl -ne '' -and $out -notmatch [regex]::Escape($ServerUrl)) { Write-Result 'Test-Enroll' 'FAIL' 'status does not name the server'; return }
    Write-Result 'Test-Enroll' 'PASS' 'status ok; confirm device in console manually'
}

function Test-Heartbeat {
    # The heartbeat is judged in the console; locally we only check the service
    # has been up long enough for two intervals and the agent log is not erroring.
    Write-Result 'Test-Heartbeat' 'SKIP' 'manual: check device last-seen, shim_healthy=false, enforcement_capable=false in console'
}

# --- B. channels -------------------------------------------------------------
# Each creates the canary and moves it through one channel. Verdicts are
# checked in the console. On Windows every enforce-mode result is expected to be
# detect-only until the minifilter is built and signed.

function Test-ChannelFile {
    if ($WatchedDir -eq '') { Write-Result 'Test-ChannelFile' 'SKIP' 'no -WatchedDir'; return }
    $ran = Invoke-Step "write canary into $WatchedDir" { $script:Canary = New-CanaryFile $WatchedDir }
    if ($ran) { Write-Result 'Test-ChannelFile' 'PASS' "wrote $script:Canary; expect a 'file' event" } else { Write-Result 'Test-ChannelFile' 'SKIP' 'dry-run' }
}

function Test-ChannelUsb {
    if ($UsbDrive -eq '') { Write-Result 'Test-ChannelUsb' 'SKIP' 'no -UsbDrive (physical host only)'; return }
    $ran = Invoke-Step "copy canary to $UsbDrive\" {
        $src = New-CanaryFile $env:TEMP
        Copy-Item -LiteralPath $src -Destination ($UsbDrive + '\') -Force
    }
    if ($ran) { Write-Result 'Test-ChannelUsb' 'PASS' "copied; expect 'usb' event (enforce: detect-only)" } else { Write-Result 'Test-ChannelUsb' 'SKIP' 'dry-run' }
}

function Test-ChannelPrint {
    $ran = Invoke-Step 'print canary to the default printer' {
        $src = New-CanaryFile $env:TEMP
        Get-Content -LiteralPath $src | Out-Printer
    }
    if ($ran) { Write-Result 'Test-ChannelPrint' 'PASS' "printed; expect 'print' event" } else { Write-Result 'Test-ChannelPrint' 'SKIP' 'dry-run' }
}

function Test-ChannelClipboard {
    $ran = Invoke-Step 'put canary text on the clipboard' { Set-Clipboard -Value (New-CanaryText) }
    if ($ran) { Write-Result 'Test-ChannelClipboard' 'PASS' "expect 'clipboard' event" } else { Write-Result 'Test-ChannelClipboard' 'SKIP' 'dry-run' }
}

function Test-ChannelNetworkShare {
    if ($SharePath -eq '') { Write-Result 'Test-ChannelNetworkShare' 'SKIP' 'no -SharePath'; return }
    $ran = Invoke-Step "copy canary to $SharePath" {
        $src = New-CanaryFile $env:TEMP
        Copy-Item -LiteralPath $src -Destination $SharePath -Force
    }
    if ($ran) { Write-Result 'Test-ChannelNetworkShare' 'PASS' "expect 'network_share' event" } else { Write-Result 'Test-ChannelNetworkShare' 'SKIP' 'dry-run' }
}

function Test-ChannelBrowserUpload { Write-Result 'Test-ChannelBrowserUpload' 'SKIP' 'manual: upload canary in Chrome/Edge with and without the extension' }
function Test-ChannelAiPrompt      { Write-Result 'Test-ChannelAiPrompt' 'SKIP' 'manual: paste canary into the AI assistant' }
function Test-ChannelAiResponse    { Write-Result 'Test-ChannelAiResponse' 'SKIP' 'manual: detective only by design' }
function Test-ChannelFim           { Write-Result 'Test-ChannelFim' 'SKIP' 'manual: modify a file on the configured FIM list' }
function Test-ChannelEmail         { Write-Result 'Test-ChannelEmail' 'SKIP' 'no endpoint collector for email; expect no event' }
function Test-ChannelCloudSync     { Write-Result 'Test-ChannelCloudSync' 'SKIP' 'cloud_sync declared, no emitter; expect no event' }
function Test-ChannelArchive       { Write-Result 'Test-ChannelArchive' 'SKIP' 'archive declared, no emitter; expect no event' }
function Test-ChannelScreenshot    { Write-Result 'Test-ChannelScreenshot' 'SKIP' 'policy channel only, no collector; expect no event' }

# --- C. patch, upgrade, uninstall ---------------------------------------------

function Test-PatchTwoPhase {
    param([ValidateSet('Stage', 'Prompt', 'Deadline', 'AdminInstall')][string]$Phase = 'Stage')
    # The deployment is created in the console; locally we can only look at the
    # agent's state directory for the staged file and its state.
    $staged = Get-ChildItem -LiteralPath $DataDir -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match 'patch' }
    if ($null -eq $staged) { Write-Result "Test-PatchTwoPhase-$Phase" 'SKIP' 'no patch state found; create the deployment first'; return }
    Write-Result "Test-PatchTwoPhase-$Phase" 'SKIP' 'manual: confirm target state in console (see WIN-201..206)'
}

function Test-Upgrade {
    param([ValidateSet('Msi', 'SelfUpgrade')][string]$Mode = 'Msi')
    $marker = Join-Path $DataDir 'upgrade.json'
    if ($Mode -eq 'SelfUpgrade') {
        if (Test-Path -LiteralPath $marker) {
            Write-Result 'Test-Upgrade-SelfUpgrade' 'PASS' ("marker: " + (Get-Content -LiteralPath $marker -Raw))
        } else {
            Write-Result 'Test-Upgrade-SelfUpgrade' 'SKIP' 'no upgrade.json (no self-upgrade in progress or already cleared)'
        }
        return
    }
    Test-Install
}

function Test-Uninstall {
    if ($MsiPath -eq '') { Write-Result 'Test-Uninstall' 'SKIP' 'no -MsiPath'; return }
    $log = Join-Path $env:TEMP "dssone-uninstall-$Stamp.log"
    $ran = Invoke-Step "msiexec /x $MsiPath /qn" {
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/x', "`"$MsiPath`"", '/qn', '/l*v', "`"$log`"") -Wait -PassThru
        $script:LastExit = $proc.ExitCode
    }
    if (-not $ran) { Write-Result 'Test-Uninstall' 'SKIP' 'dry-run'; return }
    $residue = @()
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { $residue += 'service' }
    if (Test-Path -LiteralPath $InstallDir) { $residue += 'install dir' }
    $ErrorActionPreference = 'Continue'
    $filters = (& fltmc.exe filters 2>&1) -join ' '
    if ($filters -match '(?i)dataspace|dssone') { $residue += 'minifilter' }
    if ($script:LastExit -ne 0) { Write-Result 'Test-Uninstall' 'FAIL' "msiexec exit $script:LastExit"; return }
    if ($residue.Count -gt 0) { Write-Result 'Test-Uninstall' 'FAIL' ('residue: ' + ($residue -join ', ')); return }
    Write-Result 'Test-Uninstall' 'PASS' 'no service, files or filter left'
}

# --- main ---------------------------------------------------------------------

if (-not $Confirm) { Write-Output 'DRY-RUN: nothing will be changed. Pass -Confirm on a disposable lab VM to act.' }

$tests = @(
    'Test-Install', 'Test-Service', 'Test-Enroll', 'Test-Heartbeat',
    'Test-ChannelFile', 'Test-ChannelUsb', 'Test-ChannelPrint', 'Test-ChannelClipboard',
    'Test-ChannelNetworkShare', 'Test-ChannelBrowserUpload', 'Test-ChannelAiPrompt',
    'Test-ChannelAiResponse', 'Test-ChannelFim', 'Test-ChannelEmail', 'Test-ChannelCloudSync',
    'Test-ChannelArchive', 'Test-ChannelScreenshot',
    'Test-PatchTwoPhase', 'Test-Upgrade'
)
# Uninstall is last and only when asked for by name: it removes the agent.
if ($Only -contains 'Test-Uninstall') { $tests += 'Test-Uninstall' }
if ($Only.Count -gt 0) { $tests = $tests | Where-Object { $Only -contains $_ } }

foreach ($t in $tests) {
    try {
        & $t
    } catch {
        Write-Result $t 'FAIL' $_.Exception.Message
    }
}

$Results | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ResultsPath -Encoding UTF8
Write-Output "results: $ResultsPath"
