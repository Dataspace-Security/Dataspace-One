# deploy-endpoints.ps1
#
# IMPLEMENTATION.md 6 -- silent MSI rollout to the studio fleet (150 endpoints)
# and the post-install health check, with a per-machine report.
#
# Two transports, one machine list (CSV):
#
#   -Transport Psexec (default): psexec.exe (Sysinternals) runs msiexec and
#     the health check as SYSTEM on each remote box. This is the shape the
#     doc's msiexec command was written for -- one share, no per-machine
#     firewall config.
#
#   -Transport Winrm: Invoke-Command over an elevated session. No psexec
#     dependency, but the Windows Remote Management service must be
#     reachable on each endpoint (a GPO in a real domain usually covers it).
#
# The msiexec line is the REAL one for this package
# (deploy/msi/dataspace-dlp-agent.wxs, built by scripts/build-msi.sh):
#
#   msiexec /i <MsiUrl> SERVER="<ServerUrl>" TOKEN="<EnrollmentToken>"
#           /qn /norestart /l*v C:\Windows\Temp\dssone-install.log
#
# The doc's line used SERVER_URL= and ENROLLMENT_TOKEN=, but the package's
# properties are SERVER and TOKEN: with the wrong names the deferred
# custom action starts with empty flags and the agent refuses with
# "install: -server and -token are required". TOKEN is in MsiHiddenProperties,
# so it is not written to the /l*v installer log.
#
# Health check: runStatus in cmd/dssone-agent/main.go. A healthy machine
# prints device_id: ... ; a machine that was never enrolled prints
# "not enrolled". A RUNNING service with a "not enrolled" line means the
# enrol step failed (usually a bad SERVER= or TOKEN=) -- re-run msiexec with
# the corrected properties, the agent's install is re-runnable on purpose.
#
# No secrets live in this file. The enrollment token comes from -EnrollmentToken
# or the DLP_ENROLLMENT_TOKEN environment variable (the same variable the
# agent's enroll command reads); it is passed to the remote msiexec
# invocation only.
#
# Usage:
#   .\deploy-endpoints.ps1 -MsiUrl '\\srv-loc1\deploy\DataspaceOneAgent.msi' `
#       -ServerUrl 'https://dlp.internal.company.in:8443' `
#       -Machines studio-machines.csv
#   .\deploy-endpoints.ps1 ... -EnrollmentToken '<token>' -Transport Psexec
#   .\deploy-endpoints.ps1 ... -Transport Winrm
#   .\deploy-endpoints.ps1 ... -DryRun

# One bad host must not stop the rollout of the other 149: per-machine work
# is contained in a try/catch and recorded as an ERROR row, and the exit
# code is 1 when anything is not PASS.

param(
    [Parameter(Mandatory)][string]$MsiUrl,        # share path, e.g. \\srv-loc1\deploy\DataspaceOneAgent.msi
    [Parameter(Mandatory)][string]$ServerUrl,     # https://dlp.internal.company.in:8443
    [Parameter(Mandatory)][string]$Machines,      # CSV: one hostname/IP per line, optional 'host' header
    [string]$EnrollmentToken = '',
    [ValidateSet('Psexec', 'Winrm')]
    [string]$Transport = 'Psexec',
    [string]$PsexecPath = '',                     # psexec.exe location; defaults to PATH
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($EnrollmentToken -eq '' -and $env:DLP_ENROLLMENT_TOKEN) {
    $EnrollmentToken = $env:DLP_ENROLLMENT_TOKEN
}
if ($EnrollmentToken -eq '') {
    throw "enrollment token required: pass -EnrollmentToken or set DLP_ENROLLMENT_TOKEN"
}

$InstallDir  = 'C:\Program Files\Dataspace One'    # deploy/msi/dataspace-dlp-agent.wxs
$AgentExe    = Join-Path $InstallDir 'dssone-agent.exe'
$InstallLog  = "C:\Windows\Temp\dssone-install.log"
$ServiceName = 'DSSOneAgent'                       # internal/agent/service/service.go (Name)
$psexec      = if ($PsexecPath -eq '') { 'psexec.exe' } else { $PsexecPath }
if ($Transport -eq 'Psexec' -and -not (Get-Command $psexec -ErrorAction SilentlyContinue)) {
    throw "psexec not found ($psexec): install Sysinternals' PsExec or use -Transport Winrm"
}

# --- machine list ------------------------------------------------------------
# A headerless one-column CSV works; so does a 'host' column with extras.
$hosts = @(Get-Content -Path $Machines | Where-Object { $_ -and ($_ -notmatch '^\s*$') })
if ($hosts.Count -eq 0) { throw "no hosts found in $Machines" }
# A line of just 'host' is the CSV header; drop it if it is the only thing
# on its line and not a real name.
$hosts = $hosts | Where-Object { $_ -ne 'host' }
Write-Host "targets: $($hosts.Count) host(s) from $Machines ($Transport transport)"

$msiRemoteCommand = "msiexec /i ${MsiUrl} SERVER=`"$ServerUrl`" TOKEN=`"$EnrollmentToken`" /qn /norestart /l*v ${InstallLog}"
$svcRemoteCommand = "sc.exe query $ServiceName"
$statusRemoteCommand = "`"$AgentExe`" status"
# Console-safe copy: the token is real, and a 150-machine run's log file is
# read by people; the remote command still carries it.
$msiRemoteCommandDisplay = $msiRemoteCommand -replace [regex]::Escape($EnrollmentToken), '<token>'

function Run-Psexec {
    # Returns @{ Exit = <int>; Output = <string> }; output streams to this
    # console as it is captured, which is the psexec shape operators expect.
    # $Host is an automatic variable in PowerShell; the parameter is not it.
    param([string]$Hostname, [string]$Command)
    $out = & $psexec -accepteula -s $Hostname cmd /c $Command 2>&1
    $code = $LASTEXITCODE
    [pscustomobject]@{ Exit = $code; Output = ($out -join "`n") }
}

$results = New-Object System.Collections.Generic.List[object]
$started = Get-Date

foreach ($machine in $hosts) {
    $msiExit = $svcExit = -1
    $statusOutput = ''
    $note = ''

    if ($DryRun) {
        Write-Host "DRY-RUN $machine:"
        Write-Host "  $msiRemoteCommandDisplay"
        Write-Host "  $svcRemoteCommand"
        Write-Host "  $statusRemoteCommand"
        continue
    }

    try {
        if ($Transport -eq 'Psexec') {
            $msiResult    = Run-Psexec -Hostname $machine -Command $msiRemoteCommand
            $svcResult    = Run-Psexec -Hostname $machine -Command $svcRemoteCommand
            $statusResult = Run-Psexec -Hostname $machine -Command $statusRemoteCommand
            $msiExit    = $msiResult.Exit
            $svcExit    = $svcResult.Exit
            $statusOutput = $statusResult.Output
        } else {
            # WinRM: each step is a remote script block; the token rides inside
            # the block and is not logged on this side. The remote 'EXITCODE='
            # marker is how the caller tests the step without parsing free text.
            $msiLines = Invoke-Command -ComputerName $machine `
                -ArgumentList $MsiUrl, $ServerUrl, $EnrollmentToken, $InstallLog `
                -ScriptBlock {
                    param($msiUrl, $serverUrl, $token, $installLog)
                    & msiexec /i $msiUrl "SERVER=$serverUrl" "TOKEN=$token" /qn /norestart "/l*v $installLog"
                    "EXITCODE=$LASTEXITCODE"
                }
            # -match against a string, not the raw array: a bare
            # ($arr -match ...) filters elements and would report a match on
            # any element containing the text, not on the marker line.
            $msiExit = if (($msiLines -join "`n") -match 'EXITCODE=(\d+)') { [int]$Matches[1] } else { -1 }

            $svcLines = Invoke-Command -ComputerName $machine -ArgumentList $ServiceName `
                -ScriptBlock {
                    param($svcName)
                    & sc.exe query $svcName
                    "EXITCODE=$LASTEXITCODE"
                }
            $svcExit = if (($svcLines -join "`n") -match 'EXITCODE=(\d+)') { [int]$Matches[1] } else { -1 }

            $statusLines = Invoke-Command -ComputerName $machine -ArgumentList $AgentExe `
                -ScriptBlock {
                    param($agentExe)
                    & $agentExe status
                    "EXITCODE=$LASTEXITCODE"
                }
            $statusOutput = (($statusLines | Where-Object { $_ -notmatch '^EXITCODE=' }) -join "`n")
        }

        # 1642 = ERROR_MORE_DATA, the code msiexec returns when the product is
        # already installed: a re-run, not a failure.
        $installOk = ($msiExit -eq 0) -or ($msiExit -eq 1642)
        $serviceOk = ($svcExit -eq 0)
        $enrolled  = ($statusOutput -match 'device_id')
    }
    catch {
        # One dead host (offline, no WinRM, psexec access denied) must not
        # stop the rollout of the remaining machines.
        $installOk = $false; $serviceOk = $false; $enrolled = $false
        $note = $($_.Exception.Message)
        Write-Warning "$machine: $note"
    }

    $row = [pscustomobject]@{
        host      = $machine
        msi_exit  = $msiExit
        svc_exit  = $svcExit
        installed = $installOk
        service   = $serviceOk
        enrolled  = $enrolled
        pass      = ($installOk -and $serviceOk -and $enrolled)
        note      = $note
    }
    $results.Add($row)

    if ($row.pass) {
        Write-Host "PASS  $machine -- msi:$msiExit svc:$svcExit enrolled"
    } else {
        Write-Host "FAIL  $machine -- msi:$msiExit svc:$svcExit enrolled:$enrolled"
        if ($note -ne '') {
            Write-Host "  error: $note"
        }
        if ($statusOutput -ne '') {
            Write-Host "  status: $statusOutput"
        }
        if ($installOk -and -not $enrolled) {
            Write-Host "  likely a failed enrol step: re-run msiexec with corrected SERVER=/TOKEN= (the doc's names SERVER_URL=/ENROLLMENT_TOKEN= are wrong for this package)"
        }
    }
}

$elapsed = (Get-Date) - $started
$reportPath = Join-Path $env:TEMP "deploy-endpoints-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
if (-not $DryRun) {
    $results | Export-Csv -Path $reportPath -NoTypeInformation
}
$passed = @($results | Where-Object { $_.pass }).Count
Write-Host ""
Write-Host ("summary: {0}/{1} passed in {2:N0}s" -f $passed, $hosts.Count, $elapsed.TotalSeconds)
if (-not $DryRun) {
    Write-Host "report: $reportPath"
    if ($passed -lt $hosts.Count) {
        Write-Warning "$($hosts.Count - $passed) machine(s) did not pass; re-run this script for just those hosts"
        exit 1
    }
}
