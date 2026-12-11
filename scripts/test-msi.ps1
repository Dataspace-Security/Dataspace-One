# Install, check and remove the agent MSI on a real Windows machine.
#
#   powershell -ExecutionPolicy Bypass -File scripts\test-msi.ps1 `
#       -Msi dist\msi\DataspaceOneAgent.msi -FakeIdentity dist\fake-identity
#
# Run by .github/workflows/install-matrix.yml on GitHub's windows-latest image,
# which is a throwaway VM with administrator rights. Do not run it on a machine
# you care about: it installs and removes a system service.
#
# There is no control plane here, so it checks two things:
#
#   1. A real enrolment attempt that fails (the TOKEN is bogus and SERVER
#      refuses connections): msiexec must fail with 1603, roll back so nothing
#      is left installed, and keep the TOKEN and PROXY values out of its
#      verbose log (MsiHiddenProperties).
#
#   2. A stand-in for an enrolled machine: an identity written where enrolment
#      writes one (a self-signed certificate and a random bundle key, from
#      -FakeIdentity). `install` then reuses it instead of enrolling, so the
#      MSI's deferred custom action, the agent's service registration through
#      the service control manager, and the uninstall all run for real. The
#      agent cannot reach a server, which is fine for this.
#
# What it cannot show: enrolment succeeding, or anything with a real console.
#
# Verification status: written without a Windows machine and not yet run. The
# first run of the install-matrix workflow is its first run.
param(
    [Parameter(Mandatory)][string]$Msi,
    [Parameter(Mandatory)][string]$FakeIdentity
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Msi        = (Resolve-Path $Msi).Path
$InstallDir = Join-Path $env:ProgramFiles 'Dataspace One'
$AgentExe   = Join-Path $InstallDir 'dssone-agent.exe'
$DataDir    = Join-Path $env:ProgramData 'DSSONE'
$Service    = 'DSSOneAgent'
$BogusToken = 'dsdlp_ent_msitest_DO_NOT_LEAK_0123456789'
$BogusProxy = 'http://msitest-user:DO_NOT_LEAK_proxy_pw@127.0.0.1:3128'
$Logs       = Join-Path $env:RUNNER_TEMP 'msi-logs'
if (-not $env:RUNNER_TEMP) { $Logs = Join-Path $env:TEMP 'msi-logs' }
New-Item -ItemType Directory -Force -Path $Logs | Out-Null

function Fail($msg) { Write-Host "FAIL: $msg"; exit 1 }
function Pass($msg) { Write-Host "ok   $msg" }

function Invoke-Msiexec([string[]]$Arguments, [string]$Log) {
    $all = $Arguments + @('/qn', '/norestart', '/l*v', $Log)
    $p = Start-Process -FilePath msiexec.exe -ArgumentList $all -Wait -PassThru
    return $p.ExitCode
}

function Get-UninstallEntry {
    $roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    Get-ItemProperty $roots -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'DSS One Agent' }
}

# --- 1. Enrolment fails: 1603, rolled back, secrets kept out of the log ------
$log1 = Join-Path $Logs 'install-bogus.log'
$code = Invoke-Msiexec @('/i', "`"$Msi`"", "TOKEN=$BogusToken", 'SERVER=https://127.0.0.1:9', "PROXY=$BogusProxy") $log1
if ($code -ne 1603) { Fail "install with a token the server cannot accept exited $code, want 1603 (fatal error, rolled back)" }
if (Test-Path $AgentExe) { Fail "rollback left $AgentExe behind" }
if (Get-Service $Service -ErrorAction SilentlyContinue) { Fail "rollback left the $Service service behind" }
if (Get-UninstallEntry) { Fail 'rollback left the package registered' }
$text = Get-Content -Raw $log1
if ($text -notmatch 'RunAgentInstall') { Fail 'the log does not show RunAgentInstall running' }
if ($text.Contains($BogusToken)) { Fail "the TOKEN value is in the verbose installer log ($log1)" }
if ($text.Contains('DO_NOT_LEAK_proxy_pw')) { Fail "the PROXY password is in the verbose installer log ($log1)" }
Pass 'a failing enrolment fails the install with 1603, rolls back, and keeps TOKEN and PROXY out of the log'

# --- 2. A stand-in enrolled machine: install, service, uninstall ------------
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
Copy-Item (Join-Path $FakeIdentity 'identity.json') $DataDir -Force
Copy-Item (Join-Path $FakeIdentity 'config.json') $DataDir -Force
# The record a real install leaves: the agent writes its device id under
# HKLM\SOFTWARE\DSSONE, which is how the MSI's launch condition (AGENT_IDENTITY)
# knows the machine is enrolled and needs no TOKEN. Without it the stand-in
# looks unenrolled and the install stops at LaunchConditions with 1603.
$deviceId = (Get-Content -Raw (Join-Path $FakeIdentity 'identity.json') | ConvertFrom-Json).device_id
New-Item -Path 'HKLM:\SOFTWARE\DSSONE' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\DSSONE' -Name 'DeviceID' -Value $deviceId

$log2 = Join-Path $Logs 'install-enrolled.log'
$code = Invoke-Msiexec @('/i', "`"$Msi`"") $log2
if ($code -ne 0) { Fail "install on an enrolled machine exited $code (see $log2)" }
if (-not (Test-Path $AgentExe)) { Fail "$AgentExe is missing after install" }
if (-not (Test-Path (Join-Path $InstallDir 'dssone-browser-host.exe'))) { Fail 'dssone-browser-host.exe is missing after install' }
$svc = Get-CimInstance Win32_Service -Filter "Name='$Service'"
if (-not $svc) { Fail "the $Service service was not registered" }
if ($svc.StartMode -ne 'Auto') { Fail "the service start mode is $($svc.StartMode), want Auto" }
if ($svc.StartName -ne 'LocalSystem') { Fail "the service runs as $($svc.StartName), want LocalSystem" }
if ($svc.PathName -notlike "*$AgentExe*") { Fail "the service runs $($svc.PathName), not $AgentExe" }
Write-Host "     service state: $($svc.State); command line: $($svc.PathName)"
Pass 'installs, registers the service (automatic, LocalSystem) against the installed binary'

$entry = Get-UninstallEntry
if (-not $entry) { Fail 'no Uninstall entry named "DSS One Agent"' }
Write-Host "     detection: Uninstall key $($entry.PSChildName), DisplayVersion $($entry.DisplayVersion)"
Write-Host "     detection: service key HKLM:\SYSTEM\CurrentControlSet\Services\$Service exists: $(Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$Service")"
$status = & $AgentExe status
Write-Host ($status -join "`n")
if (-not ($status -match '^device_id:')) { Fail 'dssone-agent status does not report the identity' }
Pass 'the detection rules in docs/deploy/intune.md hold (Uninstall entry, service key, status)'

$log3 = Join-Path $Logs 'uninstall.log'
$code = Invoke-Msiexec @('/x', "`"$Msi`"") $log3
if ($code -ne 0) { Fail "uninstall exited $code (see $log3)" }
if (Test-Path $AgentExe) { Fail "uninstall left $AgentExe behind" }
if (Get-Service $Service -ErrorAction SilentlyContinue) { Fail 'uninstall left the service registered' }
if (Get-UninstallEntry) { Fail 'uninstall left the package registered' }
if (-not (Test-Path (Join-Path $DataDir 'identity.json'))) { Fail 'uninstall deleted the enrolled identity; it must keep it' }
Pass 'uninstalls: service and files removed, identity kept'

Write-Host 'PASS MSI install, service registration and uninstall on Windows'
