# Registers the scheduled task that runs dssonectl acquire auto daily on Windows.
param(
    [string]$BinaryPath = "C:\Program Files\Dataspace\dssonectl.exe",
    [string]$ConfigPath = "C:\ProgramData\Dataspace\acquire.json",
    [string]$DropDir = "C:\ProgramData\Dataspace\patch-inbox",
    [string]$TaskName = "DssOnePatchAcquireAuto"
)

$ErrorActionPreference = "Stop"
$args = "acquire auto -config `"$ConfigPath`" -drop-dir `"$DropDir`""
$action = New-ScheduledTaskAction -Execute $BinaryPath -Argument $args
$trigger = New-ScheduledTaskTrigger -Daily -At "01:30"
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
