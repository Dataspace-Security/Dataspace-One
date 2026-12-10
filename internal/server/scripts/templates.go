package scripts

import (
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// extensionID is the DSS ONE browser extension's fixed ID
// (internal/agent/browserinstall.ExtensionID; the test holds them equal).
const extensionID = "kjmlincpmmlchhfolkpeodjfbdbfedah"

// Template is a starter script a tenant can add to its library and edit. The
// starters are read-only and change tier only: anything high-tier is the
// tenant's own to write, and to answer for. Each says what it does and what
// its exit code means, and does nothing more than that.
type Template struct {
	Key            string `json:"key"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Kind           string `json:"kind"`
	Shell          string `json:"shell"`
	Tier           string `json:"tier"`
	Body           string `json:"body"`
	FixBody        string `json:"fix_body,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	// Platforms is who it is written for, for the console.
	Platforms string `json:"platforms"`
}

// Templates returns the starter templates, in the order the console lists
// them.
func Templates() []Template {
	out := make([]Template, len(templates))
	copy(out, templates)
	return out
}

// TemplateByKey finds one starter.
func TemplateByKey(key string) (Template, bool) {
	for _, t := range templates {
		if t.Key == key {
			return t, true
		}
	}
	return Template{}, false
}

var templates = []Template{
	{
		Key:  "disk-space-windows",
		Name: "Disk space check",
		Description: "Size, free space and percent free for each fixed disk. Marks a disk under 10% free. " +
			"Exits 0; read the output.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellPowerShell, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 60, Platforms: "Windows",
		Body: `# Size, free space and percent free for each fixed disk.
$ErrorActionPreference = 'Stop'
$disks = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3'
foreach ($d in $disks) {
    $sizeGB = [math]::Round($d.Size / 1GB, 1)
    $freeGB = [math]::Round($d.FreeSpace / 1GB, 1)
    $pct = if ($d.Size -gt 0) { [math]::Round(100 * $d.FreeSpace / $d.Size, 1) } else { 0 }
    $flag = if ($pct -lt 10) { '  LOW' } else { '' }
    Write-Output ('{0} {1} GB free of {2} GB ({3}% free){4}' -f $d.DeviceID, $freeGB, $sizeGB, $pct, $flag)
}
exit 0
`,
	},
	{
		Key:  "disk-space-unix",
		Name: "Disk space check (macOS and Linux)",
		Description: "Size, used and available space for each local file system, as df reports it. " +
			"Exits 0; read the output.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellBash, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 60, Platforms: "macOS, Linux",
		Body: `# Size, used and available space for each local file system.
# GNU df can leave out memory-backed file systems; the macOS df cannot.
df -hP -x tmpfs -x devtmpfs 2>/dev/null || df -hP
`,
	},
	{
		Key:  "bitlocker-status",
		Name: "BitLocker status",
		Description: "Encryption and protection status of each fixed drive. Exits 0 when every fixed " +
			"drive is protected and 1 when one is not, so it also works as the detect half of a pair.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellPowerShell, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 120, Platforms: "Windows",
		Body: `# Encryption and protection status of each fixed drive.
# Exit 0: every fixed drive is protected. Exit 1: at least one is not.
if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
    $vols = @(Get-BitLockerVolume | Where-Object { $_.VolumeType -ne 'Removable' })
    $unprotected = 0
    foreach ($v in $vols) {
        Write-Output ('{0} {1}, protection {2}, {3}% encrypted' -f $v.MountPoint, $v.VolumeStatus, $v.ProtectionStatus, $v.EncryptionPercentage)
        if ("$($v.ProtectionStatus)" -ne 'On') { $unprotected++ }
    }
    if ($unprotected -gt 0) { exit 1 }
    exit 0
}
# Editions without the BitLocker module: the status as manage-bde reports it.
manage-bde -status
exit $LASTEXITCODE
`,
	},
	{
		Key:  "pending-reboot-windows",
		Name: "Pending restart",
		Description: "Whether Windows is waiting for a restart, and why (servicing, Windows Update, " +
			"file renames). Exits 1 when a restart is pending and 0 when not. It does not restart anything.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellPowerShell, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 60, Platforms: "Windows",
		Body: `# Whether Windows is waiting for a restart, and why.
# Exit 1: a restart is pending. Exit 0: none is.
$reasons = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
    $reasons += 'component servicing'
}
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
    $reasons += 'Windows Update'
}
$sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
if ($sm -and $sm.PendingFileRenameOperations) { $reasons += 'pending file renames' }
if ($reasons.Count -gt 0) {
    Write-Output ('Restart pending: ' + ($reasons -join ', '))
    exit 1
}
Write-Output 'No restart pending'
exit 0
`,
	},
	{
		Key:  "pending-reboot-linux",
		Name: "Pending restart (Debian and Ubuntu)",
		Description: "Whether a Debian or Ubuntu machine is waiting for a restart after updates, and " +
			"which packages asked for it. Exits 1 when a restart is pending and 0 when not.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellBash, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 30, Platforms: "Debian, Ubuntu",
		Body: `# Whether the machine is waiting for a restart after updates.
# Exit 1: a restart is pending. Exit 0: none is.
if [ -f /var/run/reboot-required ]; then
  echo "Restart pending"
  if [ -f /var/run/reboot-required.pkgs ]; then sort -u /var/run/reboot-required.pkgs; fi
  exit 1
fi
echo "No restart pending"
exit 0
`,
	},
	{
		Key:  "chrome-extension",
		Name: "DSS ONE extension in Chrome",
		Description: "Whether the DSS ONE browser extension is force-installed by Chrome policy on this " +
			"device, and in how many Chrome profiles it is present. Exits 0 when the policy is in place " +
			"and 1 when it is not. It reads policy and extension folders only.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellPowerShell, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 60, Platforms: "Windows",
		Body: `# Whether the DSS ONE extension is force-installed by Chrome policy, and in
# how many Chrome profiles it is present. Policy and extension folders only.
# Exit 0: the policy is in place. Exit 1: it is not.
$id = '` + extensionID + `'
$policy = $false
$values = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist' -ErrorAction SilentlyContinue
if ($values) {
    foreach ($prop in $values.PSObject.Properties) {
        if ("$($prop.Value)" -like "$id*") { $policy = $true }
    }
}
$root = Join-Path $env:SystemDrive 'Users'
$profiles = @(Get-ChildItem -Path "$root\*\AppData\Local\Google\Chrome\User Data\*\Extensions" -Directory -ErrorAction SilentlyContinue |
    Where-Object { Test-Path (Join-Path $_.FullName $id) })
$state = if ($policy) { 'present' } else { 'missing' }
Write-Output ('Chrome force-installed policy: {0}' -f $state)
Write-Output ('Chrome profiles holding the extension: {0}' -f $profiles.Count)
if ($policy) { exit 0 }
exit 1
`,
	},
	{
		Key:  "print-spooler-restart",
		Name: "Restart the print spooler",
		Description: "Detect: compliant (exit 0) when the Print Spooler service is running, needs fixing " +
			"(exit 1) when it is not. Fix: restarts the service and checks it came back.",
		Kind: store.ScriptKindDetectFix, Shell: protocol.ShellPowerShell, Tier: protocol.ScriptTierChange,
		TimeoutSeconds: 120, Platforms: "Windows",
		Body: `# Detect. Exit 0: the Print Spooler is running. Exit 1: it needs restarting.
# Exit 2: there is no Print Spooler service on this device, so nothing to fix.
$svc = Get-Service -Name Spooler -ErrorAction SilentlyContinue
if (-not $svc) { Write-Output 'No Print Spooler service on this device'; exit 2 }
Write-Output ('Print Spooler is {0}' -f $svc.Status)
if ("$($svc.Status)" -eq 'Running') { exit 0 }
exit 1
`,
		FixBody: `# Fix. Restart the Print Spooler and check that it is running again.
$ErrorActionPreference = 'Stop'
Restart-Service -Name Spooler -Force
Start-Sleep -Seconds 3
$svc = Get-Service -Name Spooler
Write-Output ('Print Spooler is {0}' -f $svc.Status)
if ("$($svc.Status)" -eq 'Running') { exit 0 }
exit 1
`,
	},

	// Infrastructure patching (internal/server/infrapatch) checks: the pre-
	// and post-check steps of a change run scripts like these. The patch
	// itself installs software, which is high tier and the tenant's own.
	{
		Key:  "postgres-precheck",
		Name: "PostgreSQL pre-check: backup, replication, disk",
		Description: "Before patching PostgreSQL: WAL archiving succeeded in the last 24 hours (the engine's own " +
			"pg_stat_archiver), no archiving failure since, replicas connected and less than 64 MB behind (on a " +
			"primary) or replay under 5 minutes behind (on a replica), and at least 15% free on the data directory. " +
			"Prints whether this server is the primary. Exits 0 when all hold, 1 otherwise.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellBash, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 120, Platforms: "Linux",
		Body: `# PostgreSQL pre-check. Read-only: catalogue queries and df.
# Exit 0: safe to patch. Exit 1: a check failed (see the output).
q() { runuser -u postgres -- psql -XAtq -c "$1"; }
fail=0
recovery=$(q "select pg_is_in_recovery()") || { echo "cannot query PostgreSQL"; exit 1; }
if [ "$recovery" = "t" ]; then
  echo "role: replica"
  lag=$(q "select coalesce(extract(epoch from now() - pg_last_xact_replay_timestamp())::int, 0)")
  echo "replay lag: ${lag}s"
  [ "$lag" -lt 300 ] || { echo "FAIL: replica more than 5 minutes behind"; fail=1; }
else
  echo "role: primary"
  q "select application_name || ' ' || state || ' ' || coalesce(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn), 0) from pg_stat_replication"
  behind=$(q "select count(*) from pg_stat_replication where state != 'streaming' or 67108864 < pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)")
  [ "$behind" = "0" ] || { echo "FAIL: $behind replica(s) not streaming or more than 64 MB behind"; fail=1; }
  ok=$(q "select coalesce(now() - interval '24 hours' < last_archived_time and (last_failed_time is null or last_failed_time < last_archived_time), false) from pg_stat_archiver")
  echo "WAL archived in the last 24h without a later failure: $ok"
  [ "$ok" = "t" ] || { echo "FAIL: no recent successful WAL archive; verify the backup first"; fail=1; }
fi
dir=$(q "show data_directory")
free=$(df -P "$dir" | awk 'NR==2 {print 100 - $5}')
echo "free on $dir: ${free}%"
[ "$free" -ge 15 ] || { echo "FAIL: less than 15% free"; fail=1; }
exit $fail
`,
	},
	{
		Key:  "nginx-config-test",
		Name: "Nginx configuration test and version",
		Description: "Runs nginx -t (the configuration test a patch must pass before nginx is restarted) and prints " +
			"the version and whether the service is active. Exits 0 when the configuration is valid and the service " +
			"is active, 1 otherwise.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellBash, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 60, Platforms: "Linux",
		Body: `# nginx configuration test, version and service state. Read-only.
nginx -v 2>&1
nginx -t 2>&1 || { echo "FAIL: configuration test"; exit 1; }
state=$(systemctl is-active nginx)
echo "service: $state"
[ "$state" = "active" ] || exit 1
exit 0
`,
	},
	{
		Key:  "microcode-revision",
		Name: "CPU microcode revision",
		Description: "The microcode revision the CPU has loaded now, the microcode package installed, and whether a " +
			"restart is pending (an OS-delivered microcode update loads at the next boot). Exits 0; read the output.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellBash, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 60, Platforms: "Linux",
		Body: `# Loaded microcode revision, package and pending restart. Read-only.
grep -m1 -E '^(vendor_id|model name)' /proc/cpuinfo
grep -m1 '^microcode' /proc/cpuinfo
if command -v dpkg-query >/dev/null; then
  dpkg-query -W -f='${Package} ${Version}\n' intel-microcode amd64-microcode 2>/dev/null
elif command -v rpm >/dev/null; then
  rpm -q microcode_ctl linux-firmware 2>/dev/null
fi
if [ -f /var/run/reboot-required ]; then echo "restart pending"; else echo "no restart pending flag"; fi
exit 0
`,
	},
	{
		Key:  "hyperv-cluster-state",
		Name: "Hyper-V cluster node state",
		Description: "Before draining a Hyper-V node: every node of the failover cluster is Up and no cluster group is " +
			"failed, so the node's roles have somewhere to go. Exits 0 when so, 1 otherwise.",
		Kind: store.ScriptKindSingle, Shell: protocol.ShellPowerShell, Tier: protocol.ScriptTierReadOnly,
		TimeoutSeconds: 120, Platforms: "Windows Server with Failover Clustering",
		Body: `# Hyper-V failover cluster state. Read-only.
$ErrorActionPreference = 'Stop'
$nodes = Get-ClusterNode
$nodes | ForEach-Object { Write-Output ('{0}: {1}' -f $_.Name, $_.State) }
$down = @($nodes | Where-Object { "$($_.State)" -ne 'Up' })
$failed = @(Get-ClusterGroup | Where-Object { "$($_.State)" -eq 'Failed' })
if ($down.Count -gt 0) { Write-Output ('FAIL: {0} node(s) not up' -f $down.Count); exit 1 }
if ($failed.Count -gt 0) { Write-Output ('FAIL: {0} cluster group(s) failed' -f $failed.Count); exit 1 }
exit 0
`,
	},
}
