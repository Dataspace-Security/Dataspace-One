package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// Native-source installs (manifest.KindNative).
//
// An approved native package names a source (apt, dnf, yum, zypper, snap,
// flatpak, Windows Update, fwupd), a name and a pinned version, all inside
// the signed ticket. The endpoint has nothing to download from this
// deployment: the OS's own tool fetches from the vendor's source and checks
// that source's own signatures. The agent's part is to run the tool
// non-interactively with the version pinned, and then -- Rule 1 -- to read
// the installed version back and call it installed only when it is the
// pinned one. The tool's exit code is never the proof.
//
// Every value reaching a command line was validated twice (the server when
// the package was created, and here again from the signed ticket), is passed
// as its own argv entry, and never goes through a shell; on Windows the
// update id reaches PowerShell through an environment variable, not the
// script text.

// nativeRunner runs one OS tool. code is the exit status (0 when err is nil
// or the tool did not start). Tests replace it with a fake.
type nativeRunner interface {
	Run(ctx context.Context, env []string, name string, args ...string) (out []byte, code int, err error)
	LookPath(name string) error
}

// nativeEnv is what a native install needs from the host.
type nativeEnv struct {
	run nativeRunner
	// power reads the power source for the firmware gate.
	power func(ctx context.Context) (PowerStatus, error)
	// powershell runs a script with extra environment (Windows only; nil
	// elsewhere, where a Windows Update package is not applicable).
	powershell func(ctx context.Context, script string, env ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) LookPath(name string) error { _, err := exec.LookPath(name); return err }

func (execRunner) Run(ctx context.Context, env []string, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed tool names; every argument is validated (manifest.ValidateNative) and passed without a shell
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.Bytes(), ee.ExitCode(), err
	}
	return out.Bytes(), 0, err
}

func defaultNativeEnv() nativeEnv {
	return nativeEnv{run: execRunner{}, power: readPower, powershell: nativePowerShell}
}

// nativeTimeout bounds one native install. A firmware flash or a large
// cumulative update is slow; a hung tool must still end.
const nativeTimeout = 2 * time.Hour

// nativeTools maps each source to the program that proves it is installed.
var nativeTools = []struct{ source, tool string }{
	{manifest.NativeApt, "apt-get"},
	{manifest.NativeDnf, "dnf"},
	{manifest.NativeYum, "yum"},
	{manifest.NativeZypper, "zypper"},
	{manifest.NativeSnap, "snap"},
	{manifest.NativeFlatpak, "flatpak"},
	{manifest.NativeFwupd, "fwupdmgr"},
}

// NativeSources lists the native sources this device can install from, for
// the patch sync: the server marks a native package not applicable on a
// device that cannot (wrong distribution, tool absent, an older agent).
func NativeSources() []string { return nativeSourcesWith(execRunner{}, nativeWindowsUpdate) }

func nativeSourcesWith(r nativeRunner, windowsUpdate bool) []string {
	var out []string
	if windowsUpdate {
		out = append(out, manifest.NativeWindowsUpdate)
	}
	for _, t := range nativeTools {
		if r.LookPath(t.tool) == nil {
			out = append(out, t.source)
		}
	}
	return out
}

// installNative runs one approved native package.
func installNative(ctx context.Context, env nativeEnv, p manifest.Package) Result {
	// Defence in depth: the ticket verified, but the values reach a tool's
	// argument list, so the shape is checked again here.
	if err := manifest.ValidateNative(p); err != nil {
		return Result{State: "failed", ExitCode: -1, Detail: "native package refused: " + err.Error()}
	}
	n := *p.Native
	if n.Source == manifest.NativeWindowsUpdate {
		return installWindowsUpdate(ctx, env, p)
	}
	for _, t := range nativeTools {
		if t.source == n.Source && env.run.LookPath(t.tool) != nil {
			return Result{State: "not_applicable", ExitCode: -1, Detail: t.tool + " is not on this device"}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, nativeTimeout)
	defer cancel()
	switch n.Source {
	case manifest.NativeApt, manifest.NativeDnf, manifest.NativeYum, manifest.NativeZypper:
		return installRepoPackage(ctx, env, n)
	case manifest.NativeSnap:
		return installSnap(ctx, env, n)
	case manifest.NativeFlatpak:
		return installFlatpak(ctx, env, n)
	case manifest.NativeFwupd:
		return installFwupd(ctx, env, n)
	}
	return Result{State: "not_applicable", ExitCode: -1, Detail: "unknown native source " + n.Source}
}

// tail keeps the end of a tool's output for the report.
func tail(out []byte) string {
	s := strings.TrimSpace(string(out))
	if len(s) > 400 {
		s = "..." + s[len(s)-400:]
	}
	return s
}

// --- repository upgrades (apt, dnf, yum, zypper) ---------------------------

// repoInstallArgs is the non-interactive, version-pinned install for one
// manager. Only an upgrade: a package not already installed is not added
// (apt --only-upgrade, dnf/yum upgrade; zypper refuses with "not installed"
// after the read below).
func repoInstallArgs(n manifest.Native) (name string, env []string, args []string) {
	switch n.Source {
	case manifest.NativeApt:
		return "apt-get", []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l"}, []string{
			"install", "-y", "-q", "--only-upgrade", "--no-install-recommends",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
			n.Name + "=" + n.Version}
	case manifest.NativeDnf, manifest.NativeYum:
		return n.Source, nil, []string{"-y", "-q", "upgrade", n.Name + "-" + n.Version}
	case manifest.NativeZypper:
		return "zypper", nil, []string{"--non-interactive", "--quiet", "update", "--no-recommends", n.Name + "=" + n.Version}
	}
	return "", nil, nil
}

// installedRepoVersion reads a package's installed version straight from
// the package database (dpkg or rpm), with the epoch when it has one.
func installedRepoVersion(ctx context.Context, env nativeEnv, n manifest.Native) (string, bool) {
	if n.Source == manifest.NativeApt {
		out, _, err := env.run.Run(ctx, nil, "dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}", n.Name)
		if err != nil {
			return "", false
		}
		st, v, ok := strings.Cut(strings.TrimSpace(string(out)), "\t")
		if !ok || !strings.HasPrefix(st, "ii") {
			return "", false
		}
		return strings.TrimSpace(v), true
	}
	out, _, err := env.run.Run(ctx, nil, "rpm", "-q", "--qf", "%{EPOCH}:%{VERSION}-%{RELEASE}\n", n.Name)
	if err != nil {
		return "", false
	}
	line := strings.TrimSpace(strings.Split(strings.TrimSpace(string(out)), "\n")[0])
	if line == "" || strings.Contains(line, "not installed") {
		return "", false
	}
	return strings.TrimPrefix(line, "(none):"), true
}

// sameRepoVersion compares an installed version with the pinned one. An
// epoch of 0 is the same as none, and a pin without an epoch matches any
// epoch only when the installed one is 0 (rpm and dpkg both treat a missing
// epoch as 0).
func sameRepoVersion(installed, pinned string) bool {
	norm := func(v string) string {
		v = strings.TrimSpace(v)
		if e, rest, ok := strings.Cut(v, ":"); ok && e == "0" {
			return rest
		}
		return v
	}
	return norm(installed) == norm(pinned)
}

func installRepoPackage(ctx context.Context, env nativeEnv, n manifest.Native) Result {
	before, ok := installedRepoVersion(ctx, env, n)
	if !ok {
		return Result{State: "not_applicable", ExitCode: -1, Detail: n.Name + " is not installed on this device; a repository upgrade does not add packages"}
	}
	if sameRepoVersion(before, n.Version) {
		return Result{State: "installed", Detail: "already at " + n.Version + " (read from the package database)"}
	}
	// Refresh the repository metadata so the pinned version is known. A
	// failure is not fatal: the cache may already hold it.
	switch n.Source {
	case manifest.NativeApt:
		_, _, _ = env.run.Run(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "update", "-q")
	case manifest.NativeZypper:
		_, _, _ = env.run.Run(ctx, nil, "zypper", "--non-interactive", "--quiet", "refresh")
	}
	name, extra, args := repoInstallArgs(n)
	out, code, err := env.run.Run(ctx, extra, name, args...)
	after, _ := installedRepoVersion(ctx, env, n)
	if sameRepoVersion(after, n.Version) {
		return Result{State: "installed", ExitCode: code, Detail: fmt.Sprintf("%s %s -> %s, read back from the package database", n.Name, before, after)}
	}
	if err != nil {
		return Result{State: "failed", ExitCode: code, Detail: fmt.Sprintf("%s did not install %s=%s: %s", name, n.Name, n.Version, tail(out))}
	}
	return Result{State: "failed", ExitCode: code, Detail: fmt.Sprintf("%s finished but %s is at %s, not the pinned %s", name, n.Name, after, n.Version)}
}

// --- snap and flatpak --------------------------------------------------------

// snapRevision reads the installed revision of one snap ("snap list NAME":
// a header, then "Name Version Rev Tracking Publisher Notes").
func snapRevision(ctx context.Context, env nativeEnv, name string) (string, bool) {
	out, _, err := env.run.Run(ctx, nil, "snap", "list", name)
	if err != nil {
		return "", false
	}
	for i, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if i > 0 && len(f) >= 3 && f[0] == name {
			return f[2], true
		}
	}
	return "", false
}

func installSnap(ctx context.Context, env nativeEnv, n manifest.Native) Result {
	before, ok := snapRevision(ctx, env, n.Name)
	if !ok {
		return Result{State: "not_applicable", ExitCode: -1, Detail: "snap " + n.Name + " is not installed on this device"}
	}
	if before == n.Version {
		return Result{State: "installed", Detail: "already at revision " + n.Version}
	}
	args := []string{"refresh", n.Name, "--revision=" + n.Version}
	if n.Channel != "" {
		args = append(args, "--channel="+n.Channel)
	}
	out, code, err := env.run.Run(ctx, nil, "snap", args...)
	after, _ := snapRevision(ctx, env, n.Name)
	if after == n.Version {
		return Result{State: "installed", ExitCode: code, Detail: fmt.Sprintf("snap %s revision %s -> %s, read back with snap list", n.Name, before, after)}
	}
	if err != nil {
		return Result{State: "failed", ExitCode: code, Detail: "snap refresh failed: " + tail(out)}
	}
	return Result{State: "failed", ExitCode: code, Detail: fmt.Sprintf("snap %s is at revision %s, not the pinned %s", n.Name, after, n.Version)}
}

// flatpakCommit reads the deployed commit of one installed app.
func flatpakCommit(ctx context.Context, env nativeEnv, app string) (string, bool) {
	out, _, err := env.run.Run(ctx, nil, "flatpak", "info", "--system", "--show-commit", app)
	if err != nil {
		return "", false
	}
	c := strings.TrimSpace(string(out))
	return c, c != ""
}

func installFlatpak(ctx context.Context, env nativeEnv, n manifest.Native) Result {
	before, ok := flatpakCommit(ctx, env, n.Name)
	if !ok {
		return Result{State: "not_applicable", ExitCode: -1, Detail: "flatpak " + n.Name + " is not installed system-wide on this device"}
	}
	if before == n.Version {
		return Result{State: "installed", Detail: "already at commit " + n.Version[:12]}
	}
	args := []string{"update", "--system", "-y", "--noninteractive", "--commit=" + n.Version, n.Name}
	out, code, err := env.run.Run(ctx, nil, "flatpak", args...)
	after, _ := flatpakCommit(ctx, env, n.Name)
	if after == n.Version {
		return Result{State: "installed", ExitCode: code, Detail: fmt.Sprintf("flatpak %s commit %.12s -> %.12s, read back with flatpak info", n.Name, before, after)}
	}
	if err != nil {
		return Result{State: "failed", ExitCode: code, Detail: "flatpak update failed: " + tail(out)}
	}
	return Result{State: "failed", ExitCode: code, Detail: fmt.Sprintf("flatpak %s is at commit %.12s, not the pinned %.12s", n.Name, after, n.Version)}
}

// --- fwupd firmware ----------------------------------------------------------

// fwupdDevice is the part of `fwupdmgr get-devices --json` the agent reads.
type fwupdDevice struct {
	DeviceID string   `json:"DeviceId"`
	Name     string   `json:"Name"`
	Vendor   string   `json:"Vendor"`
	Version  string   `json:"Version"`
	Flags    []string `json:"Flags"`
	Plugin   string   `json:"Plugin"`
	// UpdateState: fwupd's state of the last update on this device
	// ("success", "failed", "needs-reboot", "pending").
	UpdateState string `json:"UpdateState"`
}

func (d fwupdDevice) has(flag string) bool {
	for _, f := range d.Flags {
		if f == flag {
			return true
		}
	}
	return false
}

// parseFwupdDevices reads get-devices --json ({"Devices":[...]}).
func parseFwupdDevices(out []byte) []fwupdDevice {
	var doc struct {
		Devices []fwupdDevice `json:"Devices"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return nil
	}
	return doc.Devices
}

func fwupdDeviceByID(ctx context.Context, env nativeEnv, id string) (fwupdDevice, bool) {
	out, _, err := env.run.Run(ctx, nil, "fwupdmgr", "get-devices", "--json", "--no-unreported-check", "--no-metadata-check")
	if err != nil && len(out) == 0 {
		return fwupdDevice{}, false
	}
	for _, d := range parseFwupdDevices(out) {
		if d.DeviceID == id {
			return d, true
		}
	}
	return fwupdDevice{}, false
}

// fwupdMinBattery is the charge below which a battery machine on AC still
// does not flash (a flash that loses power can brick the device).
const fwupdMinBattery = 30

// firmwarePowerGate: "" to go ahead, otherwise why to wait. Unlike the
// ordinary install gate, firmware needs AC power on a machine with a
// battery, and an unreadable power state holds the flash back.
func firmwarePowerGate(ctx context.Context, power func(context.Context) (PowerStatus, error)) string {
	if power == nil {
		return ""
	}
	p, err := power(ctx)
	if err != nil {
		return "power state unknown; firmware is only written when the agent can see the machine is safely powered"
	}
	if !p.HasBattery {
		return ""
	}
	if !p.OnAC {
		return "on battery: firmware is only written on AC power; will retry"
	}
	if p.Percent >= 0 && p.Percent < fwupdMinBattery {
		return fmt.Sprintf("battery at %d%%: firmware is only written at %d%% or more, even on AC; will retry", p.Percent, fwupdMinBattery)
	}
	return ""
}

func installFwupd(ctx context.Context, env nativeEnv, n manifest.Native) Result {
	dev, ok := fwupdDeviceByID(ctx, env, n.Name)
	if !ok {
		return Result{State: "not_applicable", ExitCode: -1, Detail: "fwupd does not report device " + n.Name + " on this machine"}
	}
	if dev.Version == n.Version {
		return Result{State: "installed", Detail: "device already at firmware " + n.Version}
	}
	if !dev.has("updatable") {
		return Result{State: "not_applicable", ExitCode: -1, Detail: "fwupd says " + dev.Name + " is not updatable on this machine"}
	}
	// The same rule as Windows firmware: flash only when a failed write has
	// a way back, declared by the vendor in the signed package or by the
	// device itself (a second image it falls back to).
	if !n.VendorRecovery && !dev.has("dual-image") {
		return Result{State: "not_applicable", ExitCode: -1, Detail: "unsupported on this device: " + dev.Name + " declares no recovery (not dual-image) and the package does not declare vendor recovery"}
	}
	if why := firmwarePowerGate(ctx, env.power); why != "" {
		return Result{State: "deferred", ExitCode: -1, Detail: why}
	}
	out, code, err := env.run.Run(ctx, nil, "fwupdmgr", "install", n.Name, n.Version,
		"--assume-yes", "--no-reboot-check", "--no-unreported-check", "--no-history")
	after, ok := fwupdDeviceByID(ctx, env, n.Name)
	switch {
	case ok && after.Version == n.Version:
		return Result{State: "installed", ExitCode: code, Detail: fmt.Sprintf("%s firmware %s -> %s, read back from fwupd", dev.Name, dev.Version, after.Version)}
	case ok && (after.UpdateState == "needs-reboot" || after.has("needs-reboot") || after.has("needs-shutdown")):
		// Written at the next restart (a UEFI capsule): verification reads
		// the version after it.
		return Result{State: "pending_reboot", ExitCode: code, Detail: "firmware staged by fwupd; it is written at the next restart"}
	case err != nil:
		return Result{State: "failed", ExitCode: code, Detail: "fwupdmgr install failed: " + tail(out)}
	}
	return Result{State: "failed", ExitCode: code, Detail: fmt.Sprintf("fwupd reports %s at %s, not %s", dev.Name, after.Version, n.Version)}
}

// --- Windows Update (WSUS or Microsoft Update) -------------------------------

// wuInstallScript installs one update by its id through the Windows Update
// Agent, from whichever service the machine is configured for (its WSUS
// server, or Microsoft Update). The id arrives in DSS_WU_UPDATE_ID, never in
// the script text. A licence the update asks to accept is not accepted
// here: an administrator accepts it in WSUS (or Windows Update) first.
const wuInstallScript = `
$id = $env:DSS_WU_UPDATE_ID
if ($id -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { throw 'bad update id' }
$s = New-Object -ComObject Microsoft.Update.Session
$s.ClientApplicationID = 'DSS One'
$q = $s.CreateUpdateSearcher()
$r = $q.Search("UpdateID='$id'")
$o = [ordered]@{ found = $false; installed_before = $false; eula = $true; download = -1; result = -1; hresult = 0; reboot = $false; installed_after = $false; kbs = @() }
if ($r.Updates.Count -gt 0) {
  $u = $r.Updates.Item(0)
  $o.found = $true
  $o.installed_before = [bool]$u.IsInstalled
  $o.kbs = @($u.KBArticleIDs | ForEach-Object { 'KB' + [string]$_ })
  $o.eula = [bool]$u.EulaAccepted
  if (-not $u.IsInstalled -and $u.EulaAccepted) {
    $c = New-Object -ComObject Microsoft.Update.UpdateColl
    [void]$c.Add($u)
    $d = $s.CreateUpdateDownloader(); $d.Updates = $c
    $o.download = [int]$d.Download().ResultCode
    $i = $s.CreateUpdateInstaller(); $i.Updates = $c
    $res = $i.Install()
    $o.result = [int]$res.ResultCode
    $o.hresult = [int64]$res.HResult
    $o.reboot = [bool]$res.RebootRequired
  }
  $after = $q.Search("UpdateID='$id' and IsInstalled=1")
  $o.installed_after = $after.Updates.Count -gt 0
}
ConvertTo-Json -InputObject ([pscustomobject]$o) -Compress -Depth 3
`

// wuInstallOutcome is wuInstallScript's answer.
type wuInstallOutcome struct {
	Found           bool     `json:"found"`
	InstalledBefore bool     `json:"installed_before"`
	Eula            bool     `json:"eula"`
	Download        int      `json:"download"`
	Result          int      `json:"result"`
	HResult         int64    `json:"hresult"`
	Reboot          bool     `json:"reboot"`
	InstalledAfter  bool     `json:"installed_after"`
	KBs             []string `json:"kbs"`
}

// wuResult maps the outcome onto a Result. Windows Update's OperationResultCode:
// 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted. Installed is
// claimed only when the agent's own fresh search finds the update installed,
// or Windows says it needs a restart to finish.
func wuResult(o wuInstallOutcome, kb string) Result {
	if !o.Found {
		return Result{State: "not_applicable", ExitCode: -1, Detail: "this device's Windows Update service (WSUS or Microsoft Update) does not offer update " + kb}
	}
	if len(o.KBs) > 0 && !containsFold(o.KBs, kb) {
		return Result{State: "failed", ExitCode: -1, Detail: fmt.Sprintf("the update id is %s on this device, not %s; nothing was installed", strings.Join(o.KBs, ", "), kb)}
	}
	if o.InstalledBefore {
		return Result{State: "installed", Detail: kb + " was already installed (Windows Update Agent)"}
	}
	if !o.Eula {
		return Result{State: "failed", ExitCode: -1, Detail: kb + " asks for its licence terms to be accepted; accept them in WSUS or Windows Update first. The agent does not accept terms."}
	}
	code := int(o.HResult)
	switch {
	case o.Result == 2 || o.Result == 3:
		if o.Reboot {
			return Result{State: "pending_reboot", ExitCode: code, Detail: kb + " installed through the Windows Update Agent; it completes after a restart"}
		}
		if o.InstalledAfter {
			return Result{State: "installed", ExitCode: code, Detail: kb + " installed through the Windows Update Agent and found installed on a fresh search"}
		}
		return Result{State: "failed", ExitCode: code, Detail: kb + ": Windows Update reported success but a fresh search does not find it installed"}
	case o.Download >= 4:
		return Result{State: "failed", ExitCode: code, Detail: fmt.Sprintf("%s: Windows Update could not download it (result %d)", kb, o.Download)}
	}
	return Result{State: "failed", ExitCode: code, Detail: fmt.Sprintf("%s: Windows Update install result %d (0x%08X)", kb, o.Result, uint32(o.HResult))}
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), s) {
			return true
		}
	}
	return false
}

func installWindowsUpdate(ctx context.Context, env nativeEnv, p manifest.Package) Result {
	if env.powershell == nil {
		return Result{State: "not_applicable", ExitCode: -1, Detail: "Windows Update installs run on Windows only"}
	}
	ctx, cancel := context.WithTimeout(ctx, nativeTimeout)
	defer cancel()
	out, err := env.powershell(ctx, wuInstallScript, "DSS_WU_UPDATE_ID="+p.Native.Name)
	var o wuInstallOutcome
	if jerr := json.Unmarshal(bytes.TrimSpace(out), &o); jerr != nil {
		detail := "the Windows Update Agent did not answer"
		if err != nil {
			detail += ": " + err.Error()
		}
		return Result{State: "failed", ExitCode: -1, Detail: detail}
	}
	return wuResult(o, strings.ToUpper(p.KB))
}

// nativePresent: inventory shows native package p at its pinned version
// (the agent's read-back after an interrupted install, as the server's).
func nativePresent(p manifest.Package, it patchtypes.InventoryItem) bool {
	n := p.Native
	if n == nil {
		return false
	}
	switch {
	case manifest.IsRepoManager(n.Source):
		return it.Kind == "pkg" && it.ID == n.Name && sameRepoVersion(it.Version, n.Version)
	case n.Source == manifest.NativeSnap:
		return it.Kind == "snap" && it.ID == n.Name && it.Ref == n.Version
	case n.Source == manifest.NativeFlatpak:
		return it.Kind == "flatpak" && it.ID == n.Name && it.Ref != "" && strings.HasPrefix(n.Version, it.Ref)
	case n.Source == manifest.NativeWindowsUpdate:
		return it.Kind == "kb" && p.KB != "" && strings.EqualFold(it.ID, p.KB)
	case n.Source == manifest.NativeFwupd:
		return it.Kind == "firmware" && it.ID == fwupdItemID(n.Name) && it.Version == n.Version
	}
	return false
}

// fwupdItemID is the firmware inventory id of an fwupd device.
func fwupdItemID(deviceID string) string { return "fwupd:" + deviceID }
