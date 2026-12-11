package selfupdate

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// --- Command construction --------------------------------------------------

func lookIn(have ...string) LookPath {
	return func(name string) (string, error) {
		for _, h := range have {
			if h == name {
				return "/usr/bin/" + name, nil
			}
		}
		return "", errors.New("not found")
	}
}

func TestLinuxInstallerArgv(t *testing.T) {
	const deb = "/var/lib/dssone/update/dssone-agent_0.2.13-1_amd64.deb"
	const rpm = "/var/lib/dssone/update/dssone-agent-0.2.13-1.x86_64.rpm"
	for _, c := range []struct {
		name     string
		kind     string
		pkg      string
		rollback bool
		have     []string
		want     []string
	}{
		{"apt-get resolves dependencies", "deb", deb, false, []string{"apt-get", "dpkg"},
			[]string{"/usr/bin/apt-get", "install", "-y", "--allow-downgrades",
				"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
				"-o", "DPkg::Lock::Timeout=300", deb}},
		{"dpkg without apt-get", "deb", deb, false, []string{"dpkg"},
			[]string{"/usr/bin/dpkg", "--force-confdef", "--force-confold", "-i", deb}},
		{"dnf", "rpm", rpm, false, []string{"dnf", "yum", "rpm"},
			[]string{"/usr/bin/dnf", "-y", "--nogpgcheck", "install", rpm}},
		{"dnf rollback downgrades", "rpm", rpm, true, []string{"dnf", "rpm"},
			[]string{"/usr/bin/dnf", "-y", "--nogpgcheck", "downgrade", rpm}},
		{"yum", "rpm", rpm, false, []string{"yum", "rpm"},
			[]string{"/usr/bin/yum", "-y", "--nogpgcheck", "install", rpm}},
		{"zypper", "rpm", rpm, false, []string{"zypper", "rpm"},
			[]string{"/usr/bin/zypper", "--non-interactive", "install", "--oldpackage", "--allow-unsigned-rpm", rpm}},
		{"rpm alone", "rpm", rpm, true, []string{"rpm"},
			[]string{"/usr/bin/rpm", "-U", "--oldpackage", "--replacepkgs", rpm}},
	} {
		got, err := LinuxInstallerArgv(c.kind, c.pkg, c.rollback, lookIn(c.have...))
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, %v\nwant %q", c.name, got, err, c.want)
		}
	}
	if _, err := LinuxInstallerArgv("deb", deb, false, lookIn()); !errors.Is(err, ErrNoInstaller) {
		t.Errorf("no apt-get or dpkg: err = %v", err)
	}
	if _, err := LinuxInstallerArgv("rpm", rpm, false, lookIn("apt-get")); !errors.Is(err, ErrNoInstaller) {
		t.Errorf("no rpm tools: err = %v", err)
	}
	if _, err := LinuxInstallerArgv("msi", deb, false, lookIn("apt-get")); err == nil {
		t.Error("an MSI was given to a Linux installer")
	}
	if _, err := LinuxInstallerArgv("deb", "dssone.deb", false, lookIn("apt-get")); err == nil {
		t.Error("a relative path was accepted")
	}
}

func TestSystemdRunArgv(t *testing.T) {
	j := newJob("/var/lib/dssone", "deb", "/var/lib/dssone/update/p.deb", "0.2.13+x", false)
	got := SystemdRunArgv("/usr/bin/systemd-run", "/usr/bin/sh", j, []string{"/usr/bin/apt-get", "install", "-y", j.Package})
	want := []string{"/usr/bin/systemd-run",
		"--unit=dssone-agent-upgrade-0.2.13_x", "--collect", "--no-block", "--quiet",
		"--description=DSS One agent upgrade to 0.2.13+x",
		"--property=Type=oneshot", "--property=TimeoutStartSec=30min",
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		"--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--", "/usr/bin/sh", "-c", resultScript, "sh",
		"/var/lib/dssone/update/install.log", "/var/lib/dssone/update/install-result",
		"/usr/bin/apt-get", "install", "-y", "/var/lib/dssone/update/p.deb"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// The result script really records the installer's status, with nothing
// quoted into it.
func TestResultScriptRecordsTheExitStatus(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	log, res := filepath.Join(dir, "a log"), filepath.Join(dir, "result; rm -rf x")
	if err := exec.Command(sh, "-c", resultScript, "sh", log, res, sh, "-c", "echo out; echo err >&2; exit 7").Run(); err != nil {
		t.Fatal(err)
	}
	code, done, err := readResult(res)
	if err != nil || !done || code != 7 {
		t.Fatalf("result = %d, %v, %v", code, done, err)
	}
	if got := readFile(t, log); !strings.Contains(got, "out") || !strings.Contains(got, "err") {
		t.Errorf("log = %q", got)
	}
}

func TestWindowsInstallerCmdLine(t *testing.T) {
	j := Job{Kind: "msi", Package: `C:\ProgramData\DSSONE\update\DataspaceOneAgent-x64.msi`,
		Log: `C:\ProgramData\DSSONE\update\install.log`, Result: `C:\ProgramData\DSSONE\update\install-result`}
	got, err := WindowsInstallerCmdLine(`C:\Windows\`, j)
	if err != nil {
		t.Fatal(err)
	}
	want := `"C:\Windows\System32\cmd.exe" /d /v:on /s /c ""C:\Windows\System32\msiexec.exe" /i ` +
		`"C:\ProgramData\DSSONE\update\DataspaceOneAgent-x64.msi" /qn /norestart REBOOT=ReallySuppress ` +
		`/l*v "C:\ProgramData\DSSONE\update\install.log" & echo !ERRORLEVEL!>"C:\ProgramData\DSSONE\update\install-result""`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	for _, bad := range []string{`C:\a"b.msi`, `C:\a&calc.msi`, `C:\%x%.msi`, `C:\a!b.msi`} {
		j.Package = bad
		if _, err := WindowsInstallerCmdLine(`C:\Windows`, j); err == nil {
			t.Errorf("%q was put on a command line", bad)
		}
	}
}

func TestDarwinJobPlist(t *testing.T) {
	j := newJob("/Library/Application Support/DSSONE", "pkg",
		"/Library/Application Support/DSSONE/update/DataspaceOneAgent-0.2.13.pkg", "0.2.13", false)
	p := string(DarwinJobPlist(j))
	for _, want := range []string{
		"<string>dssone-agent-upgrade-0.2.13</string>",
		"<string>/usr/sbin/installer</string>", "<string>-pkg</string>",
		"<string>/Library/Application Support/DSSONE/update/DataspaceOneAgent-0.2.13.pkg</string>",
		"<string>-target</string>", "<string>/</string>",
		"<key>LaunchOnlyOnce</key>", "<key>KeepAlive</key>\n\t<false/>",
		`/bin/launchctl remove &quot;dssone-agent-upgrade-0.2.13&quot;`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("plist lacks %q:\n%s", want, p)
		}
	}
}

func TestPackedGUID(t *testing.T) {
	if got := PackedGUID("{" + msiUpgradeCode + "}"); got != "12B3C7D9A4E577C4C9E2B1F8A6D0E425" {
		t.Errorf("packed = %s", got)
	}
	if PackedGUID("not-a-guid") != "" || PackedGUID("9D7C3B21-5E4A-4C77-9C2E-1B8F6A0D4EZZ") != "" {
		t.Error("a malformed GUID was packed")
	}
}

func TestDetectPackage(t *testing.T) {
	info := t.TempDir()
	savedInfo, savedRPM, savedExe, savedReceipt := dpkgInfoDir, rpmDBDirs, pkgExe, pkgReceipt
	t.Cleanup(func() { dpkgInfoDir, rpmDBDirs, pkgExe, pkgReceipt = savedInfo, savedRPM, savedExe, savedReceipt })
	dpkgInfoDir = info
	rpmDBDirs = []string{filepath.Join(t.TempDir(), "rpm")}

	if got := DetectPackage("linux", "/usr/bin/dssone-agent"); got != "" {
		t.Errorf("/usr/bin without dpkg or rpm knowing it: %q", got)
	}
	writeFile(t, filepath.Join(info, "dssone-agent.list"), "/usr/bin/dssone-agent\n")
	if got := DetectPackage("linux", "/usr/bin/dssone-agent"); got != agentversion.PackageDeb {
		t.Errorf("dpkg lists it: %q", got)
	}
	os.Remove(filepath.Join(info, "dssone-agent.list"))
	if err := os.MkdirAll(rpmDBDirs[0], 0o755); err != nil {
		t.Fatal(err)
	}
	if got := DetectPackage("linux", "/usr/bin/dssone-agent"); got != agentversion.PackageRPM {
		t.Errorf("rpm database present: %q", got)
	}
	if got := DetectPackage("linux", "/usr/local/bin/dssone-agent"); got != "" {
		t.Errorf("/usr/local/bin is a hand install: %q", got)
	}

	pkgExe = "/usr/local/bin/dssone-agent"
	pkgReceipt = filepath.Join(t.TempDir(), "receipt.plist")
	if got := DetectPackage("darwin", pkgExe); got != "" {
		t.Errorf("no receipt: %q", got)
	}
	writeFile(t, pkgReceipt, "x")
	if got := DetectPackage("darwin", pkgExe); got != agentversion.PackagePkg {
		t.Errorf("receipt present: %q", got)
	}
	if got := DetectPackage("darwin", "/opt/dssone/dssone-agent"); got != "" {
		t.Errorf("elsewhere: %q", got)
	}
	if got := DetectPackage("windows", `C:\x\dssone-agent.exe`); got != "" {
		t.Errorf("windows off Windows: %q", got)
	}
}

// --- The updater with a package install ------------------------------------

const debFile = "dssone-agent_1.2.0-1_amd64.deb"

// publishPackage serves a release with the binary and the deb, both signed.
func (r *rig) publishPackage(version, pkgName string, pkgBody []byte) protocol.AgentUpdate {
	body := []byte("binary " + version)
	r.srv.files[version+"/"+file] = body
	r.srv.files[version+"/"+pkgName] = pkgBody
	return r.signer.offer(r.t, version, false, map[string]string{file: sum(body), pkgName: sum(pkgBody)})
}

// fakeInstaller records jobs and finishes each as told.
type fakeInstaller struct {
	jobs []Job
	// code is written as the result unless -1; log is the installer's output.
	code int
	log  string
	err  error
	seen string // the package's bytes when the installer was started
}

func (f *fakeInstaller) run(j Job) error {
	f.jobs = append(f.jobs, j)
	if b, err := os.ReadFile(j.Package); err == nil {
		f.seen = string(b)
	}
	if f.err != nil {
		return f.err
	}
	if f.log != "" {
		_ = os.WriteFile(j.Log, []byte(f.log), 0o600)
	}
	if f.code >= 0 {
		_ = os.WriteFile(j.Result, []byte(strconv.Itoa(f.code)+"\n"), 0o600)
	}
	return nil
}

func (r *rig) packageUpdater(running, kind string, inst *fakeInstaller) *Updater {
	return r.updater(running, func(o *Options) {
		o.Package = kind
		o.RunInstaller = inst.run
		o.PollEvery = time.Millisecond
		o.PackageWait = time.Second
		// /usr/bin is read-only under the unit; a package install never asks.
		o.ReadOnlyDir = func(string) bool { return true }
	})
}

func TestPackageInstallHandsTheVerifiedPackageToTheInstaller(t *testing.T) {
	r := newRig(t)
	offer := r.publishPackage("1.2.0", debFile, []byte("deb 1.2.0"))
	inst := &fakeInstaller{code: 0}
	u := r.packageUpdater("1.1.0", "deb", inst)
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if len(inst.jobs) != 1 {
		t.Fatalf("installer started %d times", len(inst.jobs))
	}
	j := inst.jobs[0]
	if j.Kind != "deb" || filepath.Base(j.Package) != debFile || j.Version != "1.2.0" || inst.seen != "deb 1.2.0" {
		t.Errorf("job = %+v, saw %q", j, inst.seen)
	}
	if !strings.HasPrefix(j.Package, Dir(r.data)) {
		t.Errorf("package downloaded outside the data dir: %s", j.Package)
	}
	if got := readFile(t, r.paths.Exe); got != "binary 1.1.0" {
		t.Errorf("the packaged binary was replaced by the agent: %q", got)
	}
	if _, err := os.Stat(r.paths.Staged()); !errors.Is(err, os.ErrNotExist) {
		t.Error("something was staged beside the packaged binary")
	}
	// The installer finished without restarting the agent: it restarts.
	if r.restarted != 1 {
		t.Errorf("restarted %d", r.restarted)
	}
	if s := u.Status(); s == nil || s.State != protocol.UpdateInstalling || s.Target != "1.2.0" {
		t.Errorf("status = %+v", s)
	}

	// The new version starts and confirms itself.
	if res, err := OnStart(r.data, r.paths.Exe, "1.2.0", false, r.now, quiet); err != nil || res != StartNormal {
		t.Fatalf("start: %v, %v", res, err)
	}
	if _, err := os.Stat(j.Package); !errors.Is(err, os.ErrNotExist) {
		t.Error("the downloaded package was left behind")
	}
	u = r.packageUpdater("1.2.0", "deb", inst)
	if s := u.Status(); s.State != protocol.UpdateConfirming {
		t.Errorf("status after start = %+v", s)
	}
	r.now = r.now.Add(ConfirmAfter)
	u.CheckedIn()
	if s := u.Status(); s.State != protocol.UpdateUpdated || s.Previous != "1.1.0" {
		t.Errorf("status after confirm = %+v", s)
	}
}

func TestPackageInstallRefusesBytesThatDoNotMatchTheSignedHash(t *testing.T) {
	r := newRig(t)
	offer := r.publishPackage("1.2.0", debFile, []byte("deb 1.2.0"))
	r.srv.files["1.2.0/"+debFile] = []byte("tampered")
	inst := &fakeInstaller{code: 0}
	u := r.packageUpdater("1.1.0", "deb", inst)
	if err := u.Handle(context.Background(), offer); err == nil {
		t.Fatal("a package that does not match the signed hash was accepted")
	}
	if len(inst.jobs) != 0 || r.restarted != 0 {
		t.Fatalf("installer started %d times, restarted %d", len(inst.jobs), r.restarted)
	}
	if s := u.Status(); s.State != protocol.UpdateFailed || !strings.Contains(s.Detail, "SHA-256") {
		t.Errorf("status = %+v", s)
	}
	if entries, _ := os.ReadDir(Dir(r.data)); len(entries) != 1 {
		t.Errorf("unverified bytes left in the data dir: %v", entries)
	}
}

func TestPackageInstallFailureIsReportedHeldAndUndone(t *testing.T) {
	r := newRig(t)
	offer := r.publishPackage("1.2.0", debFile, []byte("deb 1.2.0"))
	inst := &fakeInstaller{code: 100, log: "E: Could not get lock /var/lib/dpkg/lock-frontend"}
	u := r.packageUpdater("1.1.0", "deb", inst)
	if err := u.Handle(context.Background(), offer); err == nil {
		t.Fatal("a failed install was not an error")
	}
	s := u.Status()
	if s.State != protocol.UpdateFailed || !strings.Contains(s.Detail, "status 100") ||
		!strings.Contains(s.Detail, "Could not get lock") {
		t.Errorf("status = %+v", s)
	}
	if r.restarted != 0 {
		t.Error("restarted after a failed install")
	}
	st, _ := LoadState(r.data)
	if st.Phase != phaseNone || st.Package != "" {
		t.Errorf("state not undone: %+v", st)
	}

	// Not retried at once, even by a restarted agent.
	u = r.packageUpdater("1.1.0", "deb", inst)
	_ = u.Handle(context.Background(), offer)
	if len(inst.jobs) != 1 {
		t.Fatalf("retried at once: %d jobs", len(inst.jobs))
	}
	r.now = r.now.Add(retryAfterFailure)
	inst.code = 0
	u = r.packageUpdater("1.1.0", "deb", inst)
	if err := u.Handle(context.Background(), offer); err != nil || len(inst.jobs) != 2 {
		t.Fatalf("retry after the hold: %v, %d jobs", err, len(inst.jobs))
	}
}

func TestPackageInstallThatCannotStartIsReported(t *testing.T) {
	r := newRig(t)
	offer := r.publishPackage("1.2.0", debFile, []byte("deb 1.2.0"))
	inst := &fakeInstaller{err: errors.New("systemd-run is not on this machine")}
	u := r.packageUpdater("1.1.0", "deb", inst)
	if err := u.Handle(context.Background(), offer); err == nil {
		t.Fatal("no error")
	}
	if s := u.Status(); s.State != protocol.UpdateFailed || !strings.Contains(s.Detail, "systemd-run") {
		t.Errorf("status = %+v", s)
	}
	if st, _ := LoadState(r.data); st.Phase != phaseNone {
		t.Errorf("state = %+v", st)
	}
}

// The usual way an install ends: the package's scripts restart the agent
// while it waits. The next start says how it went.
func TestPackageInstallInterruptedByTheRestartIsJudgedOnTheNextStart(t *testing.T) {
	for _, c := range []struct {
		name    string
		running string
		result  string
		state   string
		detail  string
	}{
		{"the new version started", "1.2.0", "0", protocol.UpdateConfirming, "start 1 of"},
		{"the installer failed and the old one came back", "1.1.0", "1", protocol.UpdateFailed, "status 1"},
		{"no result at all", "1.1.0", "", protocol.UpdateFailed, "did not finish"},
	} {
		r := newRig(t)
		offer := r.publishPackage("1.2.0", debFile, []byte("deb 1.2.0"))
		inst := &fakeInstaller{code: -1}
		ctx, cancel := context.WithCancel(context.Background())
		u := r.updater("1.1.0", func(o *Options) {
			o.Package = "deb"
			o.PollEvery = time.Millisecond
			o.RunInstaller = func(j Job) error { cancel(); return inst.run(j) }
		})
		if err := u.Handle(ctx, offer); err != nil {
			t.Fatalf("%s: a stop mid-install is not an error: %v", c.name, err)
		}
		if s := u.Status(); s.State != protocol.UpdateInstalling {
			t.Errorf("%s: status before the restart = %+v", c.name, s)
		}
		if c.result != "" {
			writeFile(t, filepath.Join(Dir(r.data), "install-result"), c.result+"\n")
		}
		if _, err := OnStart(r.data, r.paths.Exe, c.running, false, r.now, quiet); err != nil {
			t.Fatal(err)
		}
		u = r.packageUpdater(c.running, "deb", inst)
		s := u.Status()
		if s.State != c.state || !strings.Contains(s.Detail, c.detail) {
			t.Errorf("%s: status = %+v", c.name, s)
		}
		if c.state == protocol.UpdateFailed {
			// Held: the restarted old agent does not try it again at once.
			_ = u.Handle(context.Background(), offer)
			if len(inst.jobs) != 1 {
				t.Errorf("%s: retried at once", c.name)
			}
		}
	}
}

// A package-installed version that crash-loops is reported; there is no
// earlier binary on disk to swap back.
func TestPackageInstallThatDoesNotStayUpIsReported(t *testing.T) {
	r := newRig(t)
	offer := r.publishPackage("1.2.0", debFile, []byte("deb 1.2.0"))
	u := r.packageUpdater("1.1.0", "deb", &fakeInstaller{code: 0})
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= MaxStarts; i++ {
		res, err := OnStart(r.data, r.paths.Exe, "1.2.0", false, r.now, quiet)
		if err != nil || res != StartNormal {
			t.Fatalf("start %d: %v, %v", i, res, err)
		}
	}
	st, _ := LoadState(r.data)
	if st.Status.State != protocol.UpdateFailed || !strings.Contains(st.Status.Detail, "roll the update back") ||
		!st.abandoned("1.2.0", sum([]byte("deb 1.2.0"))) {
		t.Errorf("state = %+v", st)
	}
}

func TestDebInstallWithNoPackageInTheReleaseIsUnavailable(t *testing.T) {
	r := newRig(t)
	offer := r.publish("1.2.0") // the binary only
	inst := &fakeInstaller{code: 0}
	u := r.packageUpdater("1.1.0", "deb", inst)
	if err := u.Handle(context.Background(), offer); err == nil {
		t.Fatal("no error")
	}
	if s := u.Status(); s.State != protocol.UpdateFailed || !strings.Contains(s.Detail, "no .deb") {
		t.Errorf("status = %+v", s)
	}
	if r.srv.calls != 0 || len(inst.jobs) != 0 || readFile(t, r.paths.Exe) != "binary 1.1.0" {
		t.Error("something was downloaded, installed or swapped")
	}
}

func TestRPMInstallPicksItsArchitecture(t *testing.T) {
	r := newRig(t)
	body := []byte("binary 1.2.0")
	r.srv.files["1.2.0/"+file] = body
	x86, arm := []byte("rpm x86_64"), []byte("rpm aarch64")
	r.srv.files["1.2.0/dssone-agent-1.2.0-1.x86_64.rpm"] = x86
	r.srv.files["1.2.0/dssone-agent-1.2.0-1.aarch64.rpm"] = arm
	offer := r.signer.offer(t, "1.2.0", false, map[string]string{file: sum(body),
		"dssone-agent-1.2.0-1.x86_64.rpm": sum(x86), "dssone-agent-1.2.0-1.aarch64.rpm": sum(arm),
		debFile: sum([]byte("deb"))})
	inst := &fakeInstaller{code: 0}
	u := r.updater("1.1.0", func(o *Options) {
		o.Package, o.GOARCH, o.RunInstaller, o.PollEvery = "rpm", "arm64", inst.run, time.Millisecond
	})
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if len(inst.jobs) != 1 || filepath.Base(inst.jobs[0].Package) != "dssone-agent-1.2.0-1.aarch64.rpm" ||
		inst.seen != "rpm aarch64" {
		t.Fatalf("jobs = %+v", inst.jobs)
	}
}

// An MSI install takes the MSI when the release has one, and swaps the
// binary when it does not (or for a rollback, which the MSI's MajorUpgrade
// would refuse as a downgrade).
func TestMSIInstallTakesTheMSIOrFallsBackToTheBinary(t *testing.T) {
	const msi = "DataspaceOneAgent-x64.msi"
	r := newRig(t)
	offer := r.publishPackage("1.2.0", msi, []byte("msi 1.2.0"))
	inst := &fakeInstaller{code: 3010}
	u := r.updater("1.1.0", func(o *Options) {
		o.Package, o.RunInstaller, o.PollEvery = "msi", inst.run, time.Millisecond
	})
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if len(inst.jobs) != 1 || filepath.Base(inst.jobs[0].Package) != msi {
		t.Fatalf("jobs = %+v", inst.jobs)
	}
	if readFile(t, r.paths.Exe) != "binary 1.1.0" {
		t.Error("the binary was swapped under the MSI")
	}

	r = newRig(t)
	offer = r.publish("1.2.0")
	inst = &fakeInstaller{code: 0}
	u = r.updater("1.1.0", func(o *Options) { o.Package, o.RunInstaller = "msi", inst.run })
	if err := u.Handle(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if len(inst.jobs) != 0 || readFile(t, r.paths.Exe) != "binary 1.2.0" {
		t.Error("a release without an MSI was not swapped in")
	}

	r = newRig(t)
	writeFile(t, r.paths.Exe, "binary 1.2.0")
	body := []byte("binary 1.1.0")
	r.srv.files["1.1.0/"+file] = body
	r.srv.files["1.1.0/"+msi] = []byte("msi 1.1.0")
	back := r.signer.offer(t, "1.1.0", true, map[string]string{file: sum(body), msi: sum([]byte("msi 1.1.0"))})
	inst = &fakeInstaller{code: 0}
	u = r.updater("1.2.0", func(o *Options) { o.Package, o.RunInstaller = "msi", inst.run })
	if err := u.Handle(context.Background(), back); err != nil {
		t.Fatal(err)
	}
	if len(inst.jobs) != 0 || readFile(t, r.paths.Exe) != "binary 1.1.0" {
		t.Error("an MSI rollback did not take the binary")
	}
}

func TestInstallerSucceeded(t *testing.T) {
	for _, c := range []struct {
		kind string
		code int
		want bool
	}{
		{"deb", 0, true}, {"deb", 100, false}, {"rpm", 1, false},
		{"msi", 0, true}, {"msi", 3010, true}, {"msi", 1641, true}, {"msi", 1603, false},
		{"deb", 3010, false}, {"pkg", 0, true},
	} {
		if got := installerSucceeded(c.kind, c.code); got != c.want {
			t.Errorf("%s %d: %v", c.kind, c.code, got)
		}
	}
}
