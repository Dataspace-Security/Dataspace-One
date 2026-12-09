package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// fakeRunner answers OS tools from a script: each command line (tool plus
// arguments, space-joined) maps to a queue of answers; the last answer
// repeats. Every call is recorded with its environment.
type fakeRunner struct {
	mu      sync.Mutex
	tools   map[string]bool
	answers map[string][]fakeAnswer
	calls   []string
	envs    [][]string
}

type fakeAnswer struct {
	out  string
	code int
}

func newFakeRunner(tools ...string) *fakeRunner {
	f := &fakeRunner{tools: map[string]bool{}, answers: map[string][]fakeAnswer{}}
	for _, t := range tools {
		f.tools[t] = true
	}
	return f
}

func (f *fakeRunner) on(cmd string, answers ...fakeAnswer) *fakeRunner {
	f.answers[cmd] = answers
	return f
}

func (f *fakeRunner) LookPath(name string) error {
	if f.tools[name] {
		return nil
	}
	return errors.New("not found")
}

func (f *fakeRunner) Run(_ context.Context, env []string, name string, args ...string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, line)
	f.envs = append(f.envs, env)
	q := f.answers[line]
	if len(q) == 0 {
		return nil, 127, errors.New("unexpected command: " + line)
	}
	a := q[0]
	if len(q) > 1 {
		f.answers[line] = q[1:]
	}
	if a.code != 0 {
		return []byte(a.out), a.code, errors.New("exit status")
	}
	return []byte(a.out), 0, nil
}

func (f *fakeRunner) ran(prefix string) (string, []string, bool) {
	for i, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return c, f.envs[i], true
		}
	}
	return "", nil, false
}

func acPower(context.Context) (PowerStatus, error) { return PowerStatus{}, nil }

func nativePackage(src, name, version string) manifest.Package {
	p := manifest.Package{PackageID: "native-1", Title: name, Kind: manifest.KindNative, Severity: "important",
		Applicability: manifest.Applicability{OS: manifest.NativeOS(src), Arch: "any"},
		Native:        &manifest.Native{Source: src, Name: name, Version: version}}
	if manifest.IsRepoManager(src) {
		p.PackageName = name
	}
	return p
}

const aptQuery = "dpkg-query -W -f=${db:Status-Abbrev}\t${Version} openssl"
const aptInstall = "apt-get install -y -q --only-upgrade --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold openssl=3.0.2-0ubuntu1.15"

func TestAptUpgradeIsPinnedNonInteractiveAndReadBack(t *testing.T) {
	r := newFakeRunner("apt-get").
		on(aptQuery, fakeAnswer{out: "ii \t3.0.2-0ubuntu1.14"}, fakeAnswer{out: "ii \t3.0.2-0ubuntu1.15"}).
		on("apt-get update -q", fakeAnswer{}).
		on(aptInstall, fakeAnswer{out: "Setting up openssl"})
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeApt, "openssl", "3.0.2-0ubuntu1.15"))
	if res.State != "installed" || !strings.Contains(res.Detail, "read back") {
		t.Fatalf("result = %+v", res)
	}
	_, env, ok := r.ran("apt-get install")
	if !ok || !containsFold(env, "DEBIAN_FRONTEND=noninteractive") {
		t.Fatalf("install not run non-interactively: calls %v env %v", r.calls, env)
	}
}

// Rule 1: apt exiting 0 is not the proof; the version read back is.
func TestRepoUpgradeThatDoesNotReachThePinIsAFailure(t *testing.T) {
	r := newFakeRunner("apt-get").
		on(aptQuery, fakeAnswer{out: "ii \t3.0.2-0ubuntu1.14"}).
		on("apt-get update -q", fakeAnswer{}).
		on(aptInstall, fakeAnswer{out: "openssl is already the newest version"})
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeApt, "openssl", "3.0.2-0ubuntu1.15"))
	if res.State != "failed" || !strings.Contains(res.Detail, "not the pinned") {
		t.Fatalf("result = %+v", res)
	}
}

func TestRepoUpgradeDoesNotAddAPackage(t *testing.T) {
	r := newFakeRunner("apt-get").on(aptQuery, fakeAnswer{out: "un \t", code: 1})
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeApt, "openssl", "3.0.2-0ubuntu1.15"))
	if res.State != "not_applicable" {
		t.Fatalf("result = %+v", res)
	}
	if _, _, ran := r.ran("apt-get install"); ran {
		t.Fatal("apt-get install ran for a package that is not installed")
	}
}

func TestDnfUpgradeWithEpoch(t *testing.T) {
	q := "rpm -q --qf %{EPOCH}:%{VERSION}-%{RELEASE}\n openssl"
	r := newFakeRunner("dnf").
		on(q, fakeAnswer{out: "1:3.0.7-25.el9\n"}, fakeAnswer{out: "1:3.0.7-27.el9\n"}).
		on("dnf -y -q upgrade openssl-1:3.0.7-27.el9", fakeAnswer{})
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeDnf, "openssl", "1:3.0.7-27.el9"))
	if res.State != "installed" {
		t.Fatalf("result = %+v calls %v", res, r.calls)
	}
	if !sameRepoVersion("(none):1.2-3", "1.2-3") && !sameRepoVersion("0:1.2-3", "1.2-3") {
		t.Fatal("epoch 0 should equal no epoch")
	}
	if sameRepoVersion("2:1.2-3", "1.2-3") {
		t.Fatal("a different epoch matched")
	}
}

func TestZypperUpgradeArgs(t *testing.T) {
	q := "rpm -q --qf %{EPOCH}:%{VERSION}-%{RELEASE}\n libopenssl3"
	r := newFakeRunner("zypper").
		on(q, fakeAnswer{out: "(none):3.1.4-150600.5.1\n"}, fakeAnswer{out: "(none):3.1.4-150600.5.3.1\n"}).
		on("zypper --non-interactive --quiet refresh", fakeAnswer{}).
		on("zypper --non-interactive --quiet update --no-recommends libopenssl3=3.1.4-150600.5.3.1", fakeAnswer{})
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeZypper, "libopenssl3", "3.1.4-150600.5.3.1"))
	if res.State != "installed" {
		t.Fatalf("result = %+v calls %v", res, r.calls)
	}
}

func TestSnapRefreshToPinnedRevision(t *testing.T) {
	list := "Name     Version  Rev   Tracking       Publisher  Notes\nfirefox  %s  %s  latest/stable  mozilla**  -\n"
	r := newFakeRunner("snap").
		on("snap list firefox",
			fakeAnswer{out: strings.Replace(strings.Replace(list, "%s", "128.0", 1), "%s", "4600", 1)},
			fakeAnswer{out: strings.Replace(strings.Replace(list, "%s", "129.0", 1), "%s", "4650", 1)}).
		on("snap refresh firefox --revision=4650 --channel=latest/stable", fakeAnswer{})
	p := nativePackage(manifest.NativeSnap, "firefox", "4650")
	p.Native.Channel = "latest/stable"
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, p)
	if res.State != "installed" || !strings.Contains(res.Detail, "4600 -> 4650") {
		t.Fatalf("result = %+v calls %v", res, r.calls)
	}
}

func TestFlatpakUpdateToPinnedCommit(t *testing.T) {
	commit := strings.Repeat("c0ffee", 10) + "abcd"
	r := newFakeRunner("flatpak").
		on("flatpak info --system --show-commit org.mozilla.firefox", fakeAnswer{out: strings.Repeat("1", 64) + "\n"}, fakeAnswer{out: commit + "\n"}).
		on("flatpak update --system -y --noninteractive --commit="+commit+" org.mozilla.firefox", fakeAnswer{})
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeFlatpak, "org.mozilla.firefox", commit))
	if res.State != "installed" {
		t.Fatalf("result = %+v calls %v", res, r.calls)
	}
}

func TestNativeToolMissingIsNotApplicable(t *testing.T) {
	res := installNative(context.Background(), nativeEnv{run: newFakeRunner(), power: acPower}, nativePackage(manifest.NativeSnap, "firefox", "4650"))
	if res.State != "not_applicable" {
		t.Fatalf("result = %+v", res)
	}
}

func TestNativeRefusesAMalformedPackage(t *testing.T) {
	r := newFakeRunner("apt-get")
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeApt, "openssl", "--allow-downgrades"))
	if res.State != "failed" || len(r.calls) != 0 {
		t.Fatalf("result = %+v calls %v", res, r.calls)
	}
}

// --- fwupd -------------------------------------------------------------------

const fwDev = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
const fwGet = "fwupdmgr get-devices --json --no-unreported-check --no-metadata-check"
const fwInstall = "fwupdmgr install " + fwDev + " 1.4.2 --assume-yes --no-reboot-check --no-unreported-check --no-history"

func fwDevices(version string, flags ...string) fakeAnswer {
	b, _ := json.Marshal(map[string]any{"Devices": []map[string]any{{
		"DeviceId": fwDev, "Name": "Thunderbolt Controller", "Version": version, "Flags": flags,
	}}})
	return fakeAnswer{out: string(b)}
}

func TestFwupdNeedsDeclaredRecovery(t *testing.T) {
	r := newFakeRunner("fwupdmgr").on(fwGet, fwDevices("1.4.1", "updatable"))
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeFwupd, fwDev, "1.4.2"))
	if res.State != "not_applicable" || !strings.Contains(res.Detail, "declares no recovery") {
		t.Fatalf("result = %+v", res)
	}
	if _, _, ran := r.ran("fwupdmgr install"); ran {
		t.Fatal("flashed a device with no recovery")
	}
}

func TestFwupdWaitsForACPowerAndCharge(t *testing.T) {
	for name, pw := range map[string]PowerStatus{
		"on battery":         {HasBattery: true, OnAC: false, Percent: 90},
		"low charge on AC":   {HasBattery: true, OnAC: true, Percent: 10},
		"unknown power read": {},
	} {
		r := newFakeRunner("fwupdmgr").on(fwGet, fwDevices("1.4.1", "updatable", "dual-image"))
		power := func(context.Context) (PowerStatus, error) { return pw, nil }
		if name == "unknown power read" {
			power = func(context.Context) (PowerStatus, error) { return PowerStatus{}, errors.New("no sysfs") }
		}
		res := installNative(context.Background(), nativeEnv{run: r, power: power}, nativePackage(manifest.NativeFwupd, fwDev, "1.4.2"))
		if res.State != "deferred" {
			t.Errorf("%s: result = %+v", name, res)
		}
		if _, _, ran := r.ran("fwupdmgr install"); ran {
			t.Errorf("%s: flashed", name)
		}
	}
}

func TestFwupdInstallsWithVendorRecoveryAndReadsBack(t *testing.T) {
	r := newFakeRunner("fwupdmgr").
		on(fwGet, fwDevices("1.4.1", "updatable"), fwDevices("1.4.2", "updatable")).
		on(fwInstall, fakeAnswer{})
	p := nativePackage(manifest.NativeFwupd, fwDev, "1.4.2")
	p.Native.VendorRecovery = true
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, p)
	if res.State != "installed" {
		t.Fatalf("result = %+v calls %v", res, r.calls)
	}
}

func TestFwupdCapsuleIsPendingReboot(t *testing.T) {
	r := newFakeRunner("fwupdmgr").
		on(fwGet, fwDevices("1.4.1", "updatable", "dual-image"), fwDevices("1.4.1", "updatable", "dual-image", "needs-reboot")).
		on(fwInstall, fakeAnswer{})
	res := installNative(context.Background(), nativeEnv{run: r, power: acPower}, nativePackage(manifest.NativeFwupd, fwDev, "1.4.2"))
	if res.State != "pending_reboot" {
		t.Fatalf("result = %+v", res)
	}
}

// --- Windows Update ------------------------------------------------------------

const wuID = "0b6f3e52-6c1f-4e8a-9d1b-3f2a5c7e9b10"

func wuPackage() manifest.Package {
	p := nativePackage(manifest.NativeWindowsUpdate, wuID, "")
	p.KB = "KB5043080"
	return p
}

func TestWindowsUpdateIDTravelsInTheEnvironment(t *testing.T) {
	var gotEnv []string
	var gotScript string
	ps := func(_ context.Context, script string, env ...string) ([]byte, error) {
		gotScript, gotEnv = script, env
		return []byte(`{"found":true,"installed_before":false,"eula":true,"download":2,"result":2,"hresult":0,"reboot":true,"installed_after":false,"kbs":["KB5043080"]}`), nil
	}
	res := installNative(context.Background(), nativeEnv{run: newFakeRunner(), powershell: ps}, wuPackage())
	if res.State != "pending_reboot" {
		t.Fatalf("result = %+v", res)
	}
	if len(gotEnv) != 1 || gotEnv[0] != "DSS_WU_UPDATE_ID="+wuID || strings.Contains(gotScript, wuID) {
		t.Fatalf("the update id must reach PowerShell only through the environment: env %v", gotEnv)
	}
}

func TestWindowsUpdateOutcomes(t *testing.T) {
	for name, c := range map[string]struct {
		o    wuInstallOutcome
		want string
	}{
		"not offered":          {wuInstallOutcome{}, "not_applicable"},
		"other kb":             {wuInstallOutcome{Found: true, KBs: []string{"KB1"}}, "failed"},
		"already":              {wuInstallOutcome{Found: true, InstalledBefore: true}, "installed"},
		"licence not accepted": {wuInstallOutcome{Found: true, Eula: false}, "failed"},
		"installed":            {wuInstallOutcome{Found: true, Eula: true, Result: 2, InstalledAfter: true}, "installed"},
		"success not found":    {wuInstallOutcome{Found: true, Eula: true, Result: 2}, "failed"},
		"install failed":       {wuInstallOutcome{Found: true, Eula: true, Result: 4, HResult: -2145124329}, "failed"},
	} {
		if got := wuResult(c.o, "KB5043080"); got.State != c.want {
			t.Errorf("%s: %+v, want %s", name, got, c.want)
		}
	}
	if res := installNative(context.Background(), nativeEnv{run: newFakeRunner()}, wuPackage()); res.State != "not_applicable" {
		t.Fatalf("no PowerShell: %+v", res)
	}
}

func TestNativeSourcesReportedFromTools(t *testing.T) {
	got := nativeSourcesWith(newFakeRunner("apt-get", "snap", "fwupdmgr"), false)
	if strings.Join(got, ",") != "apt,snap,fwupd" {
		t.Fatalf("sources = %v", got)
	}
	if got := nativeSourcesWith(newFakeRunner(), true); len(got) != 1 || got[0] != manifest.NativeWindowsUpdate {
		t.Fatalf("windows sources = %v", got)
	}
}

func TestNativePresentMatchesThePin(t *testing.T) {
	apt := nativePackage(manifest.NativeApt, "openssl", "3.0.2-0ubuntu1.15")
	if !nativePresent(apt, patchtypes.InventoryItem{Kind: "pkg", ID: "openssl", Version: "3.0.2-0ubuntu1.15"}) ||
		nativePresent(apt, patchtypes.InventoryItem{Kind: "pkg", ID: "openssl", Version: "3.0.2-0ubuntu1.16"}) {
		t.Fatal("apt pin")
	}
	snap := nativePackage(manifest.NativeSnap, "firefox", "4650")
	if !nativePresent(snap, patchtypes.InventoryItem{Kind: "snap", ID: "firefox", Ref: "4650"}) {
		t.Fatal("snap pin")
	}
	fw := nativePackage(manifest.NativeFwupd, fwDev, "1.4.2")
	if !nativePresent(fw, patchtypes.InventoryItem{Kind: "firmware", ID: "fwupd:" + fwDev, Version: "1.4.2"}) {
		t.Fatal("fwupd pin")
	}
}

// --- the signed ticket and the two-phase manager ----------------------------

func nativeTicket(e *tpEnv, p manifest.Package) func(*protocol.PatchTicket) {
	raw, _ := json.Marshal(p)
	return func(tk *protocol.PatchTicket) {
		tk.Package, tk.SHA256, tk.Size, tk.FileName, tk.Kind = raw, "", 0, "", manifest.KindNative
		tk.PackageID = p.PackageID
	}
}

func TestVerifyTicketBindsANativePackage(t *testing.T) {
	pub, priv := newTicketKey(t)
	trust := goodTrust(pub)
	trust.Features = gate{"patcher/windows": true, "patcher/multi_os": true}
	p := nativePackage(manifest.NativeApt, "openssl", "3.0.2-0ubuntu1.15")
	p.PackageID = "pkg-1"
	raw, _ := json.Marshal(p)
	tk := baseTicket(pub)
	tk.Package, tk.SHA256, tk.Size, tk.FileName = raw, "", 0, ""
	if _, got, err := trust.VerifyTicket(signTicket(t, priv, tk)); err != nil || got.Native == nil {
		t.Fatalf("native ticket: %v", err)
	}
	// A hash on a native ticket, or a malformed pin, is not a native install.
	withHash := tk
	withHash.SHA256, withHash.Size = tkSHA, 100
	if _, _, err := trust.VerifyTicket(signTicket(t, priv, withHash)); !errors.Is(err, ErrHashBinding) {
		t.Fatalf("native ticket with a hash: %v", err)
	}
	bad := p
	bad.Native = &manifest.Native{Source: manifest.NativeApt, Name: "openssl", Version: "-o APT::x"}
	braw, _ := json.Marshal(bad)
	badTk := tk
	badTk.Package = braw
	if _, _, err := trust.VerifyTicket(signTicket(t, priv, badTk)); !errors.Is(err, ErrHashBinding) {
		t.Fatalf("malformed pin: %v", err)
	}
}

// A native package is staged without a download, installed by the native
// tool (never Platform.Install), and its result comes from the read-back.
func TestManagerInstallsANativePackageWithoutADownload(t *testing.T) {
	r := newFakeRunner("apt-get").
		on(aptQuery, fakeAnswer{out: "ii \t3.0.2-0ubuntu1.14"}, fakeAnswer{out: "ii \t3.0.2-0ubuntu1.15"}).
		on("apt-get update -q", fakeAnswer{}).
		on(aptInstall, fakeAnswer{})
	e := newTPEnv(t, func(o *ManagerOptions) {
		o.Trust.Features = gate{"patcher/windows": true, "patcher/multi_os": true}
		o.native = &nativeEnv{run: r, power: acPower}
	})
	p := nativePackage(manifest.NativeApt, "openssl", "3.0.2-0ubuntu1.15")
	p.PackageID = "pkg-1"
	e.stage(nativeTicket(e, p))
	rep, err := e.engine.InstallStaged(context.Background(), "d-1", "pkg-1", "trig-1", false)
	if err != nil || rep.State != TargetInstalled {
		t.Fatalf("InstallStaged: rep=%+v err=%v calls %v", rep, err, r.calls)
	}
	e.noInstalls()
	if n := e.api.tpGrantSource.grants.Load() + e.api.tpGrantSource.contents.Load(); n != 0 {
		t.Fatalf("a native package asked for %d downloads", n)
	}
	if got := e.m.nativeSources(); len(got) != 1 || got[0] != manifest.NativeApt {
		t.Fatalf("native sources = %v", got)
	}
}
