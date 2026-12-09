package patch

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// linuxSync is a Linux device's check-in with its packages and native sources.
func (f *liveFix) linuxSync(t *testing.T, dev uuid.UUID, sources []string, inv ...InventoryItem) {
	t.Helper()
	if inv == nil {
		inv = []InventoryItem{{Kind: "pkg", ID: "bash", Version: "5.1"}}
	}
	req := SyncRequest{OS: "linux", OSVersion: "Ubuntu 22.04", Arch: "x64", Inventory: inv, LenientTickets: true, NativeSources: sources}
	if _, err := f.s.Sync(context.Background(), f.tenant, dev, req); err != nil {
		t.Fatalf("sync: %v", err)
	}
}

func aptOpenSSL() NewNativePackage {
	return NewNativePackage{Source: manifest.NativeApt, Name: "openssl", Version: "3.0.2-0ubuntu1.15", Severity: "important",
		CVEs: []string{"CVE-2024-5535"}}
}

func TestCreateNativePackageValidatesAndRefusesDuplicates(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	bad := aptOpenSSL()
	bad.Version = "--allow-downgrades"
	if _, err := f.s.CreateNativePackage(ctx, f.tenant, "user:alice", bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("option as version: %v", err)
	}
	p, err := f.s.CreateNativePackage(ctx, f.tenant, "user:alice", aptOpenSSL())
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != manifest.KindNative || p.State != "quarantined" || p.Native == nil || p.Native.Version != "3.0.2-0ubuntu1.15" ||
		p.SHA256 != "" || p.Size != 0 || len(p.CVEs) != 1 || p.RollbackUnsupported == "" || p.Recovery.Method == manifest.RecoveryUninstall {
		t.Fatalf("package = %+v", p)
	}
	if m, ok := catalogueMethods(p); !ok || !strings.Contains(m.Verify, "package database") {
		t.Fatalf("methods = %+v", m)
	}
	if _, err := f.s.CreateNativePackage(ctx, f.tenant, "user:bob", aptOpenSSL()); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	rows, err := f.db.ListAuditEntries(ctx, f.tenant, store.AuditFilter{Action: "package.native_requested"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("audit rows = %d (%v)", len(rows), err)
	}
}

// The whole path: a native package is approved without a payload to
// publish, deployed through the rings, marked not applicable where the
// agent cannot install from apt, and verified by the pinned version in
// inventory, never by a newer one.
func TestNativePackageDeploysAndVerifiesByThePin(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	old := InventoryItem{Kind: "pkg", ID: "openssl", Version: "3.0.2-0ubuntu1.14"}
	needs := f.device(t, "web-1", store.RingInternal, "")
	f.linuxSync(t, needs, []string{"apt", "snap"}, old)
	noApt := f.device(t, "rhel-1", store.RingInternal, "")
	f.linuxSync(t, noApt, []string{"dnf"}, old)
	done := f.device(t, "web-2", store.RingInternal, "")
	f.linuxSync(t, done, []string{"apt"}, InventoryItem{Kind: "pkg", ID: "openssl", Version: "3.0.2-0ubuntu1.15"})

	p, err := f.s.CreateNativePackage(ctx, f.tenant, "user:alice", aptOpenSSL())
	if err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"user:alice", "user:bob"} {
		if p, err = f.s.SetPackageState(ctx, f.tenant, who, p.PackageID, "approve", "security fix", f.s.PublishFunc(f.tenant)); err != nil {
			t.Fatalf("approve by %s: %v", who, err)
		}
		if p.State == "approved" {
			break
		}
	}
	if p.State != "approved" {
		t.Fatalf("state = %s", p.State)
	}
	d, err := f.s.CreateDeployment(ctx, f.tenant, "user:alice", NewDeployment{PackageID: p.PackageID, Name: "openssl",
		RingMode: RingModeFleet, Speed: rollout.SpeedStandard, SoakMinutes: 60, MinSuccessPct: 60, MaxFailurePct: 50, AdminOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if d, err = f.s.ApproveDeployment(ctx, f.tenant, "user:bob", d.DeploymentID, "ok"); err != nil || d.State != "active" {
		t.Fatalf("approve deployment: %v %s", err, d.State)
	}
	_, targets, err := f.s.GetDeployment(ctx, f.tenant, d.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]Target{}
	for _, tg := range targets {
		state[tg.EndpointID] = tg
	}
	if s := state[needs.String()]; s.State != "pending" {
		t.Fatalf("web-1 = %+v", s)
	}
	if s := state[noApt.String()]; s.State != "not_applicable" || !strings.Contains(s.Detail, "does not install from apt") {
		t.Fatalf("rhel-1 = %+v", s)
	}
	if s := state[done.String()]; s.State != "verified" || !strings.Contains(s.Evidence, "3.0.2-0ubuntu1.15") {
		t.Fatalf("web-2 = %+v", s)
	}

	// A newer version than the pin is not the approved install.
	newer := []InventoryItem{{Kind: "pkg", ID: "openssl", Version: "3.0.2-0ubuntu1.16"}}
	if ok, _, _ := presentOn(newer, OSFacts{}, p, nil); ok {
		t.Fatal("a different version proved the pinned install")
	}
	if ok, _, _ := presentOn([]InventoryItem{{Kind: "pkg", ID: "openssl", Version: "0:3.0.2-0ubuntu1.15"}}, OSFacts{}, p, nil); !ok {
		t.Fatal("epoch 0 did not match the pin")
	}
}

// The signed ticket of a native package carries no hash, binds the pin,
// and is never shaped for an agent that cannot take it.
func TestNativeTicketBindsThePinWithoutAHash(t *testing.T) {
	p := Package{PackageID: "native-1", Title: "openssl", Kind: manifest.KindNative, Severity: "important", State: "approved",
		PackageName: "openssl", Applicability: manifest.Applicability{OS: "linux", Arch: "any"},
		Native: &manifest.Native{Source: manifest.NativeApt, Name: "openssl", Version: "3.0.2-0ubuntu1.15"}}
	d := Deployment{NewDeployment: NewDeployment{PackageID: "native-1"}, DeploymentID: "d1", State: "active"}
	tk, err := buildTicket(time.Now(), uuid.New(), uuid.New(), d, p, []Approval{{By: "alice"}}, "ed25519:x", false)
	if err != nil {
		t.Fatal(err)
	}
	var mp manifest.Package
	if err := json.Unmarshal(tk.Package, &mp); err != nil || tk.SHA256 != "" || tk.Size != 0 || mp.Native == nil || mp.Native.Version != "3.0.2-0ubuntu1.15" {
		t.Fatalf("ticket = %+v package %+v (%v)", tk, mp, err)
	}
	if _, err := shapeTicketForAgent(tk, false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("strict agent: %v", err)
	}
	p.Native.Version = "-oAPT::x"
	if _, err := buildTicket(time.Now(), uuid.New(), uuid.New(), d, p, []Approval{{By: "alice"}}, "ed25519:x", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed pin: %v", err)
	}
	if tk.Operation != protocol.PatchOpInstall {
		t.Fatalf("operation = %s", tk.Operation)
	}
}

func TestNativePresenceBySource(t *testing.T) {
	commit := strings.Repeat("ab", 32)
	for name, c := range map[string]struct {
		n   manifest.Native
		kb  string
		inv InventoryItem
	}{
		"snap revision":  {manifest.Native{Source: manifest.NativeSnap, Name: "firefox", Version: "4650"}, "", InventoryItem{Kind: "snap", ID: "firefox", Ref: "4650"}},
		"flatpak commit": {manifest.Native{Source: manifest.NativeFlatpak, Name: "org.mozilla.firefox", Version: commit}, "", InventoryItem{Kind: "flatpak", ID: "org.mozilla.firefox", Ref: commit[:12]}},
		"windows update": {manifest.Native{Source: manifest.NativeWindowsUpdate, Name: "0b6f3e52-6c1f-4e8a-9d1b-3f2a5c7e9b10"}, "KB5043080", InventoryItem{Kind: "kb", ID: "KB5043080"}},
		"fwupd":          {manifest.Native{Source: manifest.NativeFwupd, Name: strings.Repeat("a1", 20), Version: "1.4.2"}, "", InventoryItem{Kind: "firmware", ID: "fwupd:" + strings.Repeat("a1", 20), Version: "1.4.2"}},
	} {
		n := c.n
		p := Package{Kind: manifest.KindNative, KB: c.kb, Native: &n}
		if ok, _, _ := presentOn([]InventoryItem{c.inv}, OSFacts{}, p, nil); !ok {
			t.Errorf("%s: not proven by %+v", name, c.inv)
		}
		other := c.inv
		other.Ref, other.Version, other.ID = "0", "0", other.ID+"x"
		if ok, _, _ := presentOn([]InventoryItem{other}, OSFacts{}, p, nil); ok {
			t.Errorf("%s: proven by a different item", name)
		}
	}
}

// --- ConfigMgr and WUfB -----------------------------------------------------

func TestConfigMgrDecision(t *testing.T) {
	cm := Endpoint{OS: "windows", Inventory: []InventoryItem{
		{Kind: ConfigMgrClientKind, ID: "client"}, {Kind: ConfigMgrUpdateKind, ID: "KB5043080"}}}
	msu := Package{Kind: "msu", KB: "KB5043080"}
	if why := configMgrDecision(msu, cm, false); !strings.Contains(why, "ConfigMgr has deployed KB5043080") {
		t.Fatalf("managed kb: %q", why)
	}
	other := Package{Kind: "msu", KB: "KB5099999"}
	if why := configMgrDecision(other, cm, false); why != "" {
		t.Fatalf("unmanaged kb without defer: %q", why)
	}
	if why := configMgrDecision(other, cm, true); !strings.Contains(why, "left to ConfigMgr") {
		t.Fatalf("deferred os patch: %q", why)
	}
	app := Package{Kind: "msi", ProductCode: "{x}"}
	if why := configMgrDecision(app, cm, true); why != "" {
		t.Fatalf("an application was deferred: %q", why)
	}
	if why := configMgrDecision(other, Endpoint{OS: "windows"}, true); why != "" {
		t.Fatalf("no client: %q", why)
	}
}

func TestConfigMgrDeferAndWUfBSettings(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	if _, err := f.s.SetWindowsChannels(ctx, f.tenant, "user:alice", WindowsChannels{WUfBEnabled: true,
		Rings: []WUfBRing{{0, 0}, {1, 7}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("two rings accepted: %v", err)
	}
	bad := DefaultWUfBRings()
	bad[2].QualityDays = 45
	if _, err := f.s.SetWindowsChannels(ctx, f.tenant, "user:alice", WindowsChannels{Rings: bad}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("45-day quality deferral accepted: %v", err)
	}
	got, err := f.s.SetWindowsChannels(ctx, f.tenant, "user:alice", WindowsChannels{WUfBEnabled: true, ConfigMgrDeferOS: true, Rings: DefaultWUfBRings()})
	if err != nil || !got.WUfBEnabled || !got.ConfigMgrDeferOS || got.UpdatedBy != "user:alice" {
		t.Fatalf("settings = %+v (%v)", got, err)
	}

	// The ops document's policy follows the device's fleet ring.
	broad := f.device(t, "broad-1", store.RingBroad, "")
	pol, err := f.db.WUfBPolicyFor(ctx, f.tenant, broad)
	if err != nil || pol == nil || pol.Ring != "broad" || pol.QualityDeferralDays != 7 || pol.FeatureDeferralDays != 90 {
		t.Fatalf("wufb policy = %+v (%v)", pol, err)
	}

	// A device with a ConfigMgr client gets no OS patch from DSS One.
	cm := f.device(t, "cm-1", store.RingInternal, "")
	if _, err := f.s.Sync(ctx, f.tenant, cm, SyncRequest{OS: "windows", OSVersion: "Windows 11 (26100.1)", Build: 26100, Arch: "x64",
		Inventory: []InventoryItem{{Kind: "kb", ID: "KB0000001"}, {Kind: ConfigMgrClientKind, ID: "client", Version: "5.00"}}}); err != nil {
		t.Fatal(err)
	}
	plain := f.device(t, "plain-1", store.RingInternal, "")
	f.sync(t, plain, "KB0000001")
	d := f.fleetDeployment(t)
	_, targets, err := f.s.GetDeployment(ctx, f.tenant, d.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range targets {
		switch tg.EndpointID {
		case cm.String():
			if tg.State != "not_applicable" || !strings.Contains(tg.Detail, "ConfigMgr") {
				t.Fatalf("configmgr device = %+v", tg)
			}
		case plain.String():
			if tg.State != "pending" {
				t.Fatalf("plain device = %+v", tg)
			}
		}
	}
	st, err := f.s.PatchState(ctx, f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, ds := range st.Devices {
		if ds.EndpointID == cm.String() && ds.ManagedBy != "configmgr" {
			t.Fatalf("device state = %+v", ds)
		}
	}
	// WUfB off: no policy in the document.
	if _, err := f.s.SetWindowsChannels(ctx, f.tenant, "user:alice", WindowsChannels{Rings: DefaultWUfBRings()}); err != nil {
		t.Fatal(err)
	}
	if pol, err := f.db.WUfBPolicyFor(ctx, f.tenant, broad); err != nil || pol != nil {
		t.Fatalf("wufb off: %+v (%v)", pol, err)
	}
}

// --- live patching as a compliance input ----------------------------------------

func TestLivepatchCoversAMissingKernelPackage(t *testing.T) {
	kernel := Package{PackageID: "kernel", Title: "linux-image", Kind: "deb", PackageName: "linux-image-generic", Version: "5.15.0.92",
		Severity: "important", State: "approved", Applicability: manifest.Applicability{OS: "linux", Arch: "any"}}
	inv := []InventoryItem{{Kind: "pkg", ID: "linux-image-generic", Version: "5.15.0.91"},
		{Kind: livepatchKind, ID: "canonical-livepatch", Version: "applied"},
		{Kind: livepatchCVEKind, ID: "CVE-2024-1086"}}
	e := Endpoint{EndpointID: "lp", Hostname: "lp", OS: "linux", Arch: "x64", Inventory: inv, InventoryAt: liveNow.Format(time.RFC3339Nano), FleetRing: 4}
	in := stateInput{now: liveNow, endpoints: []Endpoint{e}, packages: []Package{kernel},
		cves: map[string][]string{"kernel": {"CVE-2024-1086"}}}
	st := computeState(in)
	ds := st.Devices[0]
	if ds.State != DeviceCompliant || len(ds.Livepatched) != 1 || ds.Livepatch != "canonical-livepatch: applied" || st.Updates[0].Excepted != 1 {
		t.Fatalf("device = %+v row %+v", ds, st.Updates[0])
	}
	// One CVE the live patch does not fix: still missing.
	in.cves["kernel"] = []string{"CVE-2024-1086", "CVE-2024-0001"}
	if st := computeState(in); st.Devices[0].State == DeviceCompliant {
		t.Fatalf("partly covered counted as compliant: %+v", st.Devices[0])
	}
	// No CVEs known: nothing proves the live patch addresses it.
	in.cves["kernel"] = nil
	if st := computeState(in); len(st.Devices[0].Livepatched) != 0 {
		t.Fatalf("covered with no CVEs: %+v", st.Devices[0])
	}
}
