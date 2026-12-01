package patch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Phase 7 ("patching live"): compliance from real per-device state, the one
// Patches list, KEV, auto-approve rules, expedite, fleet rings with soak and
// pull-back, reboot settings and compensating controls.

// --- no database ------------------------------------------------------------

var liveNow = time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)

func winEndpoint(id string, inv []InventoryItem, invAt time.Time, groups ...string) Endpoint {
	e := Endpoint{EndpointID: id, Hostname: id + "-host", OS: "windows", OSVersion: "Windows 11 (26100.1)",
		Build: 26100, Arch: "x64", Groups: groups, Inventory: inv, FleetRing: 4}
	if !invAt.IsZero() {
		e.InventoryAt = invAt.Format(time.RFC3339Nano)
	}
	return e
}

func kbPkg(id, kb, severity, state string) Package {
	return Package{PackageID: id, Title: "Update " + kb, Vendor: "Microsoft", Kind: "msu", KB: kb, Severity: severity,
		State: state, Classification: ClassSecurity, Applicability: manifest.Applicability{OS: "windows", Arch: "any"},
		ApprovalsRequired: 1}
}

func kbInv(kb string) []InventoryItem { return []InventoryItem{{Kind: "kb", ID: kb, Name: kb}} }

func TestComputeStateCompliance(t *testing.T) {
	fresh := liveNow.Add(-time.Hour)
	stale := liveNow.Add(-4 * 24 * time.Hour)
	in := stateInput{
		now: liveNow,
		endpoints: []Endpoint{
			winEndpoint("patched", kbInv("KB1"), fresh, "finance"),
			winEndpoint("missing", nil, fresh, "finance"),
			winEndpoint("stale", kbInv("KB1"), stale, "ops"),
			winEndpoint("silent", nil, time.Time{}, "ops"),
			winEndpoint("excepted", nil, fresh, "ops"),
			func() Endpoint { e := winEndpoint("gone", nil, fresh); e.RetiredAt = "x"; return e }(),
		},
		notReporting: []notReporting{{ID: "never", Hostname: "never-host", Group: "ops"}},
		packages:     []Package{kbPkg("p1", "KB1", "critical", "approved"), kbPkg("p2", "KB2", "low", "quarantined")},
		cves:         map[string][]string{"p1": {"CVE-2026-0001"}},
		kev:          map[string]KEVEntry{"CVE-2026-0001": {CVE: "CVE-2026-0001", DueDate: "2026-12-01"}},
		controls: []CompensatingControl{
			{PackageID: "p1", EndpointIDs: []string{"excepted"}, ReviewDate: "2026-12-31", Status: "active"},
			// Overdue: does not count.
			{PackageID: "p1", EndpointIDs: []string{"missing"}, ReviewDate: "2026-11-01", Status: "review_overdue"},
		},
	}
	st := computeState(in)
	c := st.Compliance
	// Fleet: patched, missing, stale, silent, excepted, never = 6 (gone is retired).
	if c.Total != 6 || c.Compliant != 2 || c.Missing != 1 || c.Unknown != 3 || c.NotReporting != 1 || c.Excepted != 1 {
		t.Fatalf("compliance = %+v", c)
	}
	if c.Percent == nil || *c.Percent != 33 {
		t.Fatalf("percent = %v, want 33 (2 of 6)", c.Percent)
	}
	if c.KEVOutstanding != 1 || c.ApprovedPackages != 1 {
		t.Fatalf("kev outstanding %d, approved %d", c.KEVOutstanding, c.ApprovedPackages)
	}
	// The KEV patch is ranked first even though p2 exists; p2 (quarantined) is
	// "needed" but does not count against compliance.
	if st.Updates[0].PackageID != "p1" || len(st.Updates[0].KEV) != 1 || st.Updates[0].KEVDue != "2026-12-01" {
		t.Fatalf("first row = %+v", st.Updates[0])
	}
	p1 := st.Updates[0]
	if p1.Status != StatusApproved || p1.Missing != 1 || p1.Excepted != 1 || p1.Unconfirmed != 1 || p1.Installed != 2 {
		t.Fatalf("p1 row = %+v", p1)
	}
	if p2 := st.Updates[1]; p2.Status != StatusNeeded || p2.Missing != 4 {
		t.Fatalf("p2 row = %+v", p2)
	}

	// One group: only its devices count.
	in.group = "finance"
	c = computeState(in).Compliance
	if c.Total != 2 || c.Compliant != 1 || *c.Percent != 50 {
		t.Fatalf("finance compliance = %+v", c)
	}
	// An empty fleet has no percentage, not 0% and not 100%.
	if c := computeState(stateInput{now: liveNow}).Compliance; c.Percent != nil || c.Total != 0 {
		t.Fatalf("empty fleet = %+v", c)
	}
}

func TestLostAndFailedTargetsChangeTheDeviceStatus(t *testing.T) {
	fresh := liveNow.Add(-time.Hour)
	stale := liveNow.Add(-4 * 24 * time.Hour)
	in := stateInput{
		now: liveNow,
		endpoints: []Endpoint{
			winEndpoint("patched", kbInv("KB1"), fresh, "finance"),
			winEndpoint("quiet", kbInv("KB1"), stale, "ops"),
		},
		packages:      []Package{kbPkg("p1", "KB1", "critical", "approved")},
		lostTargets:   map[string]bool{"quiet": true},
		failedTargets: map[string]bool{"patched": true},
	}
	byID := map[string]DeviceState{}
	for _, d := range computeState(in).Devices {
		byID[d.EndpointID] = d
	}
	if byID["patched"].State != DeviceFailed {
		t.Fatalf("failed target shows as %s, want %s", byID["patched"].State, DeviceFailed)
	}
	// Stale inventory would otherwise say offline. Lost is the more specific fact.
	if byID["quiet"].State != DeviceLostAfterInstall {
		t.Fatalf("lost target shows as %s, want %s", byID["quiet"].State, DeviceLostAfterInstall)
	}
}

func TestComputeStateSilenceIsNeverCompliance(t *testing.T) {
	// No approved patch at all: a fresh device is compliant, a silent one is not.
	st := computeState(stateInput{now: liveNow, endpoints: []Endpoint{
		winEndpoint("fresh", nil, liveNow.Add(-time.Minute)),
		winEndpoint("silent", nil, time.Time{}),
	}})
	if c := st.Compliance; c.Compliant != 1 || c.Unknown != 1 || *c.Percent != 50 {
		t.Fatalf("compliance = %+v", c)
	}
}

func TestUpdateStatus(t *testing.T) {
	deferred := liveNow
	for _, c := range []struct {
		name string
		r    UpdateRow
		want string
	}{
		{"applies nowhere", UpdateRow{}, StatusNotApplicable},
		{"installed everywhere", UpdateRow{Applicable: 2, Installed: 2}, StatusInstalled},
		{"deploying", UpdateRow{Applicable: 2, Missing: 1, Deployment: &DeploymentRef{State: "active"}}, StatusDeploying},
		{"auto-paused", UpdateRow{Applicable: 2, Missing: 1, Deployment: &DeploymentRef{State: "paused", StateReason: "auto-pause: 2/2 failed"}}, StatusFailed},
		{"finished with failures", UpdateRow{Applicable: 2, Missing: 1, Deployment: &DeploymentRef{State: "completed", Counts: map[string]int{"failed": 1}}}, StatusFailed},
		{"deferred", UpdateRow{Applicable: 2, Missing: 1, DeferredTo: &deferred}, StatusDeferred},
		{"approved", UpdateRow{Applicable: 2, Missing: 1, PackageState: "approved"}, StatusApproved},
		{"needed", UpdateRow{Applicable: 2, Unconfirmed: 1, PackageState: "quarantined"}, StatusNeeded},
	} {
		if got := updateStatus(c.r); got != c.want {
			t.Errorf("%s: status = %s, want %s", c.name, got, c.want)
		}
	}
}

func TestAssessPromotion(t *testing.T) {
	limit0 := 0
	base := Deployment{NewDeployment: NewDeployment{Rings: FleetRings(), RingMode: RingModeFleet, Speed: rollout.SpeedStandard,
		SoakMinutes: 24 * 60, MinSuccessPct: 90, AutoAdvance: true}, State: "active",
		RingEnteredAt: liveNow.Add(-2 * time.Hour).Format(time.RFC3339Nano)}
	ten := ringCounts{total: 10, verified: 10}
	open := store.RolloutWindow{}

	if p := assessPromotion(base, ten, liveNow, open); p.Promote || p.Soaked {
		t.Fatalf("not soaked yet: %+v", p)
	}
	day := liveNow.Add(23 * time.Hour)
	if p := assessPromotion(base, ten, day, open); !p.Promote {
		t.Fatalf("soaked and all installed: %+v", p)
	}
	if p := assessPromotion(base, ringCounts{total: 10, verified: 8}, day, open); p.Promote || p.SuccessPct != 80 {
		t.Fatalf("80%% installed must not widen at 90%%: %+v", p)
	}
	if p := assessPromotion(base, ringCounts{total: 10, verified: 7, restart: 2}, day, open); !p.Promote {
		t.Fatalf("installed and waiting for a restart counts: %+v", p)
	}
	// The reporting floor: a soaked ring widens on its own only once two or
	// more of its machines have reported an outcome. None (an empty ring, or
	// one where no machine needs the patch) or one, and a person advances it.
	for _, c := range []struct {
		name    string
		counts  ringCounts
		promote bool
	}{
		{"empty ring", ringCounts{}, false},
		{"no machine needs it", ringCounts{total: 4, skipped: 4}, false},
		{"one installed", ringCounts{total: 1, verified: 1}, false},
		{"one failed, one still pending", ringCounts{total: 2, exhausted: 1}, false},
		{"two installed", ringCounts{total: 2, verified: 1, restart: 1}, true},
	} {
		if p := assessPromotion(base, c.counts, liveNow, open); p.Promote || p.AwaitingDevices {
			t.Fatalf("%s, not soaked: %+v", c.name, p)
		}
		p := assessPromotion(base, c.counts, day, open)
		if p.Promote != c.promote || p.AwaitingDevices == c.promote || p.AwaitingPerson == c.promote {
			t.Fatalf("%s, soaked: %+v, want promote %v", c.name, p, c.promote)
		}
	}
	if p := assessPromotion(base, ringCounts{}, day, open); p.Reporting != 0 || p.Reason == "" {
		t.Fatalf("an empty ring's reason: %+v", p)
	}
	capped := base
	capped.AutoRingLimit = &limit0
	if p := assessPromotion(capped, ten, day, open); p.Promote || !p.AwaitingPerson {
		t.Fatalf("an auto-approve rule stops at the pilot ring: %+v", p)
	}
	cautious := base
	cautious.AutoAdvance = false
	if p := assessPromotion(cautious, ten, day, open); p.Promote || !p.AwaitingPerson {
		t.Fatalf("cautious waits for a person: %+v", p)
	}
	frozen := store.RolloutWindow{FreezeUntil: ptrTime(day.Add(time.Hour)), FreezeReason: "quarter end"}
	if p := assessPromotion(base, ten, day, frozen); p.Promote || !p.OutsideWindow {
		t.Fatalf("a freeze holds it: %+v", p)
	}
	emergency := base
	emergency.Speed, emergency.SoakMinutes, emergency.MinSuccessPct = rollout.SpeedEmergency, 0, 0
	if p := assessPromotion(emergency, ringCounts{total: 3}, liveNow, frozen); !p.Promote {
		t.Fatalf("emergency skips the ring wait and the window: %+v", p)
	}
	if p := assessPromotion(emergency, ringCounts{}, liveNow, open); !p.Promote || p.AwaitingDevices {
		t.Fatalf("emergency is not held by the reporting floor: %+v", p)
	}
	last := base
	last.CurrentRing = len(last.Rings) - 1
	if p := assessPromotion(last, ten, day, open); p.Promote {
		t.Fatalf("the last ring completes rather than widens: %+v", p)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestFleetRingsAndSpeeds(t *testing.T) {
	n := NewDeployment{PackageID: "p", Name: "x", RingMode: RingModeFleet, AdminOnly: true}
	if err := n.validate(); err != nil {
		t.Fatal(err)
	}
	if len(n.Rings) != 5 || n.Rings[0].Groups[0] != "ring:pilot" || n.Rings[0].Name != "pilot" {
		t.Fatalf("rings = %+v", n.Rings)
	}
	if n.Speed != rollout.SpeedStandard || n.SoakMinutes != 24*60 || n.MinSuccessPct != DefaultMinSuccessPct || !n.AutoAdvance {
		t.Fatalf("standard defaults = %+v", n)
	}
	e := Endpoint{EndpointID: "x", Groups: []string{"finance"}, FleetRing: 1}
	if ringFor(n.Rings, e.ringGroups(), e.EndpointID) != 1 {
		t.Fatal("a canary device belongs to the canary ring")
	}
	bad := NewDeployment{PackageID: "p", Name: "x", RingMode: "everywhere", AdminOnly: true, Rings: []Ring{{Name: "a", Groups: []string{"all"}}}}
	if err := bad.validate(); err == nil {
		t.Fatal("unknown ring mode accepted")
	}
}

func TestClassificationAndCVEs(t *testing.T) {
	if got := deriveClassification(Package{KB: "KB1", Kind: "msu"}); got != ClassSecurity {
		t.Fatalf("KB = %s", got)
	}
	if got := deriveClassification(Package{Kind: "msi", Vendor: "Google"}); got != ClassThirdParty {
		t.Fatalf("app = %s", got)
	}
	if got := deriveClassification(Package{Kind: "deb", Severity: "low"}); got != ClassFeature {
		t.Fatalf("low deb = %s", got)
	}
	if c, ok := NormalizeCVE(" cve-2024-12345 "); !ok || c != "CVE-2024-12345" {
		t.Fatalf("normalize = %q %v", c, ok)
	}
	if _, ok := NormalizeCVE("CVE-2024-1"); ok {
		t.Fatal("short id accepted")
	}
	if got := cvesInText("Fixes CVE-2024-3400 and cve-2023-4966"); len(got) != 2 || got[1] != "CVE-2023-4966" {
		t.Fatalf("title cves = %v", got)
	}
}

// --- database ---------------------------------------------------------------

type liveFix struct {
	s      *Service
	db     *store.DB
	tenant uuid.UUID
	clock  time.Time
}

func newLive(t *testing.T) *liveFix {
	t.Helper()
	return newLiveWithDeploymentApprovals(t, 1)
}

// newLiveWithDeploymentApprovals builds a liveFix whose tenant requires the
// given number of distinct human approvals for a deployment to start.
func newLiveWithDeploymentApprovals(t *testing.T, deploymentApprovals int) *liveFix {
	t.Helper()
	env := storetest.Start(t)
	f := &liveFix{db: env.DB, clock: liveNow}
	f.tenant = env.NewTenant(t, "live-"+uuid.NewString()[:8]).ID
	s, err := New(env.DB, newFS(t), nil, Options{Now: func() time.Time { return f.clock },
		Policy: Policy{DeploymentApprovals: deploymentApprovals}})
	if err != nil {
		t.Fatal(err)
	}
	f.s = s
	return f
}

func (f *liveFix) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if err := f.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	}); err != nil {
		t.Fatalf("exec: %v", err)
	}
}

func (f *liveFix) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := f.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, q, args...).Scan(&n)
	}); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

// device enrols a device in a fleet ring and device group.
func (f *liveFix) device(t *testing.T, host string, ring int, group string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	var gid *uuid.UUID
	if group != "" {
		g := uuid.New()
		f.exec(t, `insert into device_groups (id, tenant_id, name) values ($1,$2,$3) on conflict (tenant_id, name) do nothing`, g, f.tenant, group)
		if err := f.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `select id from device_groups where name = $1`, group).Scan(&g)
		}); err != nil {
			t.Fatal(err)
		}
		gid = &g
	}
	f.exec(t, `insert into devices (id, tenant_id, machine_id, hostname, os, rollout_ring, device_group_id)
		values ($1,$2,$3,$4,'windows',$5,$6)`, id, f.tenant, "m-"+id.String(), host, ring, gid)
	return id
}

// sync is the device's patch check-in with the given inventory (nil: none).
func (f *liveFix) sync(t *testing.T, dev uuid.UUID, kbs ...string) SyncResponse {
	t.Helper()
	req := SyncRequest{OS: "windows", OSVersion: "Windows 11 (26100.1)", Build: 26100, Arch: "x64"}
	for _, kb := range kbs {
		req.Inventory = append(req.Inventory, InventoryItem{Kind: "kb", ID: kb, Name: kb})
	}
	if kbs != nil && len(kbs) == 0 {
		req.Inventory = []InventoryItem{{Kind: "kb", ID: "KB0000001", Name: "baseline"}}
	}
	resp, err := f.s.Sync(context.Background(), f.tenant, dev, req)
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return resp
}

// pkg seeds a package whose content can be published on approval.
func (f *liveFix) pkg(t *testing.T, id, kb, severity, state string, arrived time.Time) {
	t.Helper()
	content := []byte("payload-" + id)
	sum := sha256.Sum256(content)
	path := filepath.Join(t.TempDir(), id+".msu")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := "bundle-" + id
	f.exec(t, `insert into patch_bundles (id, tenant_id, bundle_id, state, filename, file_sha256, file_size, received_at)
		values ($1,$2,$3,'validated','b.pmb','00',1, now())`, store.NewID(), f.tenant, bundle)
	f.exec(t, `insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
			product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
			vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
		values ($1,$2,$3,$4,$5,'Microsoft','msu','1.0',$6,'',$7,'2026-11-01','{"os":"windows","arch":"any"}',
			'f.msu',$8,$9,'','{}',$10,$11,$12,$12,'[]','[]')`,
		store.NewID(), f.tenant, id, bundle, "Cumulative update "+kb, kb, severity, int64(len(content)),
		hex.EncodeToString(sum[:]), path, state, arrived.UTC().Format(time.RFC3339Nano))
}

func (f *liveFix) kev(t *testing.T, cves ...string) {
	t.Helper()
	body := `{"catalogVersion":"2026.11.24","dateReleased":"2026-11-24T00:00:00Z","vulnerabilities":[`
	for i, c := range cves {
		if i > 0 {
			body += ","
		}
		body += `{"cveID":"` + c + `","vendorProject":"Microsoft","product":"Windows","vulnerabilityName":"x","dateAdded":"2026-11-20","dueDate":"2026-12-11","knownRansomwareCampaignUse":"Known"}`
	}
	body += `]}`
	if _, err := f.s.ImportKEV(context.Background(), f.tenant, "user:ops@example.test", []byte(body)); err != nil {
		t.Fatalf("import kev: %v", err)
	}
}

// TestComplianceIsRealPerDeviceState is the phase's "done when": the figure is
// computed from what devices reported, the same everywhere, and moves when a
// device installs the patch.
func TestComplianceIsRealPerDeviceState(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	pilotA := f.device(t, "pilot-a", store.RingInternal, "finance")
	pilotB := f.device(t, "pilot-b", store.RingInternal, "finance")
	general := f.device(t, "general", store.RingGeneral, "ops")
	f.device(t, "never-synced", store.RingGeneral, "ops")
	f.pkg(t, "kb-1", "KB5050001", "critical", "approved", liveNow.Add(-48*time.Hour))

	f.sync(t, pilotA, "KB5050001")
	f.sync(t, pilotB, "KB0000002")
	f.sync(t, general) // no inventory yet

	c, err := f.s.Compliance(ctx, f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	// 4 devices: pilot-a compliant, pilot-b missing, general unknown (no
	// inventory), never-synced unknown (not reporting).
	if c.Total != 4 || c.Compliant != 1 || c.Missing != 1 || c.Unknown != 2 || c.NotReporting != 1 || *c.Percent != 25 {
		t.Fatalf("compliance = %+v", c)
	}
	st, err := f.s.PatchState(ctx, f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	if *st.Compliance.Percent != *c.Percent || st.Compliance.Compliant != c.Compliant {
		t.Fatal("the Patches page and the compliance figure disagree")
	}
	if len(st.Groups) != 2 {
		t.Fatalf("groups = %v", st.Groups)
	}
	fin, _ := f.s.Compliance(ctx, f.tenant, "finance")
	if fin.Total != 2 || *fin.Percent != 50 {
		t.Fatalf("finance = %+v", fin)
	}

	// pilot-b installs it: inventory evidence moves the number.
	f.sync(t, pilotB, "KB5050001")
	f.sync(t, general, "KB5050001")
	c, _ = f.s.Compliance(ctx, f.tenant, "")
	if c.Compliant != 3 || *c.Percent != 75 {
		t.Fatalf("after installs = %+v", c)
	}

	// Inventory older than the freshness window stops counting.
	f.clock = liveNow.Add(4 * 24 * time.Hour)
	c, _ = f.s.Compliance(ctx, f.tenant, "")
	if c.Compliant != 0 || c.Unknown != 4 {
		t.Fatalf("stale fleet = %+v", c)
	}

	// The device page reads the same state.
	f.clock = liveNow
	f.pkg(t, "kb-2", "KB5050002", "important", "approved", liveNow)
	ds, err := f.s.DeviceStatus(ctx, f.tenant, pilotA.String())
	if err != nil {
		t.Fatal(err)
	}
	if ds.State != DeviceMissing || len(ds.MissingPatches) != 1 || ds.MissingPatches[0].PackageID != "kb-2" {
		t.Fatalf("device status = %+v", ds)
	}
	if _, err := f.s.DeviceStatus(ctx, f.tenant, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
}

func TestKEVRankingAndCompensatingControl(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	a := f.device(t, "a", store.RingInternal, "")
	f.pkg(t, "low-1", "KB5060001", "low", "approved", liveNow)
	f.pkg(t, "kev-1", "KB5060002", "moderate", "approved", liveNow)
	f.sync(t, a, "KB0000009")

	// Bad files are refused and keep what was there.
	if _, err := f.s.ImportKEV(ctx, f.tenant, "user:x", []byte(`{"vulnerabilities":[]}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty kev: %v", err)
	}
	if _, err := f.s.ImportKEV(ctx, f.tenant, "user:x", []byte(`not json`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("garbage kev: %v", err)
	}
	f.kev(t, "CVE-2026-1111", "CVE-2026-2222")
	if imp, _ := f.s.LatestKEVImport(ctx, f.tenant); imp == nil || imp.Entries != 2 || imp.CatalogVersion != "2026.11.24" {
		t.Fatalf("import = %+v", imp)
	}
	if _, err := f.s.SetPackageMeta(ctx, f.tenant, "user:x", "kev-1", PackageMeta{CVEs: []string{"cve-2026-1111"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SetPackageMeta(ctx, f.tenant, "user:x", "kev-1", PackageMeta{CVEs: []string{"nope"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad cve: %v", err)
	}
	st, _ := f.s.PatchState(ctx, f.tenant, "")
	if st.Updates[0].PackageID != "kev-1" || len(st.Updates[0].KEV) != 1 || st.Compliance.KEVOutstanding != 1 {
		t.Fatalf("kev ranking: first = %+v, outstanding %d", st.Updates[0], st.Compliance.KEVOutstanding)
	}

	// A compensating control on the KEV CVE stands in for that patch on a.
	if _, err := f.s.CreateControl(ctx, f.tenant, "user:x", ControlInput{CVE: "CVE-2026-1111", Control: "isolated_network",
		Owner: "Infra team", ReviewDate: "2026-10-01"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a review date in the past must be refused: %v", err)
	}
	ctl, err := f.s.CreateControl(ctx, f.tenant, "user:x", ControlInput{CVE: "CVE-2026-1111", Control: "isolated_network",
		Owner: "Infra team", ReviewDate: "2026-12-15", EndpointIDs: []string{a.String()}})
	if err != nil {
		t.Fatal(err)
	}
	// Still missing low-1, so not compliant; kev-1 is excepted.
	st, _ = f.s.PatchState(ctx, f.tenant, "")
	for _, u := range st.Updates {
		if u.PackageID == "kev-1" && (u.Excepted != 1 || u.Missing != 0 || u.Controls != 1) {
			t.Fatalf("kev-1 = %+v", u)
		}
	}
	if st.Compliance.KEVOutstanding != 0 {
		t.Fatalf("the controlled KEV patch is not outstanding: %+v", st.Compliance)
	}
	f.sync(t, a, "KB5060001")
	c, _ := f.s.Compliance(ctx, f.tenant, "")
	if c.Compliant != 1 || c.Excepted != 1 {
		t.Fatalf("compliant with a control = %+v", c)
	}
	// Past its review date the control no longer counts.
	f.clock = time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	f.sync(t, a, "KB5060001")
	c, _ = f.s.Compliance(ctx, f.tenant, "")
	if c.Compliant != 0 || c.Missing != 1 {
		t.Fatalf("overdue control = %+v", c)
	}
	f.clock = liveNow
	if _, err := f.s.RetireControl(ctx, f.tenant, "user:x", ctl.ID, "patched"); err != nil {
		t.Fatal(err)
	}
	if cs, _ := f.s.ListControls(ctx, f.tenant, false); len(cs) != 0 {
		t.Fatalf("retired control still listed: %d", len(cs))
	}
	if n := f.count(t, `select count(*) from audit_log where action in ('patch.kev_imported','patch.control_created','patch.control_retired','package.meta_changed')`); n != 4 {
		t.Fatalf("audit rows = %d", n)
	}
}

func TestAutoApproveRuleApprovesAndDeploysToThePilotRing(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	pilot := f.device(t, "pilot", store.RingInternal, "")
	general := f.device(t, "general", store.RingGeneral, "")
	f.sync(t, pilot, "KB0000001")
	f.sync(t, general, "KB0000001")
	f.pkg(t, "crit", "KB5070001", "critical", "quarantined", liveNow.Add(-10*time.Hour))
	f.pkg(t, "low", "KB5070002", "low", "quarantined", liveNow.Add(-48*time.Hour))

	if _, err := f.s.CreateRule(ctx, f.tenant, "user:x", RuleInput{Name: "everything"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an unnarrowed rule must be refused: %v", err)
	}
	rule, err := f.s.CreateRule(ctx, f.tenant, "user:admin@example.test", RuleInput{Name: "Critical security to pilot",
		Enabled: true, Classifications: []string{ClassSecurity}, Severities: []string{"critical"}, DelayHours: 24, MaxRing: 0})
	if err != nil {
		t.Fatal(err)
	}
	if rule.MaxRingName != "pilot" {
		t.Fatalf("max ring name = %q", rule.MaxRingName)
	}

	// 10 hours old: too soon.
	if out, err := f.s.ApplyRules(ctx, f.tenant); err != nil || len(out) != 0 {
		t.Fatalf("too soon: %v %v", out, err)
	}
	f.clock = liveNow.Add(15 * time.Hour)
	out, err := f.s.ApplyRules(ctx, f.tenant)
	if err != nil || len(out) != 1 || !out[0].Approved || out[0].DeploymentID == "" || out[0].Note != "" {
		t.Fatalf("rule run = %+v, %v", out, err)
	}
	p, _ := f.s.GetPackage(ctx, f.tenant, "crit")
	if p.State != "approved" || p.Approvals[0].By != "rule:Critical security to pilot" {
		t.Fatalf("package = %s %+v", p.State, p.Approvals)
	}
	if low, _ := f.s.GetPackage(ctx, f.tenant, "low"); low.State != "quarantined" {
		t.Fatal("the rule approved a low-severity patch")
	}
	d, ts, err := f.s.GetDeployment(ctx, f.tenant, out[0].DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if d.State != "active" || d.Source != "rule" || d.RingMode != RingModeFleet || d.AutoRingLimit == nil || *d.AutoRingLimit != 0 {
		t.Fatalf("deployment = %+v", d)
	}
	if len(ts) != 1 || ts[0].EndpointID != pilot.String() {
		t.Fatalf("targets = %+v (only the pilot device)", ts)
	}
	// The pilot installs; after the soak the deployment holds for a person
	// rather than widening past the rule's ring.
	f.exec(t, `update patch_targets set state = 'verified' where deployment_id = $1`, d.DeploymentID)
	f.clock = f.clock.Add(25 * time.Hour)
	if err := f.s.PromoteDeployments(ctx); err != nil {
		t.Fatal(err)
	}
	d, _, _ = f.s.GetDeployment(ctx, f.tenant, d.DeploymentID)
	if d.CurrentRing != 0 || d.Promotion == nil || !d.Promotion.AwaitingPerson {
		t.Fatalf("deployment after soak = ring %d %+v", d.CurrentRing, d.Promotion)
	}
	// A second pass does nothing new.
	if out, _ := f.s.ApplyRules(ctx, f.tenant); len(out) != 0 {
		t.Fatalf("second pass = %+v", out)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'patch.rule_applied'`); n != 1 {
		t.Fatalf("rule_applied audits = %d", n)
	}
}

func TestFleetRingPromotionAndPullBack(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	pilot := f.device(t, "pilot", store.RingInternal, "")
	pilot2 := f.device(t, "pilot2", store.RingInternal, "")
	pilot3 := f.device(t, "pilot3", store.RingInternal, "")
	canary := f.device(t, "canary", store.RingCanary, "")
	general := f.device(t, "general", store.RingGeneral, "")
	for _, d := range []uuid.UUID{pilot, pilot2, pilot3, canary, general} {
		f.sync(t, d, "KB0000001")
	}
	f.pkg(t, "fix", "KB5080001", "important", "approved", liveNow)

	d, err := f.s.CreateDeployment(ctx, f.tenant, "user:alice", NewDeployment{PackageID: "fix", Name: "fleet",
		RingMode: RingModeFleet, Speed: rollout.SpeedStandard, SoakMinutes: 60, MinSuccessPct: 60, MaxFailurePct: 50, AdminOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if d, err = f.s.ApproveDeployment(ctx, f.tenant, "user:bob", d.DeploymentID, "ok"); err != nil || d.State != "active" {
		t.Fatalf("approve: %v %s", err, d.State)
	}
	target := func(dev uuid.UUID) string {
		var st string
		_ = f.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `select state from patch_targets where deployment_id = $1 and endpoint_id = $2`,
				d.DeploymentID, dev.String()).Scan(&st)
		})
		return st
	}
	if target(pilot) != "pending" || target(canary) != "" {
		t.Fatalf("pilot %q canary %q", target(pilot), target(canary))
	}
	f.exec(t, `update patch_targets set state = 'verified' where deployment_id = $1 and endpoint_id = $2`, d.DeploymentID, pilot.String())
	// Installed, but not soaked: no widening.
	if err := f.s.PromoteDeployments(ctx); err != nil {
		t.Fatal(err)
	}
	if d, _, _ = f.s.GetDeployment(ctx, f.tenant, d.DeploymentID); d.CurrentRing != 0 {
		t.Fatalf("widened before the soak: ring %d", d.CurrentRing)
	}
	f.clock = f.clock.Add(61 * time.Minute)
	if err := f.s.PromoteDeployments(ctx); err != nil {
		t.Fatal(err)
	}
	// Soaked, but one machine reporting is below the floor: it waits.
	if d, _, _ = f.s.GetDeployment(ctx, f.tenant, d.DeploymentID); d.CurrentRing != 0 || d.Promotion == nil ||
		!d.Promotion.AwaitingDevices || d.Promotion.Reporting != 1 {
		t.Fatalf("one reporting machine after the soak: ring %d %+v", d.CurrentRing, d.Promotion)
	}
	f.exec(t, `update patch_targets set state = 'verified' where deployment_id = $1 and endpoint_id = $2`, d.DeploymentID, pilot2.String())
	if err := f.s.PromoteDeployments(ctx); err != nil {
		t.Fatal(err)
	}
	if d, _, _ = f.s.GetDeployment(ctx, f.tenant, d.DeploymentID); d.CurrentRing != 1 || target(canary) != "pending" {
		t.Fatalf("after the soak: ring %d, canary %q", d.CurrentRing, target(canary))
	}
	// The pilot machine that had not installed yet when the ring widened is
	// not left behind by the floor: it keeps its target.
	if target(pilot3) != "pending" {
		t.Fatalf("the pilot machine still to install after the ring passed = %q, want pending", target(pilot3))
	}
	// The canary stages it; then the release is pulled back to the pilot ring.
	f.exec(t, `update patch_targets set state = 'staged', assigned_at = 'x' where deployment_id = $1 and endpoint_id = $2`,
		d.DeploymentID, canary.String())
	if _, err := f.s.PullBack(ctx, f.tenant, "user:alice", d.DeploymentID, 1, "nothing to pull"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("pull to the current ring: %v", err)
	}
	res, err := f.s.PullBack(ctx, f.tenant, "user:alice", d.DeploymentID, 0, "a line-of-business app broke on canary")
	if err != nil {
		t.Fatal(err)
	}
	if res.Cancelled != 1 || res.Deployment.State != "paused" || res.Deployment.CurrentRing != 0 || target(canary) != "cancelled" {
		t.Fatalf("pull back = %+v, canary %q", res, target(canary))
	}
	// The canary device is told to drop what it staged, once.
	if resp := f.sync(t, canary, "KB0000001"); len(resp.Cancel) != 1 || resp.Cancel[0] != d.DeploymentID {
		t.Fatalf("cancel = %v", resp.Cancel)
	}
	if resp := f.sync(t, canary, "KB0000001"); len(resp.Cancel) != 0 {
		t.Fatalf("cancel sent twice: %v", resp.Cancel)
	}
	// Resumed and widened again, the canary is queued once more.
	if _, err := f.s.DeploymentAction(ctx, f.tenant, "user:alice", d.DeploymentID, "resume", "fixed the app"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.DeploymentAction(ctx, f.tenant, "user:alice", d.DeploymentID, "advance", ""); err != nil {
		t.Fatal(err)
	}
	if target(canary) != "pending" {
		t.Fatalf("canary after re-widening = %q", target(canary))
	}
}

func TestExpediteKEVPatch(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	pilot := f.device(t, "pilot", store.RingInternal, "")
	general := f.device(t, "general", store.RingGeneral, "")
	f.sync(t, pilot, "KB0000001")
	f.sync(t, general, "KB0000001")
	f.pkg(t, "plain", "KB5090001", "critical", "quarantined", liveNow)
	f.pkg(t, "exploited", "KB5090002", "critical", "quarantined", liveNow)
	f.kev(t, "CVE-2026-9999")
	if _, err := f.s.SetPackageMeta(ctx, f.tenant, "user:x", "exploited", PackageMeta{CVEs: []string{"CVE-2026-9999"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Expedite(ctx, f.tenant, []string{"user:alice"}, "plain", "urgent"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a non-KEV patch must not be expedited: %v", err)
	}
	res, err := f.s.Expedite(ctx, f.tenant, []string{"user:alice", "user:bob"}, "exploited", "exploited in the wild")
	if err != nil {
		t.Fatal(err)
	}
	d := res.Deployment
	if d.State != "active" || d.Source != "expedite" || d.Speed != rollout.SpeedEmergency || !d.Emergency || !d.IgnoreWindows {
		t.Fatalf("expedited deployment = %+v", d)
	}
	// No ring waits: both rings have targets straight away.
	if d.CurrentRing != len(d.Rings)-1 {
		t.Fatalf("current ring = %d, want the last", d.CurrentRing)
	}
	if n := f.count(t, `select count(*) from patch_targets where deployment_id = $1`, d.DeploymentID); n != 2 {
		t.Fatalf("targets = %d", n)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'deployment.expedited'`); n != 1 {
		t.Fatalf("expedite audits = %d", n)
	}
	st, _ := f.s.PatchState(ctx, f.tenant, "")
	if st.Updates[0].PackageID != "exploited" || st.Updates[0].Status != StatusDeploying {
		t.Fatalf("first row = %+v", st.Updates[0])
	}
}

// Two matching auto-approve rules are standing votes, not two people: a
// deployment the tenant set to need two distinct humans must not start on the
// strength of two "rule:" approvals, no matter how many.
func TestAutoApproveRulesDoNotStandInForTwoPeople(t *testing.T) {
	f := newLiveWithDeploymentApprovals(t, 2)
	ctx := context.Background()
	dev := f.device(t, "a", store.RingInternal, "")
	f.sync(t, dev, "KB0000001")
	f.pkg(t, "p", "KB5110001", "important", "approved", liveNow)

	d, err := f.s.CreateDeployment(ctx, f.tenant, "user:creator", NewDeployment{
		PackageID: "p", Name: "two-person", Rings: []Ring{{Name: "all", Groups: []string{"all"}}},
		MaxFailurePct: 10, AdminOnly: true})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// A two-person deployment carries its requirement on the row.
	if d.ApprovalsRequired != 2 {
		t.Fatalf("ApprovalsRequired = %d, want 2", d.ApprovalsRequired)
	}

	// Record two auto-approve rules' standing votes on it, exactly as applyRule
	// does. They are "rule:" actors: written authorizations, not people.
	if err := f.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		for _, by := range []string{"rule:Critical security", "rule:KEV fast"} {
			if _, err := tx.Exec(ctx, `
				insert into patch_deployment_approvals (tenant_id, deployment_id, approver, reason, at)
				values ($1, $2, $3, $4, now())`, f.tenant, d.DeploymentID, by, "auto-approve"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("record rule votes: %v", err)
	}

	// Two rules, no person: the deployment is still waiting. This is the defect
	// the finding describes -- two rules counted as two approvers started it.
	if got, _, err := f.s.GetDeployment(ctx, f.tenant, d.DeploymentID); err != nil || got.State != "pending_approval" {
		t.Fatalf("two rule votes started a two-person deployment: state=%s (%v), want pending_approval", got.State, err)
	}

	// One person is not enough for a two-person requirement either.
	if got, err := f.s.ApproveDeployment(ctx, f.tenant, "user:carol", d.DeploymentID, "ok"); err != nil || got.State != "pending_approval" {
		t.Fatalf("one of the two required people approved: state=%s (%v), want still pending", got.State, err)
	}

	// The second person completes it.
	if got, err := f.s.ApproveDeployment(ctx, f.tenant, "user:dave", d.DeploymentID, "ok"); err != nil || got.State != "active" {
		t.Fatalf("two of the two required people approved: state=%s (%v), want active", got.State, err)
	}
}

// The engine path: an auto-approve rule creates a deployment for a critical
// patch in a two-person tenant; it records its standing vote and the deployment
// must wait for people. A second matching rule -- here, the same rule renamed
// between runs, which is what used to count as a second approver -- does not
// either. No human starts the deployment; two people do.
func TestTwoMatchingRulesDoNotStartATwoPersonDeployment(t *testing.T) {
	f := newLiveWithDeploymentApprovals(t, 2)
	ctx := context.Background()
	pilot := f.device(t, "pilot", store.RingInternal, "")
	f.sync(t, pilot, "KB0000001")
	f.pkg(t, "crit", "KB5120001", "critical", "quarantined", liveNow.Add(-48*time.Hour))

	rule, err := f.s.CreateRule(ctx, f.tenant, "user:admin@example.test", RuleInput{
		Name: "Critical security to pilot", Enabled: true, Severities: []string{"critical"}, DelayHours: 24, MaxRing: 0})
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.s.ApplyRules(ctx, f.tenant)
	if err != nil || len(out) != 1 || out[0].DeploymentID == "" {
		t.Fatalf("rule run = %+v (%v), want one outcome with a deployment", out, err)
	}
	d, _, err := f.s.GetDeployment(ctx, f.tenant, out[0].DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if d.State != "pending_approval" {
		t.Fatalf("deployment state = %s, want pending_approval", d.State)
	}
	if len(d.Approvals) != 1 || d.Approvals[0].By != "rule:Critical security to pilot" {
		t.Fatalf("rule's standing vote = %+v", d.Approvals)
	}

	// The same rule, renamed between runs: it no longer recognises its own
	// vote, so it looks like a second matching rule. It must not start the
	// deployment, whatever the second "rule:" vote says.
	renamed := RuleInput{Name: "Critical security v2", Enabled: true, Severities: []string{"critical"}, DelayHours: 24, MaxRing: 0}
	if _, err := f.s.UpdateRule(ctx, f.tenant, "user:admin@example.test", rule.ID, renamed); err != nil {
		t.Fatalf("rename rule: %v", err)
	}
	if _, err := f.s.ApplyRules(ctx, f.tenant); err != nil {
		t.Fatal(err)
	}
	if err := f.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		// The renamed rule's pass: its vote, recorded exactly as applyRule's
		// approveAs does it.
		_, err := tx.Exec(ctx, `
			insert into patch_deployment_approvals (tenant_id, deployment_id, approver, reason, at)
			values ($1, $2, 'rule:Critical security v2', 'auto-approve', now())`, f.tenant, d.DeploymentID)
		return err
	}); err != nil {
		t.Fatalf("record renamed rule's vote: %v", err)
	}
	if got, _, err := f.s.GetDeployment(ctx, f.tenant, d.DeploymentID); err != nil || got.State != "pending_approval" {
		t.Fatalf("two rules (the same one renamed) started a two-person deployment: state=%s (%v), want pending_approval", got.State, err)
	}

	// People, not votes: two distinct humans besides the creator start it.
	if got, err := f.s.ApproveDeployment(ctx, f.tenant, "user:erin", d.DeploymentID, "ok"); err != nil || got.State != "pending_approval" {
		t.Fatalf("the first person started it: state=%s (%v), want still pending", got.State, err)
	}
	if got, err := f.s.ApproveDeployment(ctx, f.tenant, "user:frank", d.DeploymentID, "ok"); err != nil || got.State != "active" {
		t.Fatalf("the second person completed it: state=%s (%v), want active", got.State, err)
	}
}

// Finding 6: the creator of a deployment cannot be its sole approver. A KEV
// expedite is an approval, and its approvers are recorded against the
// deployment; a two-person requirement must still get two people besides the
// one who asked.
func TestExpediteCannotBeTheCreatorAloneForATwoPersonDeployment(t *testing.T) {
	f := newLiveWithDeploymentApprovals(t, 2)
	ctx := context.Background()
	pilot := f.device(t, "pilot", store.RingInternal, "")
	general := f.device(t, "general", store.RingGeneral, "")
	f.sync(t, pilot, "KB0000001")
	f.sync(t, general, "KB0000001")
	f.pkg(t, "exploited", "KB5130001", "critical", "quarantined", liveNow)
	f.kev(t, "CVE-2026-8888")
	if _, err := f.s.SetPackageMeta(ctx, f.tenant, "user:x", "exploited", PackageMeta{CVEs: []string{"CVE-2026-8888"}}); err != nil {
		t.Fatal(err)
	}

	// alice asks, and stands behind it alone: her vote is the creator's, and
	// the creator cannot be one of the people the requirement wants.
	res, err := f.s.Expedite(ctx, f.tenant, []string{"user:alice"}, "exploited", "exploited in the wild")
	if err != nil {
		t.Fatal(err)
	}
	if res.Deployment.State != "pending_approval" {
		t.Fatalf("the creator was the sole expedite approver: deployment %s, want pending_approval", res.Deployment.State)
	}
	if res.Deployment.ApprovalsRequired != 2 {
		t.Fatalf("expedite lowered approvals_required to %d, want the tenant's 2", res.Deployment.ApprovalsRequired)
	}

	// One person besides the creator is still not enough for a two-person
	// requirement.
	if got, err := f.s.ApproveDeployment(ctx, f.tenant, "user:bob", res.Deployment.DeploymentID, "ok"); err != nil || got.State != "pending_approval" {
		t.Fatalf("one of the two required people approved: state=%s (%v), want still pending", got.State, err)
	}
	// The second person completes it.
	if got, err := f.s.ApproveDeployment(ctx, f.tenant, "user:carol", res.Deployment.DeploymentID, "ok"); err != nil || got.State != "active" {
		t.Fatalf("two of the two required people approved: state=%s (%v), want active", got.State, err)
	}
}

// The same expedite stood behind by two people besides the creator: the
// tally counts both, and the two-person deployment runs. This is the path a
// tenant that put patch.expedite behind change approval takes -- the second
// person's approval runs it with both people on it.
func TestExpediteByTwoPeopleStartsInATwoPersonTenant(t *testing.T) {
	f := newLiveWithDeploymentApprovals(t, 2)
	ctx := context.Background()
	pilot := f.device(t, "pilot", store.RingInternal, "")
	general := f.device(t, "general", store.RingGeneral, "")
	f.sync(t, pilot, "KB0000001")
	f.sync(t, general, "KB0000001")
	f.pkg(t, "exploited", "KB5130002", "critical", "quarantined", liveNow)
	f.kev(t, "CVE-2026-7777")
	if _, err := f.s.SetPackageMeta(ctx, f.tenant, "user:x", "exploited", PackageMeta{CVEs: []string{"CVE-2026-7777"}}); err != nil {
		t.Fatal(err)
	}
	// Two people who are not the deployment's creator (alice asks, bob and
	// carol stand behind it, as change approval would file it): it runs.
	res, err := f.s.Expedite(ctx, f.tenant, []string{"user:alice", "user:bob", "user:carol"}, "exploited", "exploited in the wild")
	if err != nil {
		t.Fatal(err)
	}
	if res.Deployment.State != "active" {
		t.Fatalf("two people besides the creator did not start it: %s", res.Deployment.State)
	}
	if res.Deployment.ApprovalsRequired != 2 {
		t.Fatalf("approvals_required = %d, want the tenant's 2", res.Deployment.ApprovalsRequired)
	}
}

func TestDeferAndRebootSettings(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	dev := f.device(t, "a", store.RingInternal, "")
	f.sync(t, dev, "KB0000001")
	f.pkg(t, "p", "KB5100001", "important", "quarantined", liveNow)

	if _, err := f.s.DeferPackage(ctx, f.tenant, "user:x", "p", liveNow.Add(100*24*time.Hour), "later"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("too long a deferral: %v", err)
	}
	if _, err := f.s.DeferPackage(ctx, f.tenant, "user:x", "p", liveNow.Add(7*24*time.Hour), "month-end freeze"); err != nil {
		t.Fatal(err)
	}
	st, _ := f.s.PatchState(ctx, f.tenant, "")
	if st.Updates[0].Status != StatusDeferred || st.Updates[0].DeferReason != "month-end freeze" {
		t.Fatalf("deferred row = %+v", st.Updates[0])
	}
	if _, err := f.s.DeferPackage(ctx, f.tenant, "user:x", "p", time.Time{}, "back on"); err != nil {
		t.Fatal(err)
	}
	if st, _ = f.s.PatchState(ctx, f.tenant, ""); st.Updates[0].Status != StatusNeeded {
		t.Fatalf("after clearing = %s", st.Updates[0].Status)
	}

	// No policy: devices hear none.
	if resp := f.sync(t, dev, "KB0000001"); resp.RebootPolicy != nil {
		t.Fatalf("policy without a setting: %+v", resp.RebootPolicy)
	}
	if _, err := f.s.SetRebootSettings(ctx, f.tenant, "user:x", RebootSettings{Mode: "deferrable"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("deferrable without limits: %v", err)
	}
	rs, err := f.s.SetRebootSettings(ctx, f.tenant, "user:x", RebootSettings{Mode: protocol.RebootModeDeferrable,
		MaxDeferrals: 3, MaxDeferHours: 48, WindowStart: "22:00", WindowEnd: "02:00", CountdownMinutes: 15})
	if err != nil || !rs.Configured {
		t.Fatalf("set: %+v %v", rs, err)
	}
	resp := f.sync(t, dev, "KB0000001")
	if p := resp.RebootPolicy; p == nil || p.Mode != "deferrable" || p.MaxDeferrals != 3 || p.CountdownMinutes != 15 || p.WindowStart != "22:00" {
		t.Fatalf("policy sent = %+v", resp.RebootPolicy)
	}

	// The device's reboot state lands on the device page.
	if _, err := f.s.Sync(ctx, f.tenant, dev, SyncRequest{RebootPending: true, RebootDeferrals: 2,
		RebootPendingSince: liveNow.Add(-3 * time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	ds, err := f.s.DeviceStatus(ctx, f.tenant, dev.String())
	if err != nil {
		t.Fatal(err)
	}
	if !ds.RebootPending || ds.RebootDeferrals != 2 || ds.RebootPendingSince == "" {
		t.Fatalf("device reboot state = %+v", ds.DeviceState)
	}
	if c, _ := f.s.Compliance(ctx, f.tenant, ""); c.RebootPending != 1 {
		t.Fatalf("reboot pending count = %d", c.RebootPending)
	}
}

// --- Rings after the first ----------------------------------------------------

// The pure gate for a ring after the first: no machine that needs the patch
// is a skip, one such machine needs one report, and the first ring is as it
// was (two reports, never skipped).
func TestAssessPromotionAfterThePilot(t *testing.T) {
	later := Deployment{NewDeployment: NewDeployment{Rings: FleetRings(), RingMode: RingModeFleet, Speed: rollout.SpeedStandard,
		SoakMinutes: 24 * 60, MinSuccessPct: 90, AutoAdvance: true}, State: "active", CurrentRing: store.RingCanary,
		RingEnteredAt: liveNow.Add(-2 * time.Hour).Format(time.RFC3339Nano)}
	open := store.RolloutWindow{}
	day := liveNow.Add(23 * time.Hour)

	for _, c := range []ringCounts{{}, {total: 3, skipped: 3}} {
		if p := assessPromotion(later, c, liveNow, open); !p.Promote || !p.Skipped || p.AwaitingDevices {
			t.Fatalf("no machine needing it in a later ring (%+v), not soaked: %+v", c, p)
		}
	}
	if p := assessPromotion(later, ringCounts{total: 1}, day, open); p.Promote || !p.AwaitingDevices || p.ReportingNeeded != 1 {
		t.Fatalf("one machine, no report: %+v", p)
	}
	if p := assessPromotion(later, ringCounts{total: 1, verified: 1}, day, open); !p.Promote || p.AwaitingDevices {
		t.Fatalf("one machine, one report: %+v", p)
	}
	cautious := later
	cautious.AutoAdvance = false
	if p := assessPromotion(cautious, ringCounts{}, liveNow, open); p.Promote || !p.Skipped || !p.AwaitingPerson {
		t.Fatalf("a cautious deployment's empty ring waits for a person: %+v", p)
	}

	pilot := later
	pilot.CurrentRing = store.RingInternal
	if p := assessPromotion(pilot, ringCounts{}, day, open); p.Promote || p.Skipped || !p.AwaitingDevices {
		t.Fatalf("an empty first ring: %+v", p)
	}
	if p := assessPromotion(pilot, ringCounts{total: 1, verified: 1}, day, open); p.Promote || !p.AwaitingDevices ||
		p.ReportingNeeded != rollout.MinReportingForAutoPromote {
		t.Fatalf("a one-machine first ring with its one report: %+v", p)
	}
}

// fleetDeployment creates and approves a fleet-ring deployment of a fresh
// package to every device synced so far.
func (f *liveFix) fleetDeployment(t *testing.T) Deployment {
	t.Helper()
	ctx := context.Background()
	f.pkg(t, "fix", "KB5080001", "important", "approved", liveNow)
	d, err := f.s.CreateDeployment(ctx, f.tenant, "user:alice", NewDeployment{PackageID: "fix", Name: "fleet",
		RingMode: RingModeFleet, Speed: rollout.SpeedStandard, SoakMinutes: 60, MinSuccessPct: 60, MaxFailurePct: 50, AdminOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if d, err = f.s.ApproveDeployment(ctx, f.tenant, "user:bob", d.DeploymentID, "ok"); err != nil || d.State != "active" {
		t.Fatalf("approve: %v %s", err, d.State)
	}
	return d
}

func (f *liveFix) verify(t *testing.T, d Deployment, devs ...uuid.UUID) {
	t.Helper()
	for _, dev := range devs {
		f.exec(t, `update patch_targets set state = 'verified' where deployment_id = $1 and endpoint_id = $2`,
			d.DeploymentID, dev.String())
	}
}

// An empty ring after the first is skipped with an audit row naming it and
// the deployment; a one-machine ring widens on that machine's one report.
func TestFleetRingsSkipEmptyRingsAndAdvanceOnOneReport(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	pilot := f.device(t, "pilot", store.RingInternal, "")
	pilot2 := f.device(t, "pilot2", store.RingInternal, "")
	early := f.device(t, "early", store.RingEarly, "")
	general := f.device(t, "general", store.RingGeneral, "")
	for _, d := range []uuid.UUID{pilot, pilot2, early, general} {
		f.sync(t, d, "KB0000001")
	}
	d := f.fleetDeployment(t)
	f.verify(t, d, pilot, pilot2)
	f.clock = f.clock.Add(61 * time.Minute)
	if err := f.s.PromoteDeployments(ctx); err != nil {
		t.Fatal(err)
	}
	// Pilot passed; the canary ring is empty, so the deployment went on to
	// the early ring, whose one machine has not installed yet.
	got, _, err := f.s.GetDeployment(ctx, f.tenant, d.DeploymentID)
	if err != nil || got.CurrentRing != store.RingEarly {
		t.Fatalf("after the pilot: ring %d (%v), want early", got.CurrentRing, err)
	}
	rows, err := f.db.ListAuditEntries(ctx, f.tenant, store.AuditFilter{Action: "deployment.ring_skipped"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("deployment.ring_skipped rows = %d (%v), want 1", len(rows), err)
	}
	var detail map[string]any
	if err := json.Unmarshal(rows[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["reason"] != rollout.SkippedNoDevices || detail["ring_name"] != rollout.RingName(store.RingCanary) ||
		detail["deployment"] != "fleet" || rows[0].TargetID != d.DeploymentID {
		t.Errorf("audit row = %s %v", rows[0].TargetID, detail)
	}

	// The early ring's one machine installs; after the soak that one report
	// is enough. The broad ring is empty and skipped too, into general.
	f.verify(t, d, early)
	f.clock = f.clock.Add(61 * time.Minute)
	if err := f.s.PromoteDeployments(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _, _ = f.s.GetDeployment(ctx, f.tenant, d.DeploymentID); got.CurrentRing != store.RingGeneral {
		t.Fatalf("after the early ring's one report: ring %d, want general", got.CurrentRing)
	}
	if rows, _ = f.db.ListAuditEntries(ctx, f.tenant, store.AuditFilter{Action: "deployment.ring_skipped"}); len(rows) != 2 {
		t.Fatalf("deployment.ring_skipped rows = %d, want 2 (canary and broad)", len(rows))
	}
}

// The first ring is unchanged: one machine reporting does not widen it.
func TestFleetRingsOneMachinePilotStillWaits(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	pilot := f.device(t, "pilot", store.RingInternal, "")
	canary := f.device(t, "canary", store.RingCanary, "")
	for _, d := range []uuid.UUID{pilot, canary} {
		f.sync(t, d, "KB0000001")
	}
	d := f.fleetDeployment(t)
	f.verify(t, d, pilot)
	f.clock = f.clock.Add(61 * time.Minute)
	if err := f.s.PromoteDeployments(ctx); err != nil {
		t.Fatal(err)
	}
	got, _, err := f.s.GetDeployment(ctx, f.tenant, d.DeploymentID)
	if err != nil || got.CurrentRing != store.RingInternal || got.Promotion == nil || !got.Promotion.AwaitingDevices {
		t.Fatalf("a one-machine pilot: ring %d %+v (%v)", got.CurrentRing, got.Promotion, err)
	}
}

// Advance through every remaining ring: refused at the first ring, stopped
// by a freeze at the ring it holds (and saying which), and otherwise taken
// into the last ring in one action.
func TestAdvanceThroughRingsStopsAtAFrozenRing(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	var devs []uuid.UUID
	for i, ring := range []int{store.RingInternal, store.RingInternal, store.RingCanary, store.RingEarly, store.RingGeneral} {
		devs = append(devs, f.device(t, fmt.Sprintf("dev-%d", i), ring, ""))
	}
	for _, dev := range devs {
		f.sync(t, dev, "KB0000001")
	}
	d := f.fleetDeployment(t)
	if _, _, err := f.s.AdvanceThroughRings(ctx, f.tenant, "user:alice", d.DeploymentID); !errors.Is(err, ErrConflict) {
		t.Fatalf("at the first ring: %v", err)
	}
	if _, err := f.s.DeploymentAction(ctx, f.tenant, "user:alice", d.DeploymentID, "advance", ""); err != nil {
		t.Fatal(err)
	}

	until := f.clock.Add(48 * time.Hour)
	w := store.DefaultRolloutWindow()
	w.FreezeUntil, w.FreezeReason = &until, "quarter-end close"
	if err := f.db.SetRolloutWindow(ctx, f.tenant, w, nil); err != nil {
		t.Fatal(err)
	}
	_, _, err := f.s.AdvanceThroughRings(ctx, f.tenant, "user:alice", d.DeploymentID)
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), rollout.RingName(store.RingCanary)) ||
		!strings.Contains(err.Error(), "frozen") {
		t.Fatalf("during a freeze: %v", err)
	}
	if got, _, _ := f.s.GetDeployment(ctx, f.tenant, d.DeploymentID); got.CurrentRing != store.RingCanary {
		t.Fatalf("a frozen walk moved the deployment to ring %d", got.CurrentRing)
	}

	if err := f.db.SetRolloutWindow(ctx, f.tenant, store.DefaultRolloutWindow(), nil); err != nil {
		t.Fatal(err)
	}
	walk, got, err := f.s.AdvanceThroughRings(ctx, f.tenant, "user:alice", d.DeploymentID)
	if err != nil || walk.Stopped || got.CurrentRing != store.RingGeneral || len(walk.Steps) != 3 {
		t.Fatalf("walk = %+v ring %d (%v)", walk, got.CurrentRing, err)
	}
	if n := len(must(f.db.ListAuditEntries(ctx, f.tenant, store.AuditFilter{Action: "deployment.advanced_through_rings"}))); n != 1 {
		t.Fatalf("deployment.advanced_through_rings rows = %d, want 1", n)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
