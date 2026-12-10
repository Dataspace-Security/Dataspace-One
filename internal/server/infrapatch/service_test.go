package infrapatch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// fakeHosts stands in for the script library and the agents: every script
// run succeeds unless its script is listed in fail.
type fakeHosts struct {
	mu      sync.Mutex
	scripts map[uuid.UUID]ScriptInfo
	fail    map[uuid.UUID]bool
	runs    map[uuid.UUID]HostStep
	order   []string
	hostOf  map[uuid.UUID]string
}

func (f *fakeHosts) Script(_ context.Context, _, id uuid.UUID) (ScriptInfo, error) {
	s, ok := f.scripts[id]
	if !ok {
		return s, errf(ErrInvalid, "no script")
	}
	return s, nil
}

func (f *fakeHosts) StartScript(_ context.Context, _ uuid.UUID, req HostStep) (uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := uuid.New()
	f.runs[id] = req
	f.order = append(f.order, f.hostOf[req.DeviceID]+":"+f.scripts[req.ScriptID].Name)
	return id, nil
}

func (f *fakeHosts) ScriptOutcome(_ context.Context, _, runID, _ uuid.UUID) (bool, bool, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	req := f.runs[runID]
	if f.fail[req.ScriptID] {
		return true, false, "exit 2 replication lag 900s", nil
	}
	return true, true, "exit 0", nil
}

// fakeNet is a network device in memory.
type fakeNet struct {
	mu      sync.Mutex
	version string
	config  string
	manual  bool
}

func (n *fakeNet) Facts(context.Context) (DeviceFacts, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return DeviceFacts{Version: n.version, Model: "FG-60F"}, nil
}
func (n *fakeNet) Backup(context.Context) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return []byte(n.config), nil
}
func (n *fakeNet) Images(context.Context) ([]Image, error) { return []Image{{Version: "7.2.6"}}, nil }
func (n *fakeNet) StartUpgrade(_ context.Context, v string) (string, error) {
	if n.manual {
		return "", ErrManualUpgrade
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.version, n.config = v, n.config+"set new-default enable\n"
	return "rebooting", nil
}
func (n *fakeNet) PollUpgrade(_ context.Context, job, v string) (string, bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return job, n.version == v, nil
}

type fakeFactory struct {
	nets      map[string]*fakeNet // by target name
	gotSecret string
	vc        *fakeVC
	px        *fakePX
	// hvTarget and hvSecret are what the last hypervisor driver was opened
	// with: the connected tool's address, account and credential (0631).
	hvTarget Target
	hvSecret string
}

func (f *fakeFactory) Network(t Target, secret []byte) (NetworkDriver, error) {
	f.gotSecret = string(secret)
	return f.nets[t.Name], nil
}
func (f *fakeFactory) VCenter(t Target, secret []byte) (VCenterAPI, error) {
	f.hvTarget, f.hvSecret = t, string(secret)
	if f.vc == nil {
		return nil, errors.New("no vCenter")
	}
	return f.vc, nil
}
func (f *fakeFactory) Proxmox(t Target, secret []byte) (ProxmoxAPI, error) {
	f.hvTarget, f.hvSecret = t, string(secret)
	if f.px == nil {
		return nil, errors.New("no Proxmox")
	}
	return f.px, nil
}

// fakeVC is vCenter with one cluster whose remediation takes one poll.
type fakeVC struct {
	drs       bool
	applied   bool
	polls     int
	calls     []string
	compliant string
}

func (v *fakeVC) Clusters(context.Context) ([]HypervisorCluster, error) {
	return []HypervisorCluster{{ID: "domain-c8", Name: "Prod", DRSEnabled: v.drs}}, nil
}
func (v *fakeVC) Hosts(context.Context) ([]HypervisorHost, error) {
	return []HypervisorHost{{ID: "host-10", Name: "esx1", Cluster: "Prod", Version: "8.0.2"}}, nil
}
func (v *fakeVC) Compliance(context.Context, string) (string, error) { return v.compliant, nil }
func (v *fakeVC) Check(_ context.Context, c string) (string, error) {
	v.calls = append(v.calls, "check "+c)
	return "task-check", nil
}
func (v *fakeVC) Apply(_ context.Context, c string) (string, error) {
	v.calls = append(v.calls, "apply "+c)
	v.applied = true
	return "task-apply", nil
}
func (v *fakeVC) Task(_ context.Context, task string) (bool, error) {
	v.polls++
	if task == "task-apply" && v.polls%2 == 1 {
		return false, nil // still remediating
	}
	return true, nil
}

// fakePX is Proxmox with VMs on pve1 that move to pve2 when migrated.
type fakePX struct {
	vms        map[string][]int
	containers []int
	migrated   []string
}

func (p *fakePX) Nodes(context.Context) ([]HypervisorHost, error) {
	return []HypervisorHost{{ID: "pve1", Name: "pve1", Version: "8.1.4"}}, nil
}
func (p *fakePX) Guests(_ context.Context, node string) ([]int, []int, error) {
	return p.vms[node], p.containers, nil
}
func (p *fakePX) Migrate(_ context.Context, node string, vmid int, target string) (string, error) {
	p.vms[node] = p.vms[node][1:]
	p.vms[target] = append(p.vms[target], vmid)
	p.migrated = append(p.migrated, fmt.Sprintf("%d>%s", vmid, target))
	return fmt.Sprintf("UPID:%s:%d", node, vmid), nil
}
func (p *fakePX) Task(context.Context, string, string) (bool, error) { return true, nil }

type fixture struct {
	s       *Service
	tenant  uuid.UUID
	alice   Actor
	bob     Actor
	now     time.Time
	hosts   *fakeHosts
	factory *fakeFactory
	open    uuid.UUID // a window open at now
	closed  uuid.UUID // a window closed at now
	db      *store.DB
	sealer  pki.Sealer
}

// toolConn saves a connected-tool connection (0580), the one place a
// vCenter or Proxmox manager's address and credential live (0631).
func (f *fixture) toolConn(t *testing.T, kind, name, url, config, secret string) {
	t.Helper()
	sealed, err := f.sealer.Seal(context.Background(), []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.PutToolConnection(context.Background(), store.ToolConnection{
		TenantID: f.tenant, Kind: kind, Name: name, URL: url, Config: []byte(config), SecretSealed: sealed,
		Enabled: true, IntervalMinutes: 60,
	}, f.alice.UserID); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "infrapatch")
	sealer, err := pki.NewAESSealer([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{tenant: tenant.ID,
		now:     time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC), // a Wednesday
		hosts:   &fakeHosts{scripts: map[uuid.UUID]ScriptInfo{}, fail: map[uuid.UUID]bool{}, runs: map[uuid.UUID]HostStep{}, hostOf: map[uuid.UUID]string{}},
		factory: &fakeFactory{nets: map[string]*fakeNet{}},
		db:      env.DB, sealer: sealer,
	}
	f.s = New(Options{DB: env.DB, Sealer: sealer, Reach: siem.ReachPrivate, Hosts: f.hosts, Drivers: f.factory,
		Now: func() time.Time { return f.now }})
	for _, p := range []*Actor{&f.alice, &f.bob} {
		email := "alice@example.com"
		if p == &f.bob {
			email = "bob@example.com"
		}
		u, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: email, Role: "admin"})
		if err != nil {
			t.Fatal(err)
		}
		*p = Actor{UserID: u.ID, Email: email}
	}
	f.open, f.closed = uuid.New(), uuid.New()
	err = env.DB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		for id, span := range map[uuid.UUID][2]string{f.open: {"09:00", "11:00"}, f.closed: {"20:00", "21:00"}} {
			if _, err := tx.Exec(ctx, `insert into patch_maintenance_windows (id, tenant_id, name, days, window_start,
				window_end, timezone, created_by) values ($1,$2,$3,'["wed"]',$4,$5,'UTC','test')`,
				id, tenant.ID, "win-"+span[0], span[0], span[1]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) device(t *testing.T, host, inventory string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	d, err := f.s.db.EnrollDevice(ctx, store.Device{TenantID: f.tenant, MachineID: "m-" + host, Hostname: host, OS: "linux",
		OSVersion: "22.04", AgentVersion: "1", Mode: "monitor"})
	if err != nil {
		t.Fatal(err)
	}
	err = f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
			groups, site, last_seen, agent_version, enrolled_at, secret_hash, inventory)
			values ($1,$2,$3,$4,'linux','22.04',0,'x64','[]','','now','1','now',$5,$6)`,
			store.NewID(), f.tenant, d.ID.String(), host, "s-"+host, inventory)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	f.hosts.hostOf[d.ID] = host
	return d.ID
}

func (f *fixture) script(name, body string) *uuid.UUID {
	id := uuid.New()
	f.hosts.scripts[id] = ScriptInfo{ID: id, Name: name, Version: 1, Digest: "dg-" + name, Body: body}
	return &id
}

func recovery() Recovery {
	return Recovery{Method: "Restore from the verified backup and reinstall the previous minor", Limitations: "Writes after the backup are lost"}
}

func (f *fixture) auditCount(t *testing.T, action string) int {
	t.Helper()
	var n int
	err := f.s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from audit_log where action = $1`, action).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A PostgreSQL cluster: approval by a second person, replicas first with a
// gate after the first, the declared failover, the primary last; the
// inventory confirms each server's version.
func TestDatabaseClusterChangeEndToEnd(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	inv := `[{"kind":"infra_db","id":"postgresql","name":"postgres","version":"16.3"}]`
	primary, r1, r2 := f.device(t, "pg-primary", inv), f.device(t, "pg-r1", inv), f.device(t, "pg-r2", inv)
	cl, err := f.s.SaveCluster(ctx, f.tenant, f.alice, Cluster{Name: "orders-db", Product: "postgresql", Members: []Member{
		{DeviceID: primary, Role: RolePrimary}, {DeviceID: r1, Role: RoleReplica, Order: 1}, {DeviceID: r2, Role: RoleReplica, Order: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	if cl.Members[0].Hostname != "pg-primary" {
		t.Fatalf("hostnames = %+v", cl.Members)
	}
	req := NewChange{Category: CatDatabase, Title: "PostgreSQL 16.3", Product: "postgresql", TargetVersion: "16.3",
		ClusterID: &cl.ID, WindowID: f.open, Recovery: recovery(), Reason: "CVE-2024-4317 fixed in 16.3",
		Scripts: ChangeScripts{Precheck: f.script("pg-precheck", ""), Patch: f.script("pg-patch", ""),
			Postcheck: f.script("pg-postcheck", ""), Failover: f.script("pg-failover", "")}}
	c, err := f.s.RequestChange(ctx, f.tenant, f.alice, req)
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != StatusPending || c.StepsTotal != 14 {
		t.Fatalf("requested = %s, %d steps", c.Status, c.StepsTotal)
	}
	// Nothing runs before approval.
	if c, _ = f.s.Advance(ctx, f.tenant, c.ID); c.Status != StatusPending || len(f.hosts.order) != 0 {
		t.Fatal("a pending change advanced")
	}
	if _, err := f.s.Decide(ctx, f.tenant, f.alice, c.ID, true, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("self-approval = %v", err)
	}
	machine := f.bob
	machine.Machine = true
	if _, err := f.s.Decide(ctx, f.tenant, machine, c.ID, true, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token approval = %v", err)
	}
	if c, err = f.s.Decide(ctx, f.tenant, f.bob, c.ID, true, "agreed in CAB"); err != nil || c.Status != StatusApproved {
		t.Fatalf("approve = %v %v", c.Status, err)
	}

	// First advance: the first replica's script is sent; the next advance
	// collects its result and goes on until the gate.
	for i := 0; i < 10 && !(c.Status == StatusWaiting); i++ {
		if c, err = f.s.Advance(ctx, f.tenant, c.ID); err != nil {
			t.Fatal(err)
		}
	}
	if c.Status != StatusWaiting || c.Plan[c.CurrentStep].Kind != StepGate {
		t.Fatalf("expected the stage gate, got %s at step %d", c.Status, c.CurrentStep)
	}
	if got := strings.Join(f.hosts.order, " "); got != "pg-r1:pg-precheck pg-r1:pg-patch pg-r1:pg-postcheck" {
		t.Fatalf("first stage = %s", got)
	}
	if _, err := f.s.Continue(ctx, f.tenant, machine, c.ID, ""); !errors.Is(err, ErrForbidden) {
		t.Fatal("a token continued a change")
	}
	if c, err = f.s.Continue(ctx, f.tenant, f.bob, c.ID, "r1 healthy"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20 && c.Active(); i++ {
		if c, err = f.s.Advance(ctx, f.tenant, c.ID); err != nil {
			t.Fatal(err)
		}
	}
	if c.Status != StatusSucceeded || c.StepsDone != c.StepsTotal {
		t.Fatalf("final = %s (%d/%d) %s", c.Status, c.StepsDone, c.StepsTotal, c.Error)
	}
	want := "pg-r1:pg-precheck pg-r1:pg-patch pg-r1:pg-postcheck pg-r2:pg-precheck pg-r2:pg-patch pg-r2:pg-postcheck " +
		"pg-primary:pg-failover pg-primary:pg-precheck pg-primary:pg-patch pg-primary:pg-postcheck"
	if got := strings.Join(f.hosts.order, " "); got != want {
		t.Fatalf("sequence =\n%s\nwant\n%s", got, want)
	}
	for _, r := range f.hosts.runs {
		if r.Approver.UserID != f.bob.UserID || r.Requester.UserID != f.alice.UserID || r.Digest == "" {
			t.Fatalf("run carried %+v", r)
		}
	}
	for _, a := range []string{"infra.change_requested", "infra.change_approved", "infra.change_started", "infra.change_continued", "infra.change_succeeded"} {
		if f.auditCount(t, a) == 0 {
			t.Errorf("no %s audit row", a)
		}
	}
	// Every step but the gate, which the operator's continue records.
	if n := f.auditCount(t, "infra.change_step_ok"); n != 13 {
		t.Errorf("step audit rows = %d", n)
	}
	// A running cluster could not be edited; a finished one can.
	if _, err := f.s.SaveCluster(ctx, f.tenant, f.alice, cl); err != nil {
		t.Fatalf("edit after the change = %v", err)
	}
}

// A failing pre-check stops the change and points at the declared recovery;
// no further step runs, nothing is rolled back on its own.
func TestFailedStepHaltsWithDeclaredRecovery(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	d := f.device(t, "web1", `[{"kind":"infra_web","id":"nginx","name":"nginx","version":"1.24.0"}]`)
	pre := f.script("precheck", "")
	f.hosts.fail[*pre] = true
	req := NewChange{Category: CatWeb, Title: "nginx 1.26", Product: "nginx", TargetVersion: "1.26.0", DeviceIDs: []uuid.UUID{d},
		WindowID: f.open, Recovery: recovery(), Reason: "upstream security release",
		Scripts: ChangeScripts{Precheck: pre, Patch: f.script("nginx-upgrade", "apt-get install -y nginx\nsystemctl restart nginx")}}
	if _, err := f.s.RequestChange(ctx, f.tenant, f.alice, req); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "nginx -t") {
		t.Fatalf("patch script without a config test = %v", err)
	}
	req.Scripts.Patch = f.script("nginx-upgrade", "apt-get install -y nginx\nnginx -t && systemctl reload nginx")
	c, err := f.s.RequestChange(ctx, f.tenant, f.alice, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Decide(ctx, f.tenant, f.bob, c.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5 && c.Status != StatusFailed; i++ {
		c, _ = f.s.Advance(ctx, f.tenant, c.ID)
	}
	if c.Status != StatusFailed || !strings.Contains(c.Error, "Declared recovery: Restore from the verified backup") {
		t.Fatalf("failed change = %s %q", c.Status, c.Error)
	}
	if strings.Join(f.hosts.order, " ") != "web1:precheck" {
		t.Fatalf("ran after the failure: %v", f.hosts.order)
	}
	if c, _ = f.s.Advance(ctx, f.tenant, c.ID); c.Status != StatusFailed {
		t.Fatal("a failed change advanced")
	}
}

// Outside its window a change waits and starts nothing.
func TestChangeWaitsForItsWindow(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	d := f.device(t, "host1", `[{"kind":"microcode","id":"GenuineIntel-6-140-1","version":"0xb6"}]`)
	c, err := f.s.RequestChange(ctx, f.tenant, f.alice, NewChange{Category: CatMicrocode, Title: "Intel microcode 0xb8",
		Product: "microcode", TargetVersion: "0xb8", DeviceIDs: []uuid.UUID{d}, WindowID: f.closed, Recovery: recovery(),
		Reason: "INTEL-SA-00950 Reptar", Scripts: ChangeScripts{Patch: f.script("ucode", "")}})
	if err != nil {
		t.Fatal(err)
	}
	f.s.Decide(ctx, f.tenant, f.bob, c.ID, true, "")
	c, err = f.s.Advance(ctx, f.tenant, c.ID)
	if err != nil || c.Status != StatusWaiting || len(f.hosts.order) != 0 || !strings.Contains(c.Plan[0].Message, "maintenance window") {
		t.Fatalf("outside the window = %s %v %v %q", c.Status, err, f.hosts.order, c.Plan[0].Message)
	}
	// Inside it: the patch runs, and verification waits for the loaded
	// revision (the inventory still reports 0xb6).
	f.now = time.Date(2026, 12, 9, 20, 30, 0, 0, time.UTC)
	c, _ = f.s.Advance(ctx, f.tenant, c.ID)
	c, _ = f.s.Advance(ctx, f.tenant, c.ID)
	if c.Status != StatusRunning || c.Plan[c.CurrentStep].Kind != StepVerify || !strings.Contains(c.Plan[c.CurrentStep].Message, "0xb6") {
		t.Fatalf("verification = %s %+v", c.Status, c.Plan[c.CurrentStep])
	}
	if c, err = f.s.Halt(ctx, f.tenant, f.bob, c.ID, "postponed"); err != nil || c.Status != StatusHalted {
		t.Fatalf("halt = %v %v", c.Status, err)
	}
}

// A firewall: config backup before, upgrade through the vendor, read back,
// backup after and a masked diff; the credential is sealed and only opened
// for the driver.
func TestNetworkDeviceChangeEndToEnd(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.factory.nets["edge-fw"] = &fakeNet{version: "7.2.5", config: "config system admin\n set password ENC abc\nend\n"}
	f.factory.nets["core-sw"] = &fakeNet{version: "17.9.4a", config: "hostname core-sw\n", manual: true}
	fw, err := f.s.CreateTarget(ctx, f.tenant, f.alice, NewTarget{Kind: KindFortiGate, Role: "firewall", Name: "edge-fw",
		Address: "10.0.0.1", Secret: "api-token-1"})
	if err != nil {
		t.Fatal(err)
	}
	sw, err := f.s.CreateTarget(ctx, f.tenant, f.alice, NewTarget{Kind: KindIOSXE, Role: "switch", Name: "core-sw",
		Address: "10.0.0.2", Config: TargetConfig{Username: "netops"}, Secret: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if fw, err = f.s.RefreshTarget(ctx, f.tenant, f.alice, fw.ID); err != nil || fw.Version != "7.2.5" || f.factory.gotSecret != "api-token-1" {
		t.Fatalf("refresh = %+v %v", fw, err)
	}
	f.s.UpsertAdvisories(ctx, f.tenant, f.alice, []Advisory{{Product: "fortios", Platform: "7.2", FixedIn: "7.2.6",
		CVEs: []string{"CVE-2024-21762"}, Severity: "critical"}}, "catalogue")
	sum, err := f.s.Summary(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range sum {
		if c.Category == CatNetwork && (c.Vulnerable != 1 || c.Critical != 1 || c.Unknown != 1) {
			t.Fatalf("network summary = %+v", c)
		}
	}

	c, err := f.s.RequestChange(ctx, f.tenant, f.alice, NewChange{Category: CatNetwork, Title: "FortiOS 7.2.6",
		TargetVersion: "7.2.6", TargetIDs: []uuid.UUID{fw.ID}, WindowID: f.open, Recovery: VendorRecovery(KindFortiGate),
		Reason: "CVE-2024-21762 actively exploited"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.DeleteTarget(ctx, f.tenant, f.alice, fw.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("deleting a device an open change names = %v", err)
	}
	f.s.Decide(ctx, f.tenant, f.bob, c.ID, true, "")
	for i := 0; i < 6 && c.Status != StatusSucceeded; i++ {
		c, _ = f.s.Advance(ctx, f.tenant, c.ID)
	}
	if c.Status != StatusSucceeded {
		t.Fatalf("network change = %s %q", c.Status, c.Error)
	}
	diff := c.Plan[3]
	if !strings.Contains(diff.Message, "1 lines added") || strings.Contains(strings.Join(diff.Diff, ""), "ENC abc") {
		t.Fatalf("diff step = %+v", diff)
	}
	backups, _ := f.s.ListBackups(ctx, f.tenant, fw.ID)
	if len(backups) != 2 || backups[0].ChangeID == nil {
		t.Fatalf("backups = %+v", backups)
	}
	if fw, _ = f.s.GetTarget(ctx, f.tenant, fw.ID); fw.Version != "7.2.6" {
		t.Fatalf("version after = %s", fw.Version)
	}

	// IOS-XE: the upgrade is a guided manual step; the operator confirms,
	// and the version is read back before the change goes on.
	c, err = f.s.RequestChange(ctx, f.tenant, f.alice, NewChange{Category: CatNetwork, Title: "IOS-XE 17.12.1",
		TargetVersion: "17.12.1", TargetIDs: []uuid.UUID{sw.ID}, WindowID: f.open, Recovery: VendorRecovery(KindIOSXE),
		Reason: "CVE-2023-20198 web UI"})
	if err != nil {
		t.Fatal(err)
	}
	f.s.Decide(ctx, f.tenant, f.bob, c.ID, true, "")
	c, _ = f.s.Advance(ctx, f.tenant, c.ID)
	st := c.Plan[c.CurrentStep]
	if c.Status != StatusWaiting || st.Op != "upgrade" || st.State != StateOperator || len(st.Instructions) == 0 {
		t.Fatalf("manual step = %s %+v", c.Status, st)
	}
	c, _ = f.s.Continue(ctx, f.tenant, f.bob, c.ID, "installed")
	if c.Status != StatusRunning || c.Plan[c.CurrentStep].Op != "upgrade" {
		t.Fatalf("after confirming without the new version = %s %+v", c.Status, c.Plan[c.CurrentStep])
	}
	f.factory.nets["core-sw"].version = "17.12.1"
	for i := 0; i < 4 && c.Status != StatusSucceeded; i++ {
		c, _ = f.s.Advance(ctx, f.tenant, c.ID)
	}
	if c.Status != StatusSucceeded {
		t.Fatalf("ios-xe change = %s %q", c.Status, c.Error)
	}
}
