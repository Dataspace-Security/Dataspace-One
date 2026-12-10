package infrapatch

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"16.2", "16.3", -1},
		{"1:10.11.6-0+deb12u1", "10.11.6", 0},
		{"1.24.0-2ubuntu7", "1.24.1", -1},
		{"8.0.36-0ubuntu0.22.04.1", "8.0.35", 1},
		{"0xb6", "0xb8", -1},
		{"0x10", "0xf", 1},
		{"7.2", "7.2.0", 0},
		{"v7.2.6", "7.2.5", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestAdvisoryValidationAndMatching(t *testing.T) {
	a := Advisory{Product: "PostgreSQL", Platform: "16", FixedIn: "16.3", CVEs: []string{"cve-2024-4317", "CVE-2024-4317"}, Severity: "High"}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.Product != "postgresql" || len(a.CVEs) != 1 || a.Severity != "high" {
		t.Fatalf("normalised = %+v", a)
	}
	if !a.Affects("postgresql", "", "16.2") || a.Affects("postgresql", "", "16.3") || a.Affects("postgresql", "", "15.6") {
		t.Fatal("train matching")
	}
	for _, bad := range []Advisory{
		{Product: "nope", FixedIn: "1"},
		{Product: "nginx", FixedIn: ""},
		{Product: "nginx", FixedIn: "1.2", AffectedFrom: "1.3"},
		{Product: "microcode", FixedIn: "0xb8"},
		{Product: "nginx", FixedIn: "1.2", CVEs: []string{"CVE-1"}},
		{Product: "nginx", FixedIn: "1.2", URL: "http://example.com"},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestAssetsFromEndpointPrefersTheProductOverItsPackage(t *testing.T) {
	e := endpointRow{DeviceID: "d1", Host: "db1", Reboot: true, Items: []invItem{
		{Kind: "infra_db", ID: "postgresql", Name: "/usr/lib/postgresql/16/bin/postgres", Version: "16.2"},
		{Kind: "pkg", ID: "postgresql-16", Version: "16.1-1.pgdg22.04+1"},
		{Kind: "pkg", ID: "nginx", Version: "1.24.0-2ubuntu7"},
		{Kind: "pkg", ID: "intel-microcode", Version: "3.20231114.1ubuntu1"},
		{Kind: "microcode", ID: "GenuineIntel-6-140-1", Name: "i7-1185G7", Version: "0xb6"},
		{Kind: "pkg", ID: "bash", Version: "5.1"},
	}}
	assets := assetsFromEndpoint(e)
	by := map[string]Asset{}
	for _, a := range assets {
		by[a.Product] = a
	}
	if len(assets) != 3 {
		t.Fatalf("assets = %+v", assets)
	}
	if by["postgresql"].Version != "16.2" || by["postgresql"].Source != "agent" {
		t.Fatalf("postgresql = %+v", by["postgresql"])
	}
	if by["nginx"].Version != "1.24.0" || by["nginx"].Source != "package" || by["nginx"].Category != CatWeb {
		t.Fatalf("nginx = %+v", by["nginx"])
	}
	m := by["microcode"]
	if m.Platform != "GenuineIntel-6-140-1" || !strings.HasPrefix(m.Package, "intel-microcode") || !m.RebootPending {
		t.Fatalf("microcode = %+v", m)
	}

	advs := []Advisory{
		{Product: "microcode", Platform: "GenuineIntel-6-140-1", FixedIn: "0xb8", CVEs: []string{"CVE-2023-23583"}, Severity: "high"},
		{Product: "microcode", Platform: "AuthenticAMD-25-1-1", FixedIn: "0xa0011d1", Severity: "critical"},
		{Product: "nginx", FixedIn: "1.24.0", Severity: "medium"},
	}
	evaluate(&m, advs)
	if m.Status != "vulnerable" || m.FixedIn != "0xb8" || m.Severity != "high" || len(m.CVEs) != 1 {
		t.Fatalf("microcode evaluated = %+v", m)
	}
	n := by["nginx"]
	evaluate(&n, advs)
	if n.Status != "current" {
		t.Fatalf("nginx = %+v", n)
	}
	p := by["postgresql"]
	evaluate(&p, advs)
	if p.Status != "unknown" {
		t.Fatalf("postgresql with no catalogue entries = %+v", p)
	}
}

func TestDiffConfigsMasksSecretsAndSkipsTimestamps(t *testing.T) {
	before := "#conf_file_ver=1\nconfig system admin\n    set password ENC old\nend\nset hostname a\n"
	after := "#conf_file_ver=2\nconfig system admin\n    set password ENC new\nend\nset hostname b\nset timezone 04\n"
	d := DiffConfigs([]byte(before), []byte(after))
	if d.Added != 3 || d.Removed != 2 {
		t.Fatalf("diff = %+v", d)
	}
	joined := strings.Join(d.Lines, "\n")
	if strings.Contains(joined, "ENC new") || strings.Contains(joined, "ENC old") || !strings.Contains(joined, "<masked>") {
		t.Fatalf("secret leaked or not masked:\n%s", joined)
	}
	if strings.Contains(joined, "conf_file_ver") {
		t.Fatal("a volatile line counted as a change")
	}
}

func pins(ops ...string) map[string]*Pin {
	out := map[string]*Pin{}
	for _, op := range ops {
		out[op] = &Pin{ID: uuid.New(), Name: op, Version: 1, Digest: "d"}
	}
	return out
}

func kindsOf(steps []Step) string {
	var b []string
	for _, s := range steps {
		k := s.Kind
		if s.Op != "" {
			k += ":" + s.Op
		}
		b = append(b, k)
	}
	return strings.Join(b, " ")
}

// A database cluster is patched replicas first, one alone before the
// gate, then a declared failover, then the primary.
func TestDatabasePlanIsClusterAware(t *testing.T) {
	primary, r1, r2 := uuid.New(), uuid.New(), uuid.New()
	cl := Cluster{Product: "postgresql", Members: []Member{
		{DeviceID: primary, Role: RolePrimary}, {DeviceID: r2, Role: RoleReplica, Order: 2}, {DeviceID: r1, Role: RoleReplica, Order: 1}}}
	in := planInput{
		NewChange: NewChange{Category: CatDatabase, Product: "postgresql", TargetVersion: "16.3"},
		Cluster:   &cl,
		Devices:   map[uuid.UUID]deviceRef{primary: {Host: "pg-primary"}, r1: {Host: "pg-r1"}, r2: {Host: "pg-r2"}},
		Pins:      pins("precheck", "patch", "postcheck"),
	}
	if _, err := buildPlan(in); err == nil || !strings.Contains(err.Error(), "failover") {
		t.Fatalf("plan without a failover script = %v", err)
	}
	in.Pins = pins("precheck", "patch", "postcheck", "failover")
	steps, err := buildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	want := "script:precheck script:patch script:postcheck verify_version stage_gate " +
		"script:precheck script:patch script:postcheck verify_version " +
		"script:failover script:precheck script:patch script:postcheck verify_version"
	if got := kindsOf(steps); got != want {
		t.Fatalf("plan =\n%s\nwant\n%s", got, want)
	}
	if steps[0].Host != "pg-r1" || steps[5].Host != "pg-r2" || steps[9].Host != "pg-primary" || steps[13].Host != "pg-primary" {
		t.Fatalf("order = %s %s %s", steps[0].Host, steps[5].Host, steps[9].Host)
	}
	if steps[0].Stage != 0 || steps[5].Stage != 1 {
		t.Fatal("stages")
	}
}

func TestNetworkHypervisorAndWebPlans(t *testing.T) {
	fw1, fw2 := Target{ID: uuid.New(), Kind: KindFortiGate, Category: CatNetwork, Name: "fw1"}, Target{ID: uuid.New(), Kind: KindPANOS, Category: CatNetwork, Name: "fw2"}
	steps, err := buildPlan(planInput{NewChange: NewChange{Category: CatNetwork, TargetVersion: "7.2.6"}, Targets: []Target{fw1, fw2}})
	if err != nil {
		t.Fatal(err)
	}
	if got := kindsOf(steps); got != "network:backup_before network:upgrade network:backup_after network:diff stage_gate network:backup_before network:upgrade network:backup_after network:diff" {
		t.Fatalf("network plan = %s", got)
	}

	vc := Target{ID: uuid.New(), Kind: KindVCenter, Category: CatHypervisor, Name: "vc"}
	steps, err = buildPlan(planInput{NewChange: NewChange{Category: CatHypervisor, Product: "esxi", TargetVersion: "8.0.3", VCenterCluster: "domain-c8"}, Targets: []Target{vc}})
	if err != nil || kindsOf(steps) != "vlcm:check vlcm:apply vlcm:compliance" {
		t.Fatalf("esxi plan = %s %v", kindsOf(steps), err)
	}

	n1, n2 := uuid.New(), uuid.New()
	hv := Cluster{Product: "hyper-v", Members: []Member{{DeviceID: n1, Role: RoleNode}, {DeviceID: n2, Role: RoleNode, Order: 1}}}
	in := planInput{NewChange: NewChange{Category: CatHypervisor, Product: "hyper-v", TargetVersion: "10.0.20348.2340"}, Cluster: &hv,
		Devices: map[uuid.UUID]deviceRef{n1: {Host: "hv1"}, n2: {Host: "hv2"}}, Pins: pins("patch")}
	if _, err := buildPlan(in); err == nil {
		t.Fatal("Hyper-V plan without drain and resume accepted")
	}
	in.Pins = pins("drain", "patch", "resume")
	steps, err = buildPlan(in)
	if err != nil || !strings.HasPrefix(kindsOf(steps), "script:drain script:patch script:resume verify_version stage_gate script:drain") {
		t.Fatalf("hyper-v plan = %s %v", kindsOf(steps), err)
	}

	px := Target{ID: uuid.New(), Kind: KindProxmox, Category: CatHypervisor, Name: "pve"}
	pc := Cluster{Product: "proxmox-ve", Members: []Member{{DeviceID: n1, Role: RoleNode, Node: "pve1", MigrateTo: "pve2"}}}
	steps, err = buildPlan(planInput{NewChange: NewChange{Category: CatHypervisor, Product: "proxmox-ve", TargetVersion: "8.1.10"}, Cluster: &pc,
		Targets: []Target{px}, Devices: map[uuid.UUID]deviceRef{n1: {Host: "pve1"}}, Pins: pins("patch")})
	if err != nil || kindsOf(steps) != "proxmox:migrate script:patch verify_version" || steps[0].Arg != "pve1>pve2" {
		t.Fatalf("proxmox plan = %s %v", kindsOf(steps), err)
	}

	w := uuid.New()
	steps, err = buildPlan(planInput{NewChange: NewChange{Category: CatWeb, Product: "nginx", TargetVersion: "1.26.0", ProbeURL: "https://web1.lab/health", DeviceIDs: []uuid.UUID{w}},
		Devices: map[uuid.UUID]deviceRef{w: {Host: "web1"}}, Pins: pins("patch", "postcheck")})
	if err != nil || kindsOf(steps) != "script:patch script:postcheck http_probe verify_version" {
		t.Fatalf("web plan = %s %v", kindsOf(steps), err)
	}
}

func TestChangeValidationNeedsWindowRecoveryAndReason(t *testing.T) {
	ok := NewChange{Category: CatNetwork, Title: "FortiOS 7.2.6", TargetVersion: "7.2.6", WindowID: uuid.New(),
		Recovery: Recovery{Method: "Boot the alternate partition", Limitations: "Only if it holds the old image"},
		Reason:   "CVE-2024-21762 is exploited in the wild"}
	c := ok
	if err := validateChange(&c); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*NewChange){
		"no window":      func(n *NewChange) { n.WindowID = uuid.Nil },
		"no recovery":    func(n *NewChange) { n.Recovery.Method = "" },
		"no limitations": func(n *NewChange) { n.Recovery.Limitations = "" },
		"short reason":   func(n *NewChange) { n.Reason = "because" },
		"bad probe":      func(n *NewChange) { n.ProbeURL = "ftp://x" },
		"cred in probe":  func(n *NewChange) { n.ProbeURL = "https://u:p@x/" },
		"wrong product":  func(n *NewChange) { n.Product = "nginx" },
	} {
		c := ok
		mut(&c)
		if err := validateChange(&c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, k := range []string{KindFortiGate, KindPANOS, KindIOSXE, KindVCenter, KindProxmox} {
		r := VendorRecovery(k)
		if r.Method == "" || r.Limitations == "" {
			t.Errorf("%s declares no recovery or no limitations", k)
		}
	}
}
