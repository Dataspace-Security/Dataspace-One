package isolation

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// The control plane and the proxy the agent rides to it stay reachable while
// a device is isolated so a release can get through. They must stay
// reachable for the agent only: a proxy any program can use is the whole
// internet, which is no isolation at all.

const agentUnit = "system.slice/DataspaceDLPAgent.service"

// proxyPlan is a plan the way BuildPlan makes one for a device behind a
// corporate proxy: control plane and proxy for the agent, one exception for
// everyone.
func proxyPlan(self Self) Plan {
	return Plan{
		Allow: []Endpoint{
			{Prefix: netip.MustParsePrefix("10.1.1.1/32"), Port: 3128, Why: "proxy", AgentOnly: true},
			{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Why: "idp"},
			{Prefix: netip.MustParsePrefix("2001:db8::5/128"), Port: 443, Why: "control plane", AgentOnly: true},
			{Prefix: netip.MustParsePrefix("203.0.113.10/32"), Port: 443, Why: "control plane", AgentOnly: true},
		},
		Resolvers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Self:      self,
	}
}

func TestBuildPlanKeepsTheControlPathForTheAgentOnly(t *testing.T) {
	targets, err := ControlPlaneTargets("https://agents.example.com", "proxy.corp:3128")
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "agents.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		case "proxy.corp":
			return []netip.Addr{netip.MustParseAddr("10.1.1.1")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	order := protocol.IsolationOrder{Allow: []protocol.IsolationAllow{{Host: "198.51.100.0/24"}}}
	plan, err := BuildPlan(context.Background(), order, targets, nil, resolve, nil)
	if err != nil {
		t.Fatal(err)
	}
	only := map[string]bool{}
	for _, e := range plan.Allow {
		only[e.String()] = e.AgentOnly
	}
	if !only["10.1.1.1/32:3128"] || !only["203.0.113.10/32:443"] || only["198.51.100.0/24"] {
		t.Fatalf("agent-only = %v", only)
	}

	// The addresses kept from the last plan while DNS is down stay agent-only.
	dead := func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("timeout") }
	again, err := BuildPlan(context.Background(), order, targets, nil, dead, &plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range again.Allow {
		if (e.Why == "proxy" || e.Why == "control plane") && !e.AgentOnly {
			t.Errorf("re-plan opened %s to every program", e)
		}
	}

	// An administrator who lists the proxy itself as an exception means it
	// for every program.
	order.Allow = append(order.Allow, protocol.IsolationAllow{Host: "10.1.1.1", Port: 3128})
	plan, err = BuildPlan(context.Background(), order, targets, nil, resolve, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range plan.Allow {
		if e.String() == "10.1.1.1/32:3128" && e.AgentOnly {
			t.Error("the administrator's own exception for the proxy was narrowed to the agent")
		}
	}
}

// outLines are the output chain's rules in an nft script.
func outLines(script string) []string {
	_, out, _ := strings.Cut(script, "chain output {")
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

func TestNFTKeepsTheProxyForTheAgentCgroup(t *testing.T) {
	s := NFTScript(proxyPlan(Self{UID: 0, Cgroup: agentUnit}))
	cg := `socket cgroupv2 level 2 "system.slice/DataspaceDLPAgent.service"`
	for _, want := range []string{
		"ip daddr 10.1.1.1/32 tcp dport 3128 " + cg + " accept",
		"ip daddr 10.1.1.1/32 udp dport 3128 " + cg + " accept",
		"ip daddr 203.0.113.10/32 tcp dport 443 " + cg + " accept",
		"ip6 daddr 2001:db8::5/128 tcp dport 443 " + cg + " accept",
		// The administrator's exception is for everyone.
		"ip daddr 198.51.100.0/24 accept",
		// A reply from the proxy, on a connection only the agent could open.
		"ip saddr 10.1.1.1/32 tcp sport 3128 ct state established accept",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("nft script lacks %q:\n%s", want, s)
		}
	}
	// No other accept reaches the proxy or the control plane: the rest of
	// the device falls to the chain's drop policy.
	for _, l := range outLines(s) {
		if (strings.Contains(l, "10.1.1.1") || strings.Contains(l, "203.0.113.10") || strings.Contains(l, "2001:db8::5")) &&
			!strings.Contains(l, cg) {
			t.Errorf("an output rule reaches the control path for every program: %q", l)
		}
	}

	// No cgroup to match: the agent's user, and the scope says so.
	s = NFTScript(proxyPlan(Self{UID: 0}))
	if !strings.Contains(s, "ip daddr 10.1.1.1/32 tcp dport 3128 meta skuid 0 accept") || strings.Contains(s, "cgroupv2") {
		t.Errorf("uid-scoped nft script:\n%s", s)
	}
}

func TestNFTBackendFallsBackToTheAgentUserAndSaysSo(t *testing.T) {
	f := &fakeRun{}
	b := &nftBackend{run: f.run}
	if err := b.Apply(context.Background(), proxyPlan(Self{UID: 0, Cgroup: agentUnit})); err != nil {
		t.Fatal(err)
	}
	if b.Scope() != protocol.IsolationScopeAgent || len(f.calls) != 1 {
		t.Fatalf("scope %q, calls %v", b.Scope(), f.calls)
	}

	// An nft (or kernel) that cannot match a cgroup v2 path.
	f = &fakeRun{}
	f.answer = func(string, []string) ([]byte, error) {
		if strings.Contains(f.stdins[len(f.stdins)-1], "cgroupv2") {
			return []byte("Error: syntax error, unexpected cgroupv2"), errors.New("exit status 1")
		}
		return nil, nil
	}
	b = &nftBackend{run: f.run}
	if err := b.Apply(context.Background(), proxyPlan(Self{UID: 0, Cgroup: agentUnit})); err != nil {
		t.Fatal(err)
	}
	if len(f.stdins) != 2 || !strings.Contains(f.stdins[1], "meta skuid 0 accept") {
		t.Fatalf("fallback wrote %q", f.stdins)
	}
	if b.Scope() != protocol.IsolationScopeRoot {
		t.Errorf("scope after the uid fallback = %q, want root", b.Scope())
	}

	// Both fail: an error, never a silent unscoped rule.
	f = &fakeRun{answer: func(string, []string) ([]byte, error) { return nil, errors.New("exit status 1") }}
	b = &nftBackend{run: f.run}
	if err := b.Apply(context.Background(), proxyPlan(Self{UID: 0, Cgroup: agentUnit})); err == nil {
		t.Fatal("a failed apply was swallowed")
	}
	for _, in := range f.stdins {
		for _, l := range outLines(in) {
			if strings.Contains(l, "10.1.1.1") && !strings.Contains(l, "cgroupv2") && !strings.Contains(l, "skuid") {
				t.Errorf("an unscoped proxy rule was tried: %q", l)
			}
		}
	}
}

func TestIPTablesKeepsTheProxyForTheAgent(t *testing.T) {
	v4 := strings.Join(flatten(IPTablesApply(proxyPlan(Self{UID: 0, Cgroup: agentUnit}), false)), "\n")
	for _, want := range []string{
		"-A DSSONE-ISO-OUT -d 10.1.1.1/32 -p tcp --dport 3128 -m cgroup --path system.slice/DataspaceDLPAgent.service -j ACCEPT",
		"-A DSSONE-ISO-OUT -d 203.0.113.10/32 -p tcp --dport 443 -m cgroup --path system.slice/DataspaceDLPAgent.service -j ACCEPT",
		"-A DSSONE-ISO-OUT -d 198.51.100.0/24 -j ACCEPT",
		"-A DSSONE-ISO-OUT -j DROP",
	} {
		if !strings.Contains(v4, want) {
			t.Errorf("iptables lacks %q:\n%s", want, v4)
		}
	}
	for _, l := range strings.Split(v4, "\n") {
		if strings.HasPrefix(l, "-A DSSONE-ISO-OUT -d 10.1.1.1/32") && !strings.Contains(l, "-m cgroup") {
			t.Errorf("an output rule reaches the proxy for every program: %q", l)
		}
	}
	v6 := strings.Join(flatten(IPTablesApply(proxyPlan(Self{UID: 0}), true)), "\n")
	if !strings.Contains(v6, "-A DSSONE-ISO-OUT -d 2001:db8::5/128 -p tcp --dport 443 -m owner --uid-owner 0 -j ACCEPT") {
		t.Errorf("uid-scoped ip6tables:\n%s", v6)
	}

	// No xt_cgroup: the whole set is written again by uid, and said.
	f := &fakeRun{answer: func(_ string, args []string) ([]byte, error) {
		if contains(args, "cgroup") {
			return []byte("iptables: No chain/target/match by that name."), errors.New("exit 1")
		}
		return nil, nil
	}}
	b := &iptablesBackend{run: f.run}
	if err := b.Apply(context.Background(), proxyPlan(Self{UID: 0, Cgroup: agentUnit})); err != nil {
		t.Fatal(err)
	}
	if b.Scope() != protocol.IsolationScopeRoot || !contains(f.calls,
		"iptables -A DSSONE-ISO-OUT -d 10.1.1.1/32 -p tcp --dport 3128 -m owner --uid-owner 0 -j ACCEPT") {
		t.Errorf("scope %q calls %v", b.Scope(), f.calls)
	}
}

func TestPFKeepsTheProxyForTheAgentUser(t *testing.T) {
	rules := PFRules(proxyPlan(Self{UID: 0}))
	for _, want := range []string{
		"pass out quick proto { tcp udp } from any to 10.1.1.1/32 port 3128 user 0",
		"pass out quick proto { tcp udp } from any to 203.0.113.10/32 port 443 user 0",
		"pass out quick from any to 198.51.100.0/24",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("pf rules lack %q:\n%s", want, rules)
		}
	}
	for _, l := range strings.Split(rules, "\n") {
		if strings.Contains(l, "10.1.1.1") && !strings.HasSuffix(l, " user 0") {
			t.Errorf("a pf rule reaches the proxy for every user: %q", l)
		}
	}
	if !strings.HasSuffix(rules, "block drop quick all\n") {
		t.Error("everything else is not blocked")
	}
	f := &fakeRun{answer: func(_ string, args []string) ([]byte, error) {
		if contains(args, "rules") {
			return []byte(`anchor "com.apple/*" all`), nil
		}
		return nil, nil
	}}
	b := &pfBackend{run: f.run, tokens: &memTokens{}}
	if err := b.Apply(context.Background(), proxyPlan(Self{UID: 0})); err != nil {
		t.Fatal(err)
	}
	if b.Scope() != protocol.IsolationScopeRoot {
		t.Errorf("pf scope = %q: every root process can still use the proxy, and it must say so", b.Scope())
	}
}

// Windows Firewall cannot exempt one program from a block rule, so the netsh
// rules leave the control path open to all programs; until WFP filters scope
// it (wfp_test.go) the backend says so instead of passing that off as
// isolated.
func TestWindowsSaysTheControlPathIsOpenToEveryProgram(t *testing.T) {
	if s := (&windowsBackend{}).Scope(); s != protocol.IsolationScopeAll {
		t.Fatalf("windows scope = %q", s)
	}
	joined := strings.Join(flatten(NetshRules(proxyPlan(Self{UID: -1}))), "\n")
	if strings.Contains(joined, "action=allow") || strings.Contains(joined, "program=") {
		t.Errorf("netsh rules changed shape:\n%s", joined)
	}
}

func TestServiceCgroup(t *testing.T) {
	all := func(string) bool { return true }
	cases := []struct {
		in     string
		exists func(string) bool
		want   string
	}{
		{"0::/system.slice/DataspaceDLPAgent.service\n", all, agentUnit},
		// Hybrid hierarchy: v1 controllers plus a v2 line, but the unified
		// tree is not at /sys/fs/cgroup.
		{"12:pids:/system.slice/x.service\n0::/system.slice/DataspaceDLPAgent.service\n",
			func(p string) bool { return !strings.HasSuffix(p, "cgroup.controllers") }, ""},
		// Run by hand from a login session: the scope holds the person's
		// shell and everything they start.
		{"0::/user.slice/user-1000.slice/session-3.scope\n", all, ""},
		// The root cgroup (a container's own view) matches everything.
		{"0::/\n", all, ""},
		// A path nft would need quoting for.
		{"0::/system.slice/we\"ird.service\n", all, ""},
		{"0::/system.slice/x\\x2dy.service\n", all, ""},
		// A cgroup that is gone.
		{"0::/system.slice/DataspaceDLPAgent.service\n", func(p string) bool { return strings.HasSuffix(p, "cgroup.controllers") }, ""},
	}
	for _, c := range cases {
		if got := ServiceCgroup(c.in, c.exists); got != c.want {
			t.Errorf("ServiceCgroup(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if cgroupLevel(agentUnit) != 2 {
		t.Errorf("level %d", cgroupLevel(agentUnit))
	}
}

func TestTheReportAndStatusCarryTheScope(t *testing.T) {
	r := newRig(t)
	r.backend.scope = protocol.IsolationScopeRoot
	m := r.open()
	ctx := context.Background()
	res, err := m.Apply(ctx, r.doc(r.now, order("iso-1", r.now, r.now.Add(4*time.Hour))))
	if err != nil {
		t.Fatal(err)
	}
	if res.ControlPathScope != protocol.IsolationScopeRoot {
		t.Errorf("result scope %q", res.ControlPathScope)
	}
	if p := r.backend.applies[0]; p.Self.Cgroup != agentUnit {
		t.Errorf("the plan did not carry the agent's identity: %+v", p.Self)
	}
	r.mu.Lock()
	if len(r.reports) != 1 || r.reports[0].ControlPathScope != protocol.IsolationScopeRoot {
		t.Errorf("reports %+v", r.reports)
	}
	r.mu.Unlock()
	status, _ := os.ReadFile(filepath.Join(r.dir, StatusFile))
	if !strings.Contains(string(status), "Any program running as root") {
		t.Errorf("status file does not say the proxy is open to root: %q", status)
	}
	if st, err := ReadStatus(r.dir, r.pub, testDevice); err != nil || st.Scope != protocol.IsolationScopeRoot {
		t.Errorf("status %+v %v", st, err)
	}

	// A re-apply with the same scope says nothing new.
	r.now = r.now.Add(ReapplyInterval)
	if err := m.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if s := r.states(); strings.Join(s, ",") != "applied" {
		t.Errorf("reports %v", s)
	}
	// One whose scope moved is reported again, so the console keeps up.
	r.backend.mu.Lock()
	r.backend.scope = protocol.IsolationScopeAgent
	r.backend.mu.Unlock()
	r.now = r.now.Add(ReapplyInterval)
	if err := m.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reports) != 2 || r.reports[1].State != protocol.IsolationStateApplied ||
		r.reports[1].ControlPathScope != protocol.IsolationScopeAgent {
		t.Errorf("reports %+v", r.reports)
	}
}
