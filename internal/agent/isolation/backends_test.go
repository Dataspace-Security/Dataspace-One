package isolation

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// fakeRun records every command and answers from a table. Nothing is ever
// executed: these tests must never touch the firewall of the machine they
// run on.
type fakeRun struct {
	calls  []string
	stdins []string
	answer func(name string, args []string) ([]byte, error)
}

func (f *fakeRun) run(_ context.Context, name string, args []string, stdin []byte) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.stdins = append(f.stdins, string(stdin))
	if f.answer != nil {
		return f.answer(name, args)
	}
	return nil, nil
}

func samplePlan() Plan {
	return Plan{
		Allow: []Endpoint{
			{Prefix: netip.MustParsePrefix("203.0.113.10/32"), Port: 443, Why: "control plane"},
			{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Why: "idp"},
			{Prefix: netip.MustParsePrefix("2001:db8::5/128"), Port: 443, Why: "control plane"},
		},
		Resolvers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
	}
}

func TestNFTScriptCutsEverythingButThePlan(t *testing.T) {
	s := NFTScript(samplePlan())
	for _, want := range []string{
		"table inet dssone_isolation\ndelete table inet dssone_isolation\ntable inet dssone_isolation {",
		"type filter hook input priority -10; policy drop;",
		"type filter hook output priority -10; policy drop;",
		"type filter hook forward priority -10; policy drop;",
		`oif "lo" accept`,
		"meta l4proto ipv6-icmp accept",
		// Replies only from an allowed endpoint, on a connection it opened.
		"ip saddr 203.0.113.10/32 tcp sport 443 ct state established accept",
		"ip saddr 192.0.2.53 udp sport 53 ct state established accept",
		"udp sport 68 udp dport 67 accept",
		"ip daddr 203.0.113.10/32 tcp dport 443 accept",
		"ip daddr 203.0.113.10/32 udp dport 443 accept",
		"ip6 daddr 2001:db8::5/128 tcp dport 443 accept",
		"ip daddr 198.51.100.0/24 accept",
		"ip saddr 198.51.100.0/24 accept",
		"ip daddr 192.0.2.53 udp dport 53 accept",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("nft script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "udp dport 53 accept\n\t\ttcp dport 53 accept") {
		t.Error("DNS to any resolver was allowed without AnyDNS")
	}
	p := samplePlan()
	p.AnyDNS = true
	if !strings.Contains(NFTScript(p), "\t\tudp dport 53 accept\n") {
		t.Error("AnyDNS did not open port 53")
	}
	// A port-limited endpoint is not reachable inbound, except for replies.
	if strings.Contains(s, "saddr 203.0.113.10/32 accept") {
		t.Error("a port-limited exception was opened for inbound connections")
	}
	// A connection opened before the isolation does not survive it: no
	// blanket accept for established traffic.
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ct state established") {
			t.Errorf("blanket established accept: %q", line)
		}
	}
}

func TestNFTBackendIsOneTransactionAndRemovalIsIdempotent(t *testing.T) {
	f := &fakeRun{}
	b := &nftBackend{run: f.run}
	if err := b.Apply(context.Background(), samplePlan()); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || f.calls[0] != "nft -f -" || !strings.Contains(f.stdins[0], "policy drop") {
		t.Fatalf("apply ran %v", f.calls)
	}
	f.answer = func(string, []string) ([]byte, error) {
		return []byte("Error: No such file or directory"), errors.New("exit status 1")
	}
	if err := b.Remove(context.Background()); err != nil {
		t.Fatalf("removing an absent table: %v", err)
	}
	f.answer = func(string, []string) ([]byte, error) { return []byte("Operation not permitted"), errors.New("exit 1") }
	if err := b.Remove(context.Background()); err == nil {
		t.Fatal("a real removal failure was swallowed")
	}
}

func TestIPTablesFallback(t *testing.T) {
	v4 := strings.Join(flatten(IPTablesApply(samplePlan(), false)), "\n")
	for _, want := range []string{
		"-N DSSONE-ISO-OUT", "-F DSSONE-ISO-OUT",
		"-A DSSONE-ISO-OUT -d 203.0.113.10/32 -p tcp --dport 443 -j ACCEPT",
		"-A DSSONE-ISO-OUT -d 198.51.100.0/24 -j ACCEPT",
		"-A DSSONE-ISO-IN -s 198.51.100.0/24 -j ACCEPT",
		"-A DSSONE-ISO-OUT -d 192.0.2.53 -p udp --dport 53 -j ACCEPT",
		"-A DSSONE-ISO-OUT -j DROP", "-A DSSONE-ISO-IN -j DROP",
		"-I INPUT 1 -j DSSONE-ISO-IN", "-I OUTPUT 1 -j DSSONE-ISO-OUT",
		"-A DSSONE-ISO-IN -s 203.0.113.10/32 -p tcp --sport 443 -m conntrack --ctstate ESTABLISHED -j ACCEPT",
	} {
		if !strings.Contains(v4, want) {
			t.Errorf("iptables lacks %q", want)
		}
	}
	if strings.Contains(v4, "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT") {
		t.Error("a blanket established accept keeps connections from before the isolation")
	}
	if strings.Contains(v4, "2001:db8") {
		t.Error("an IPv6 address went to iptables")
	}
	v6 := strings.Join(flatten(IPTablesApply(samplePlan(), true)), "\n")
	if !strings.Contains(v6, "-d 2001:db8::5/128 -p tcp --dport 443") || strings.Contains(v6, "203.0.113") {
		t.Errorf("ip6tables rules wrong:\n%s", v6)
	}

	// First apply: the chains do not exist and there is no jump to delete;
	// a re-apply: the chains exist. Neither is a failure.
	f := &fakeRun{answer: func(_ string, args []string) ([]byte, error) {
		switch args[0] {
		case "-N":
			return []byte("iptables: Chain already exists."), errors.New("exit 1")
		case "-D":
			return []byte("iptables: Bad rule (does a matching rule exist in that chain?)."), errors.New("exit 1")
		}
		return nil, nil
	}}
	b := &iptablesBackend{run: f.run, v6: true}
	if err := b.Apply(context.Background(), samplePlan()); err != nil {
		t.Fatal(err)
	}
	if err := b.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !contains(f.calls, "ip6tables -X DSSONE-ISO-OUT") {
		t.Error("ip6tables chains were not removed")
	}
}

func TestBackendSelection(t *testing.T) {
	has := func(names ...string) LookPath {
		return func(n string) bool { return contains(names, n) }
	}
	for _, c := range []struct {
		goos string
		look LookPath
		want string
	}{
		{"linux", has("nft", "iptables"), "nftables"},
		{"linux", has("iptables"), "iptables"},
		{"windows", has(), "windows-firewall"},
		{"darwin", has(), "pf"},
	} {
		b, err := NewBackend(c.goos, (&fakeRun{}).run, c.look, nil)
		if err != nil || b.Name() != c.want {
			t.Errorf("%s: got %v %v, want %s", c.goos, b, err, c.want)
		}
	}
	if _, err := NewBackend("linux", nil, has(), nil); err == nil {
		t.Error("linux with no firewall tool picked a backend")
	}
	if _, err := NewBackend("plan9", nil, has(), nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("plan9: %v", err)
	}
}

func TestRemoveAllTriesEveryLinuxBackend(t *testing.T) {
	f := &fakeRun{}
	if err := RemoveAll(context.Background(), "linux", f.run, func(string) bool { return true }, nil); err != nil {
		t.Fatal(err)
	}
	if !contains(f.calls, "nft delete table inet dssone_isolation") || !contains(f.calls, "iptables -X DSSONE-ISO-IN") {
		t.Errorf("calls: %v", f.calls)
	}
	f = &fakeRun{}
	_ = RemoveAll(context.Background(), "windows", f.run, nil, nil)
	if len(f.calls) != 2 || !strings.HasSuffix(f.calls[1], "delete rule name="+WindowsRuleName) ||
		!strings.HasSuffix(f.calls[0], "delete rule name="+WindowsRuleName+"-Next") {
		t.Errorf("windows calls: %v", f.calls)
	}
}

func TestComplementRanges(t *testing.T) {
	p := func(s ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, x := range s {
			out = append(out, netip.MustParsePrefix(x))
		}
		return out
	}
	cases := []struct {
		keep []netip.Prefix
		v6   bool
		want string
	}{
		{nil, false, "0.0.0.0-255.255.255.255"},
		{p("10.0.0.5/32"), false, "0.0.0.0-10.0.0.4,10.0.0.6-255.255.255.255"},
		{p("10.0.0.0/24", "10.0.0.128/25"), false, "0.0.0.0-9.255.255.255,10.0.1.0-255.255.255.255"},
		{p("0.0.0.0/32", "255.255.255.255/32"), false, "0.0.0.1-255.255.255.254"},
		{p("10.0.0.1/32", "10.0.0.2/32"), false, "0.0.0.0-10.0.0.0,10.0.0.3-255.255.255.255"},
		{p("10.0.0.3/32", "10.0.0.1/32"), false, "0.0.0.0-10.0.0.0,10.0.0.2,10.0.0.4-255.255.255.255"},
		{p("0.0.0.0/0"), false, ""},
		{p("2001:db8::5/128", "10.0.0.1/32"), true,
			"::-2001:db8::4,2001:db8::6-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
	}
	for _, c := range cases {
		if got := strings.Join(ComplementRanges(c.keep, c.v6), ","); got != c.want {
			t.Errorf("complement of %v (v6=%v) = %q, want %q", c.keep, c.v6, got, c.want)
		}
	}
}

func TestPortComplement(t *testing.T) {
	if got := PortComplement([]int{67, 68, 546, 547}); got != "1-66,69-545,548-65535" {
		t.Errorf("got %q", got)
	}
	if got := PortComplement([]int{53, 67, 68}); got != "1-52,54-66,69-65535" {
		t.Errorf("got %q", got)
	}
	if got := PortComplement(nil); got != "" {
		t.Errorf("no ports open should mean no restriction, got %q", got)
	}
	if got := PortComplement([]int{1, 65535}); got != "2-65534" {
		t.Errorf("got %q", got)
	}
}

func TestNetshRules(t *testing.T) {
	rules := NetshRules(samplePlan())
	if len(rules) != 6 {
		t.Fatalf("want TCP, UDP and ICMPv4 in both directions, got %d rules", len(rules))
	}
	joined := strings.Join(flatten(rules), "\n")
	for _, want := range []string{
		"name=" + WindowsRuleName, "action=block", "dir=out", "dir=in", "protocol=ICMPv4",
		"remoteport=1-66,69-545,548-65535",
		"0.0.0.0-126.255.255.255,128.0.0.0-", // loopback is never blocked
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("netsh rules lack %q", want)
		}
	}
	for _, r := range rules {
		for _, a := range r {
			if strings.HasPrefix(a, "remoteip=") &&
				(strings.Contains(a, "203.0.113.10,") || strings.Contains(a, "-203.0.113.10,")) {
				t.Errorf("the control plane is inside a block range: %s", a)
			}
		}
		if contains(r, "protocol=ICMPv6") {
			t.Error("ICMPv6 must not be blocked")
		}
	}
	// The control plane's neighbours are blocked, it is not.
	if !strings.Contains(joined, "203.0.113.9,203.0.113.11-") && !strings.Contains(joined, "-203.0.113.9,203.0.113.11-") {
		t.Errorf("the complement does not skip exactly the control plane:\n%s", joined)
	}
	p := samplePlan()
	p.AnyDNS = true
	if j := strings.Join(flatten(NetshRules(p)), "\n"); !strings.Contains(j, "remoteport=1-52,54-65535") {
		t.Error("AnyDNS did not leave TCP 53 open")
	}
}

func TestWindowsBackendRefusesWithFirewallOff(t *testing.T) {
	f := &fakeRun{answer: func(_ string, args []string) ([]byte, error) {
		if contains(args, "state") {
			return []byte("Domain Profile Settings:\n-----\nState                                 ON\n\nPrivate Profile Settings:\nState                                 OFF\n"), nil
		}
		return nil, nil
	}}
	err := (&windowsBackend{run: f.run}).Apply(context.Background(), samplePlan())
	if err == nil || !strings.Contains(err.Error(), "off for 1 profile") {
		t.Fatalf("got %v", err)
	}
	if len(f.calls) != 1 {
		t.Errorf("rules were written with the firewall off: %v", f.calls)
	}
	if FirewallProfilesOff("Zustand  EIN\n") != 0 {
		t.Error("an unreadable (localised) line was counted as off")
	}

	f = &fakeRun{answer: func(_ string, args []string) ([]byte, error) {
		if contains(args, "delete") {
			return []byte("No rules match the specified criteria."), errors.New("exit 1")
		}
		return []byte("State ON\n"), nil
	}}
	if err := (&windowsBackend{run: f.run}).Apply(context.Background(), samplePlan()); err != nil {
		t.Fatal(err)
	}
	// State, clear staging, six rules under the staging name, delete the old
	// set, rename: the old rules stay until the new ones are in.
	if len(f.calls) != 4+6 {
		t.Fatalf("calls: %v", f.calls)
	}
	if !strings.Contains(f.calls[2], "name="+WindowsRuleName+"-Next") ||
		!strings.Contains(f.calls[8], "delete rule name="+WindowsRuleName) ||
		!strings.Contains(f.calls[9], "set rule name="+WindowsRuleName+"-Next new name="+WindowsRuleName) {
		t.Errorf("re-apply order: %v", f.calls)
	}
	// A failure while writing the new set leaves the old one in force.
	f = &fakeRun{answer: func(_ string, args []string) ([]byte, error) {
		if contains(args, "add") {
			return []byte("The parameter is incorrect."), errors.New("exit 1")
		}
		return []byte("State ON\n"), nil
	}}
	if err := (&windowsBackend{run: f.run}).Apply(context.Background(), samplePlan()); err == nil {
		t.Fatal("a failed add was not reported")
	}
	for _, c := range f.calls {
		if strings.Contains(c, "delete rule name="+WindowsRuleName+" ") || strings.HasSuffix(c, "delete rule name="+WindowsRuleName) {
			t.Errorf("the old rules were deleted although the new ones failed: %v", f.calls)
		}
	}
}

func TestPF(t *testing.T) {
	rules := PFRules(samplePlan())
	for _, want := range []string{
		"pass quick on lo0 all",
		"pass out quick proto { tcp udp } from any to 203.0.113.10/32 port 443",
		"pass out quick from any to 198.51.100.0/24",
		"pass in quick from 198.51.100.0/24 to any",
		"pass out quick proto { tcp udp } from any to 192.0.2.53 port 53",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("pf rules lack %q", want)
		}
	}
	if !strings.HasSuffix(rules, "block drop quick all\n") {
		t.Error("the anchor does not end in a block")
	}
	if PFTokenFrom("pf enabled\nToken : 1234567890\n") != "1234567890" {
		t.Error("token not read")
	}

	f := &fakeRun{answer: func(_ string, args []string) ([]byte, error) {
		switch {
		case contains(args, "-E"):
			return []byte("No ALTQ support in kernel\npf enabled\nToken : 42\n"), nil
		case contains(args, "rules"):
			return []byte(`anchor "com.apple/*" all`), nil
		}
		return nil, nil
	}}
	tok := &memTokens{}
	b := &pfBackend{run: f.run, tokens: tok}
	if err := b.Apply(context.Background(), samplePlan()); err != nil {
		t.Fatal(err)
	}
	if tok.PFToken() != "42" || !contains(f.calls, "pfctl -a "+PFAnchor+" -f -") {
		t.Fatalf("token %q calls %v", tok.PFToken(), f.calls)
	}
	// A re-apply does not take a second reference.
	_ = b.Apply(context.Background(), samplePlan())
	n := 0
	for _, c := range f.calls {
		if c == "pfctl -E" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("pf enabled %d times", n)
	}
	// Connections from before the isolation are killed once, at the start.
	kills := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "pfctl -k ") {
			kills++
		}
	}
	if kills != 2 {
		t.Errorf("states killed %d times (v4 and v6 once each expected): %v", kills, f.calls)
	}
	if err := b.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !contains(f.calls, "pfctl -X 42") || tok.PFToken() != "" {
		t.Errorf("release did not return the token: %v", f.calls)
	}
}

func TestPlan(t *testing.T) {
	targets, err := ControlPlaneTargets("https://agents.example.com:8443", "proxy.corp:3128")
	if err != nil || len(targets) != 2 || targets[0].Port != 8443 || targets[1].Host != "proxy.corp" || targets[1].Port != 3128 {
		t.Fatalf("targets %+v %v", targets, err)
	}
	if ts, _ := ControlPlaneTargets("https://agents.example.com", "none"); len(ts) != 1 || ts[0].Port != 443 {
		t.Fatalf("targets %+v", ts)
	}
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "agents.example.com":
			return []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("::ffff:203.0.113.10")}, nil
		case "proxy.corp":
			return []netip.Addr{netip.MustParseAddr("10.1.1.1")}, nil
		case "login.idp.example":
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}
		return nil, errors.New("no such host")
	}
	order := protocol.IsolationOrder{Allow: []protocol.IsolationAllow{
		{Host: "login.idp.example", Port: 443, Note: "IdP"},
		{Host: "10.20.0.0/16"},
		{Host: "updates.gone.example"},
		{Host: "[2001:db8::1]"},
	}}
	plan, err := BuildPlan(context.Background(), order, targets,
		[]netip.Addr{netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("192.0.2.53")}, resolve, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range plan.Allow {
		got = append(got, e.String())
	}
	want := "10.1.1.1/32:3128 10.20.0.0/16 198.51.100.7/32:443 2001:db8::1/128 203.0.113.10/32:8443"
	if strings.Join(got, " ") != want {
		t.Errorf("allow = %q\nwant    %q", strings.Join(got, " "), want)
	}
	if len(plan.Unresolved) != 1 || plan.Unresolved[0] != "updates.gone.example" {
		t.Errorf("unresolved %v", plan.Unresolved)
	}
	if len(plan.Resolvers) != 1 || plan.Resolvers[0].String() != "192.0.2.53" {
		t.Errorf("resolvers %v (the loopback stub needs no rule)", plan.Resolvers)
	}

	// While isolated, the lookup itself may fail: the last addresses hold.
	dead := func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("timeout") }
	again, err := BuildPlan(context.Background(), order, targets, nil, dead, &plan)
	if err != nil {
		t.Fatalf("re-plan with DNS gone: %v", err)
	}
	if len(again.Allow) != len(plan.Allow) {
		t.Errorf("re-plan lost addresses: %v", again.Allow)
	}
	// With nothing to fall back on, an unresolvable control plane refuses.
	if _, err := BuildPlan(context.Background(), order, targets, nil, dead, nil); !errors.Is(err, ErrNoControlPlane) {
		t.Errorf("got %v, want ErrNoControlPlane", err)
	}
}

func TestParseResolvConf(t *testing.T) {
	got := ParseResolvConf("# comment\nnameserver 10.0.0.2\nnameserver fe80::1%eth0\nsearch corp\nnameserver bogus\n")
	if len(got) != 2 || got[0].String() != "10.0.0.2" || got[1].String() != "fe80::1" {
		t.Errorf("got %v", got)
	}
}

func flatten(cmds [][]string) []string {
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		out = append(out, strings.Join(c, " "))
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
