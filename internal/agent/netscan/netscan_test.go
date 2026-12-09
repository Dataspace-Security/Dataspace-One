package netscan

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// fakeNet is a small LAN: machines by address, each with the ports it
// listens on, whether it answers echo, and its MAC. It records every probe,
// so a test can say what was (and was not) touched.
type fakeNet struct {
	ifaces   []netip.Prefix
	machines map[netip.Addr]fakeMachine
	noICMP   bool

	mu     sync.Mutex
	echoed []netip.Addr
	dialed []netip.Addr
	ports  map[int]bool
}

type fakeMachine struct {
	echo  bool
	ports []int
	mac   string
	name  string
}

func (f *fakeNet) Interfaces() ([]netip.Prefix, error) { return f.ifaces, nil }

func (f *fakeNet) Echo(_ context.Context, a netip.Addr, _ time.Duration) (bool, error) {
	if f.noICMP {
		return false, ErrNoICMP
	}
	f.mu.Lock()
	f.echoed = append(f.echoed, a)
	f.mu.Unlock()
	return f.machines[a].echo, nil
}

func (f *fakeNet) Dial(_ context.Context, a netip.Addr, port int, _ time.Duration) bool {
	f.mu.Lock()
	f.dialed = append(f.dialed, a)
	if f.ports == nil {
		f.ports = map[int]bool{}
	}
	f.ports[port] = true
	f.mu.Unlock()
	return slices.Contains(f.machines[a].ports, port)
}

// Neighbors is what the kernel's ARP table holds after the sweep: every
// machine that exists on a probed subnet, plus one outside it the device
// talked to some other way (it must not be reported).
func (f *fakeNet) Neighbors(context.Context) (map[netip.Addr]string, error) {
	out := map[netip.Addr]string{}
	for a, m := range f.machines {
		if m.mac != "" {
			out[a] = m.mac
		}
	}
	return out, nil
}

func (f *fakeNet) LookupAddr(_ context.Context, a netip.Addr) string { return f.machines[a].name }

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestPlanStaysOnTheDevicesOwnSubnetsAndAtMostASlash22(t *testing.T) {
	got := Plan([]netip.Prefix{
		netip.MustParsePrefix("10.20.30.40/16"),  // wide: the /22 around the address
		netip.MustParsePrefix("192.168.1.10/24"), // fits
		netip.MustParsePrefix("8.8.8.8/24"),      // public: never
		netip.MustParsePrefix("169.254.1.1/16"),  // link-local: never
		netip.MustParsePrefix("172.16.0.1/32"),   // point-to-point: nothing to find
		netip.MustParsePrefix("192.168.1.99/24"), // second address on the same /24
		netip.MustParsePrefix("100.64.10.10/24"), // CGNAT: private enough, but over budget
	})
	want := []netip.Prefix{netip.MustParsePrefix("10.20.28.0/22")}
	if !slices.Equal(got, want) {
		t.Fatalf("plan = %v, want %v (one /22 is the whole budget)", got, want)
	}
	got = Plan([]netip.Prefix{netip.MustParsePrefix("192.168.1.10/24"), netip.MustParsePrefix("100.64.10.10/24")})
	if len(got) != 2 {
		t.Fatalf("two /24s fit one run: %v", got)
	}
	total := 0
	for _, p := range got {
		if !protocol.ScanAllowedPrefix(p) {
			t.Fatalf("%v is not allowed", p)
		}
		total += protocol.PrefixSize(p)
	}
	if total > protocol.NetworkScanMaxAddresses {
		t.Fatalf("total %d over the cap", total)
	}
}

func TestRunFindsMachinesByEchoPortsAndARP(t *testing.T) {
	nw := &fakeNet{
		ifaces: []netip.Prefix{netip.MustParsePrefix("192.168.7.10/24"), netip.MustParsePrefix("203.0.113.5/24")},
		machines: map[netip.Addr]fakeMachine{
			mustAddr("192.168.7.1"):  {echo: true, mac: "AA:BB:CC:00:00:01", name: "gw.corp."},
			mustAddr("192.168.7.20"): {ports: []int{135, 445, 3389}, mac: "aa:bb:cc:00:00:20", name: "fin-lt-042.corp."},
			mustAddr("192.168.7.30"): {mac: "aa:bb:cc:00:00:30"},                               // drops echo, no ports: ARP alone
			mustAddr("192.168.7.10"): {echo: true, ports: []int{22}, mac: "aa:bb:cc:00:00:10"}, // this device
			mustAddr("10.9.9.9"):     {echo: true, mac: "aa:bb:cc:00:09:09"},                   // not on a scanned subnet
			mustAddr("192.168.7.40"): {ports: []int{8080}},                                     // only an unlisted port
		},
	}
	rep := Run(context.Background(), nw, protocol.NetworkScanSettings{RatePerSecond: 50}, Options{unlimited: true})
	if rep.Error != "" {
		t.Fatal(rep.Error)
	}
	if !slices.Equal(rep.Subnets, []string{"192.168.7.0/24"}) {
		t.Fatalf("subnets = %v", rep.Subnets)
	}
	if rep.Probed != 253 { // 254 hosts minus this device
		t.Fatalf("probed = %d", rep.Probed)
	}
	if !rep.ICMP {
		t.Fatal("echo worked, ICMP should be reported available")
	}
	byIP := map[string]protocol.ScannedHost{}
	for _, h := range rep.Hosts {
		byIP[h.IP] = h
	}
	if len(byIP) != 3 {
		t.Fatalf("hosts = %+v", rep.Hosts)
	}
	if h := byIP["192.168.7.20"]; !slices.Equal(h.OpenPorts, []int{135, 445, 3389}) || h.Hostname != "fin-lt-042.corp" || h.MAC != "aa:bb:cc:00:00:20" {
		t.Fatalf("windows box = %+v", h)
	}
	if h := byIP["192.168.7.1"]; !h.Echo || h.MAC != "aa:bb:cc:00:00:01" {
		t.Fatalf("gateway = %+v", h)
	}
	if h, ok := byIP["192.168.7.30"]; !ok || h.Echo || len(h.OpenPorts) != 0 {
		t.Fatalf("an ARP-only machine must be reported: %+v", h)
	}
	for _, a := range append(nw.echoed, nw.dialed...) {
		if !netip.MustParsePrefix("192.168.7.0/24").Contains(a) || a == mustAddr("192.168.7.10") || a == mustAddr("192.168.7.255") {
			t.Fatalf("probed %v: outside the device's subnet, its own address or broadcast", a)
		}
	}
	for p := range nw.ports {
		if !slices.Contains(protocol.NetworkScanPorts, p) {
			t.Fatalf("dialled port %d, which is not a listed management port", p)
		}
	}
}

func TestRunWithoutICMPStillUsesTCPAndARP(t *testing.T) {
	nw := &fakeNet{
		noICMP: true,
		ifaces: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/30")},
		machines: map[netip.Addr]fakeMachine{
			mustAddr("10.0.0.6"): {ports: []int{22}, mac: "aa:bb:cc:dd:ee:06"},
		},
	}
	rep := Run(context.Background(), nw, protocol.NetworkScanSettings{Ports: []int{22, 9999}}, Options{unlimited: true})
	if rep.ICMP {
		t.Fatal("ICMP was refused")
	}
	if len(rep.Hosts) != 1 || !slices.Equal(rep.Hosts[0].OpenPorts, []int{22}) {
		t.Fatalf("hosts = %+v", rep.Hosts)
	}
	for p := range nw.ports {
		if p != 22 {
			t.Fatalf("port %d is not a management port and must not be dialled", p)
		}
	}
}

func TestRunRespectsTheRateLimit(t *testing.T) {
	nw := &fakeNet{ifaces: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/29")}, machines: map[netip.Addr]fakeMachine{}}
	// 5 hosts x (1 echo + 1 port) = 10 probes at 20 a second: about half a
	// second. Without the limiter it would take microseconds.
	start := time.Now()
	Run(context.Background(), nw, protocol.NetworkScanSettings{RatePerSecond: 20, Ports: []int{22}}, Options{})
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Fatalf("10 probes at 20/s took %v: the limiter is not pacing", d)
	}
}

func TestRunCapsTheRateTheDocumentAsksFor(t *testing.T) {
	nw := &fakeNet{ifaces: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/29")}, machines: map[netip.Addr]fakeMachine{}}
	start := time.Now()
	// 10 000 a second is refused down to NetworkScanMaxRate (50): 10 probes
	// take at least ~180 ms.
	Run(context.Background(), nw, protocol.NetworkScanSettings{RatePerSecond: 10000, Ports: []int{22}}, Options{})
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("took %v: the rate was not capped", d)
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	nw := &fakeNet{ifaces: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/22")}, machines: map[netip.Addr]fakeMachine{}}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	rep := Run(ctx, nw, protocol.NetworkScanSettings{RatePerSecond: 10}, Options{})
	if rep.Error == "" || rep.Probed >= 1022 {
		t.Fatalf("a cancelled run must say so and stop early: %+v", rep.Error)
	}
}

func TestRunOnNoPrivateSubnet(t *testing.T) {
	nw := &fakeNet{ifaces: []netip.Prefix{netip.MustParsePrefix("198.51.100.4/24")}}
	rep := Run(context.Background(), nw, protocol.NetworkScanSettings{}, Options{unlimited: true})
	if rep.Error == "" || len(nw.dialed)+len(nw.echoed) != 0 {
		t.Fatalf("a public subnet must not be scanned: %+v", rep)
	}
}
