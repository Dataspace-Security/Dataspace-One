// Package netscan is the agent half of active network discovery (PRD 33): a
// designated device sweeps the local subnets it is on for machines the
// workspace does not know about, so the coverage view can say "found on the
// network, no agent".
//
// It is the one thing the agent does that sends packets to other machines,
// so it is fenced in tightly, and the fences are here, not in the server's
// say-so:
//
//   - it runs only from a signed ops document that carries NetworkScan (the
//     workspace switch is on and an administrator designated this device);
//   - it scans only the IPv4 subnets this device's own interfaces are on,
//     only private ranges, a /22 at most per subnet (the /22 around the
//     device's address on a wider network) and NetworkScanMaxAddresses in
//     total per run;
//   - every probe -- one echo request, one TCP connect -- waits for a token
//     from a limiter running at the document's rate, capped at
//     NetworkScanMaxRate whatever the document says;
//   - the TCP probe is a connect to a few management ports, closed at once:
//     nothing is written to the connection, no banner is read, no login is
//     tried.
//
// The ARP sweep is the operating system's own: every address probed is
// ARP-resolved by the kernel, so after the sweep the neighbour table names
// every machine on the segment that answered ARP, even one that drops echo
// requests and has every probed port closed. The scanner reads that table
// and keeps the entries inside the subnets it scanned.
package netscan

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// ErrNoICMP is what Network.Echo returns when this process may not send echo
// requests; the scanner stops trying them for the rest of the run.
var ErrNoICMP = errors.New("netscan: ICMP echo is not available to this process")

// Network is everything the scanner does to the network. The real one is
// System(); tests give a fake network.
type Network interface {
	// Interfaces are the IPv4 addresses of this device's interfaces that
	// are up and not loopback, each with its prefix length (10.1.2.3/24).
	Interfaces() ([]netip.Prefix, error)
	// Echo sends one ICMP echo request and reports whether a reply came
	// back within timeout.
	Echo(ctx context.Context, addr netip.Addr, timeout time.Duration) (bool, error)
	// Dial reports whether a TCP connection to addr:port was accepted
	// within timeout. The connection is closed at once.
	Dial(ctx context.Context, addr netip.Addr, port int, timeout time.Duration) bool
	// Neighbors is the neighbour (ARP) table: address to MAC.
	Neighbors(ctx context.Context) (map[netip.Addr]string, error)
	// LookupAddr is the reverse-DNS name of addr, or "".
	LookupAddr(ctx context.Context, addr netip.Addr) string
}

// Timeouts per probe.
const (
	echoTimeout = time.Second
	dialTimeout = 700 * time.Millisecond
	// maxNamed bounds the reverse lookups one run makes.
	maxNamed = 256
	// maxWorkers bounds the probes in flight; the limiter, not this, sets
	// the pace.
	maxWorkers = 16
)

// Plan is the subnets one run scans, from this device's interfaces. Each is
// private IPv4, no wider than a /22 (a wider network is narrowed to the /22
// around the device's own address), and together they hold at most
// NetworkScanMaxAddresses; a subnet that would pass that is left out whole,
// not cut, so a report never claims a subnet it only half scanned.
func Plan(ifaces []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	total := 0
	seen := map[netip.Prefix]bool{}
	for _, p := range ifaces {
		a := p.Addr().Unmap()
		if !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() || !protocol.PrivateIPv4(a) {
			continue
		}
		bits := p.Bits()
		if bits > 30 { // point-to-point: nothing else to find
			continue
		}
		if bits < protocol.NetworkScanMaxPrefix {
			bits = protocol.NetworkScanMaxPrefix
		}
		sub := netip.PrefixFrom(a, bits).Masked()
		if seen[sub] || !protocol.ScanAllowedPrefix(sub) {
			continue
		}
		n := protocol.PrefixSize(sub)
		if total+n > protocol.NetworkScanMaxAddresses {
			continue
		}
		seen[sub] = true
		total += n
		out = append(out, sub)
	}
	return out
}

// hosts lists a subnet's host addresses: not the network or broadcast
// address, and not one of this device's own.
func hosts(p netip.Prefix, own map[netip.Addr]bool) []netip.Addr {
	var out []netip.Addr
	first := p.Masked().Addr()
	n := protocol.PrefixSize(p)
	a := first
	for i := 0; i < n; i++ {
		if i != 0 && i != n-1 && !own[a] {
			out = append(out, a)
		}
		a = a.Next()
	}
	return out
}

// Options tune a run; the zero value is the defaults. Tests shorten the
// timeouts and lift the rate.
type Options struct {
	EchoTimeout time.Duration
	DialTimeout time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// unlimited skips the rate limiter. Tests only (same package).
	unlimited bool
}

// Run scans once with the assignment s and returns the report. A cancelled
// context ends the run early; the report then carries what was found and
// the reason in Error.
func Run(ctx context.Context, nw Network, s protocol.NetworkScanSettings, opt Options) protocol.NetworkScanReport {
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	if opt.EchoTimeout <= 0 {
		opt.EchoTimeout = echoTimeout
	}
	if opt.DialTimeout <= 0 {
		opt.DialTimeout = dialTimeout
	}
	rep := protocol.NetworkScanReport{StartedAt: now().UTC(), Hosts: []protocol.ScannedHost{}, Subnets: []string{}}
	defer func() { rep.FinishedAt = now().UTC() }()

	ifaces, err := nw.Interfaces()
	if err != nil {
		rep.Error = "could not read this device's interfaces: " + err.Error()
		return rep
	}
	plan := Plan(ifaces)
	if len(plan) == 0 {
		rep.Error = "this device is on no private IPv4 subnet to scan"
		return rep
	}
	own := map[netip.Addr]bool{}
	for _, p := range ifaces {
		own[p.Addr().Unmap()] = true
	}
	var targets []netip.Addr
	for _, p := range plan {
		rep.Subnets = append(rep.Subnets, p.String())
		targets = append(targets, hosts(p, own)...)
	}
	ports := allowedPorts(s.Ports)
	rate := s.RatePerSecond
	if rate <= 0 {
		rate = protocol.NetworkScanDefaultRate
	}
	if rate > protocol.NetworkScanMaxRate {
		rate = protocol.NetworkScanMaxRate
	}

	lim := newLimiter(ctx, rate, opt.unlimited)
	defer lim.stop()

	var (
		mu      sync.Mutex
		found   = map[netip.Addr]*protocol.ScannedHost{}
		icmpOK  = true
		icmpAny bool
	)
	work := make(chan netip.Addr)
	workers := min(maxWorkers, rate)
	if workers < 1 {
		workers = 1
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range work {
				var h protocol.ScannedHost
				mu.Lock()
				tryEcho := icmpOK
				mu.Unlock()
				if tryEcho && lim.wait() {
					ok, err := nw.Echo(ctx, addr, opt.EchoTimeout)
					mu.Lock()
					if errors.Is(err, ErrNoICMP) {
						icmpOK = false
					} else if err == nil {
						icmpAny = true
					}
					mu.Unlock()
					h.Echo = ok
				}
				for _, port := range ports {
					if !lim.wait() {
						break
					}
					if nw.Dial(ctx, addr, port, opt.DialTimeout) {
						h.OpenPorts = append(h.OpenPorts, port)
					}
				}
				if h.Echo || len(h.OpenPorts) > 0 {
					h.IP = addr.String()
					mu.Lock()
					found[addr] = &h
					mu.Unlock()
				}
			}
		}()
	}
	probed := 0
feed:
	for _, a := range targets {
		select {
		case <-ctx.Done():
			break feed
		case work <- a:
			probed++
		}
	}
	close(work)
	wg.Wait()
	rep.Probed = probed
	rep.ICMP = icmpOK && icmpAny
	if ctx.Err() != nil {
		rep.Error = "the scan was stopped before it finished"
	}

	// The ARP sweep's result: every neighbour inside a scanned subnet.
	if table, err := nw.Neighbors(context.WithoutCancel(ctx)); err == nil {
		for addr, mac := range table {
			addr = addr.Unmap()
			if own[addr] || !inAny(plan, addr) || badMAC(mac) {
				continue
			}
			h := found[addr]
			if h == nil {
				h = &protocol.ScannedHost{IP: addr.String()}
				found[addr] = h
			}
			h.MAC = strings.ToLower(mac)
		}
	}

	addrs := make([]netip.Addr, 0, len(found))
	for a := range found {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	lctx := context.WithoutCancel(ctx)
	for i, a := range addrs {
		h := found[a]
		if i < maxNamed {
			h.Hostname = strings.TrimSuffix(nw.LookupAddr(lctx, a), ".")
		}
		sort.Ints(h.OpenPorts)
		rep.Hosts = append(rep.Hosts, *h)
	}
	return rep
}

// allowedPorts keeps the document's ports that are management ports this
// scanner knows; an empty list is all of them.
func allowedPorts(want []int) []int {
	if len(want) == 0 {
		return slices.Clone(protocol.NetworkScanPorts)
	}
	var out []int
	for _, p := range want {
		if slices.Contains(protocol.NetworkScanPorts, p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func inAny(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func badMAC(m string) bool {
	m = strings.ToLower(strings.ReplaceAll(m, "-", ":"))
	return m == "" || m == "ff:ff:ff:ff:ff:ff" || m == "00:00:00:00:00:00" ||
		strings.HasPrefix(m, "01:00:5e:") || strings.HasPrefix(m, "33:33:")
}

// limiter hands out one token per 1/rate seconds.
type limiter struct {
	ctx       context.Context
	t         *time.Ticker
	unlimited bool
}

func newLimiter(ctx context.Context, rate int, unlimited bool) *limiter {
	l := &limiter{ctx: ctx, unlimited: unlimited}
	if !unlimited {
		l.t = time.NewTicker(time.Second / time.Duration(rate))
	}
	return l
}

// wait blocks for a token; false when the run was cancelled.
func (l *limiter) wait() bool {
	if l.unlimited {
		return l.ctx.Err() == nil
	}
	select {
	case <-l.ctx.Done():
		return false
	case <-l.t.C:
		return true
	}
}

func (l *limiter) stop() {
	if l.t != nil {
		l.t.Stop()
	}
}
