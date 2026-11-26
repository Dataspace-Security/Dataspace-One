package isolation

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// MaxAllow bounds how many resolved destinations one plan may carry. A
// firewall rule per destination is cheap; ten thousand of them, from a host
// name that resolves to a CDN's whole range, is not, and on Windows the
// complement of a long list does not fit on a command line.
const MaxAllow = 256

// Endpoint is one destination the device may still reach: an address block
// and, when Port is not 0, only that port (TCP and UDP).
type Endpoint struct {
	Prefix netip.Prefix
	Port   int
	// Why says where the entry came from, for logs: "control plane",
	// "proxy", "dns", or the administrator's note or host.
	Why string
	// AgentOnly keeps the destination for the agent's own process: the
	// control plane and the proxy the agent rides to it. Each backend
	// scopes it as tightly as its firewall can (Plan.Self, Backend.Scope).
	// The administrator's exceptions are for every program and never set it.
	AgentOnly bool
}

func (e Endpoint) String() string {
	if e.Port == 0 {
		return e.Prefix.String()
	}
	return e.Prefix.String() + ":" + strconv.Itoa(e.Port)
}

// Plan is everything a backend needs to write the rules: what stays
// reachable. Loopback, DHCP (client side, v4 and v6) and ICMPv6 are always
// allowed by every backend and are not listed here.
type Plan struct {
	// Allow are the reachable destinations, sorted and deduplicated.
	Allow []Endpoint
	// Resolvers are the device's own DNS servers, reachable on port 53:
	// the agent needs them to find its control plane by name.
	Resolvers []netip.Addr
	// AnyDNS lets name lookups out to any resolver.
	AnyDNS bool
	// Unresolved are allow-list host names that did not resolve; they are
	// left out and named in the report.
	Unresolved []string
	// Self is how the backend recognises the agent's own traffic, for the
	// AgentOnly destinations. The Manager fills it in (DetectSelf).
	Self Self
}

// Target is a host and port that must stay reachable: the control plane
// itself, and the proxy that reaches it.
type Target struct {
	Host string
	Port int
	Why  string
}

// ControlPlaneTargets turns the agent's server URL and proxy setting into
// the targets that must survive isolation. proxy is the setting the control
// plane connection will actually ride: the explicit one, or, when that is
// empty, the environment and system proxy the connection falls back to
// (client.EffectiveProxy). A device whose control plane goes through either
// would otherwise be cut off from the one thing that can let it back on.
// Isolation still means nothing else: the proxy target is the only extra
// destination kept reachable besides the control plane itself, and both are
// kept for the agent alone (BuildPlan marks them AgentOnly): a proxy open to
// every program would be a way out to the whole internet.
func ControlPlaneTargets(serverURL, proxy string) ([]Target, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("isolation: cannot read the control plane address %q", serverURL)
	}
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	out := []Target{{Host: u.Hostname(), Port: port, Why: "control plane"}}
	proxy = strings.TrimSpace(proxy)
	if proxy != "" && !strings.EqualFold(proxy, "none") {
		if !strings.Contains(proxy, "://") {
			proxy = "http://" + proxy
		}
		if pu, err := url.Parse(proxy); err == nil && pu.Hostname() != "" {
			pport := 8080
			if p := pu.Port(); p != "" {
				if n, err := strconv.Atoi(p); err == nil {
					pport = n
				}
			} else if pu.Scheme == "https" {
				pport = 443
			}
			out = append(out, Target{Host: pu.Hostname(), Port: pport, Why: "proxy"})
		}
	}
	return out, nil
}

// Resolver looks a host name up.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// DefaultResolver is the system's.
func DefaultResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// ErrNoControlPlane means the control plane could not be resolved, so
// isolating would cut the device off from the one thing that can let it back
// on. The order is refused rather than applied blind.
var ErrNoControlPlane = errors.New("isolation: the control plane address does not resolve, so isolating now would cut this device off from it")

// BuildPlan turns an order into a plan: the control plane and proxy (which
// must resolve, and are kept for the agent only), the device's resolvers,
// and the administrator's exceptions (for every program).
// previous is the last plan applied for the same order, whose addresses are
// kept for any name that does not resolve now -- while isolated, the lookup
// itself may be what fails.
func BuildPlan(ctx context.Context, order protocol.IsolationOrder, targets []Target, resolvers []netip.Addr,
	resolve Resolver, previous *Plan) (Plan, error) {
	if resolve == nil {
		resolve = DefaultResolver
	}
	var p Plan
	p.AnyDNS = order.AllowDNS
	seen := map[string]int{}
	add := func(e Endpoint) {
		e.Prefix = e.Prefix.Masked()
		k := e.String()
		if i, ok := seen[k]; ok {
			// The administrator listed the same destination as an exception:
			// it is for every program, as they asked.
			if !e.AgentOnly {
				p.Allow[i].AgentOnly = false
			}
			return
		}
		seen[k] = len(p.Allow)
		p.Allow = append(p.Allow, e)
	}
	prev := map[string][]Endpoint{}
	if previous != nil {
		for _, e := range previous.Allow {
			prev[e.Why] = append(prev[e.Why], e)
		}
	}

	lookup := func(host string, port int, why string, agentOnly bool) bool {
		if pfx, ok := parseAddrOrPrefix(host); ok {
			add(Endpoint{Prefix: pfx, Port: port, Why: why, AgentOnly: agentOnly})
			return true
		}
		addrs, err := resolve(ctx, host)
		if err != nil || len(addrs) == 0 {
			if old := prev[why]; len(old) > 0 {
				for _, e := range old {
					e.AgentOnly = agentOnly
					add(e)
				}
				return true
			}
			return false
		}
		for _, a := range addrs {
			a = a.Unmap()
			add(Endpoint{Prefix: netip.PrefixFrom(a, a.BitLen()), Port: port, Why: why, AgentOnly: agentOnly})
		}
		return true
	}

	for _, t := range targets {
		if !lookup(t.Host, t.Port, t.Why, true) && t.Why == "control plane" {
			return Plan{}, ErrNoControlPlane
		}
	}
	for _, a := range order.Allow {
		host := strings.TrimSpace(a.Host)
		if host == "" {
			continue
		}
		why := host
		if a.Note != "" {
			why = a.Note + " (" + host + ")"
		}
		port := a.Port
		if port < 0 || port > 65535 {
			port = 0
		}
		if !lookup(host, port, why, false) {
			p.Unresolved = append(p.Unresolved, host)
		}
	}
	for _, r := range resolvers {
		r = r.Unmap()
		if r.IsValid() && !r.IsLoopback() {
			p.Resolvers = append(p.Resolvers, r)
		}
	}
	p.Resolvers = uniqueAddrs(p.Resolvers)
	if len(p.Allow) > MaxAllow {
		return Plan{}, fmt.Errorf("isolation: %d destinations to keep reachable is more than %d; narrow the exceptions", len(p.Allow), MaxAllow)
	}
	sort.SliceStable(p.Allow, func(i, j int) bool { return p.Allow[i].String() < p.Allow[j].String() })
	return p, nil
}

// parseAddrOrPrefix reads "10.0.0.1", "10.0.0.0/8", "2001:db8::/32" or a
// bracketed IPv6 address.
func parseAddrOrPrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

func uniqueAddrs(in []netip.Addr) []netip.Addr {
	sort.Slice(in, func(i, j int) bool { return in[i].Less(in[j]) })
	out := in[:0]
	for i, a := range in {
		if i > 0 && a == in[i-1] {
			continue
		}
		out = append(out, a)
	}
	return out
}

// ParseResolvConf reads the nameserver lines of a resolv.conf.
func ParseResolvConf(data string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			// "fe80::1%eth0": the zone does not matter to a firewall rule.
			host, _, _ := strings.Cut(f[1], "%")
			if a, err := netip.ParseAddr(host); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}
