package isolation

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Windows: Windows Firewall (the Windows Filtering Platform underneath),
// written with netsh advfirewall, which every supported Windows has.
//
// Windows Firewall always lets a block rule win over an allow rule, so
// isolation cannot be "block everything, allow the control plane": any
// outbound allow rule another product left behind would punch through, and
// changing the profiles' default action would have to be put back exactly.
// Instead every rule here BLOCKS, and what it blocks is the complement of the
// reachable set: every IPv4 and IPv6 address except the control plane, the
// resolvers and the exceptions, as address ranges. Nothing else on the
// machine can allow its way past a block rule.
//
// What follows from that:
//
//   - An exception is a whole address on Windows. Ports cannot be subtracted
//     from a block rule's address list, so an exception that names a port
//     allows every port on that address here (on Linux and macOS it is that
//     port only).
//   - TCP, UDP and ICMPv4 are blocked, both directions. UDP leaves the DHCP
//     ports (67, 68, 546, 547) open so the device keeps its address lease,
//     and port 53 when the order allows DNS to any resolver. ICMPv6 is left
//     alone: without neighbour discovery IPv6 stops working altogether,
//     including to the control plane. Other IP protocols (GRE, ESP) are not
//     covered by a rule.
//   - The rules only work while Windows Firewall is on. Apply checks every
//     profile and refuses, with a clear error, if one is off, rather than
//     reporting a device isolated that is not.
//   - The control plane and the proxy the agent rides to it are left out of
//     the block rules, and kept for the agent alone by Windows Filtering
//     Platform filters of the agent's own (wfp.go): a permit for the agent's
//     executable and a block for every other program, on their address and
//     port. netsh cannot do it: a block rule cannot exempt one program
//     (program= narrows a rule to a program, never to "all but" one), and
//     the other way round -- set the profiles' default outbound action to
//     block and allow the agent's program -- does not deny other programs
//     either: every enabled outbound allow rule already on the machine
//     (Windows ships many) admits its program past a default block. When the
//     WFP filters cannot be written (the Base Filtering Engine is stopped,
//     say) those destinations stay open to every program, as the block rules
//     leave them, and Scope reports protocol.IsolationScopeAll, which the
//     console shows. Other ports on those addresses are open to every
//     program, as for any exception here.
//
// Every rule carries the same name, WindowsRuleName. That name is the
// dedicated group: netsh's "delete rule name=" takes out every rule bearing
// it, which is how a release, an expiry and an uninstall all clean up. (netsh
// cannot set a rule's Group property; the name serves the same purpose, and
// carries no spaces so no quoting can go wrong on the command line.) A
// re-apply writes the new set as WindowsRuleName-Next before removing the old
// one, so there is no moment without rules, and removal takes out both names.

// WindowsRuleName is the name every isolation rule carries.
const WindowsRuleName = "DSSONE-Isolation"

type windowsBackend struct {
	run Runner
	// wfp opens the filter engine; nil is the platform's (openWFP).
	wfp wfpOpener
	// scope is what the last successful Apply achieved, and wfpErr why it is
	// wider than the agent when it is.
	scope  string
	wfpErr error
}

func (b *windowsBackend) Name() string { return "windows-firewall" }

// Scope is protocol.IsolationScopeAgent only when the last Apply wrote the
// WFP filters; every program otherwise (see the package note above).
func (b *windowsBackend) Scope() string {
	if b.scope == "" {
		return protocol.IsolationScopeAll
	}
	return b.scope
}

// ScopeError is why Scope is wider than the agent after an Apply; nil when it
// is not.
func (b *windowsBackend) ScopeError() error { return b.wfpErr }

// applyWFP writes the control path filters and records the scope they give.
// Their failure does not fail the Apply: the block rules are in force either
// way, and Scope then says the control path is open to every program.
func (b *windowsBackend) applyWFP(plan Plan) {
	b.scope, b.wfpErr = protocol.IsolationScopeAll, nil
	filters, err := WFPFilters(plan, plan.Self.Image)
	if err == nil {
		err = wfpApply(b.wfp, filters)
	}
	if err != nil {
		b.wfpErr = err
		return
	}
	b.scope = protocol.IsolationScopeAgent
}

func (b *windowsBackend) Apply(ctx context.Context, plan Plan) error {
	out, err := b.run(ctx, "netsh", []string{"advfirewall", "show", "allprofiles", "state"}, nil)
	if err != nil {
		return fmt.Errorf("isolation: could not read Windows Firewall state: %w", err)
	}
	if off := FirewallProfilesOff(string(out)); off > 0 {
		return fmt.Errorf("isolation: Windows Firewall is off for %d profile(s); turn it on so isolation can take effect", off)
	}
	// A re-apply must not leave a gap. The new rules go in under a staging
	// name first; only then do the old ones come out and the new ones take
	// the real name. Every rule blocks, so two sets at once only ever block
	// more, never less. If writing the new set fails, the old one stays.
	if err := b.deleteNamed(ctx, windowsStagingName); err != nil {
		return err
	}
	for _, args := range NetshRules(plan) {
		args = renamed(args, windowsStagingName)
		if _, err := b.run(ctx, "netsh", args, nil); err != nil {
			_ = b.deleteNamed(ctx, windowsStagingName)
			return err
		}
	}
	if err := b.deleteNamed(ctx, WindowsRuleName); err != nil {
		return err
	}
	if _, err = b.run(ctx, "netsh", []string{"advfirewall", "firewall", "set", "rule",
		"name=" + windowsStagingName, "new", "name=" + WindowsRuleName}, nil); err != nil {
		return err
	}
	b.applyWFP(plan)
	return nil
}

// windowsStagingName is the name a new rule set is written under before it
// replaces the old one.
const windowsStagingName = WindowsRuleName + "-Next"

func renamed(args []string, name string) []string {
	out := append([]string(nil), args...)
	for i, a := range out {
		if strings.HasPrefix(a, "name=") {
			out[i] = "name=" + name
		}
	}
	return out
}

func (b *windowsBackend) deleteNamed(ctx context.Context, name string) error {
	out, err := b.run(ctx, "netsh", []string{"advfirewall", "firewall", "delete", "rule", "name=" + name}, nil)
	if err != nil && notThere(string(out)+err.Error()) {
		return nil
	}
	return err
}

// Remove takes out the block rules and every WFP filter under our provider.
// The filters are found in the engine, not in memory, so this works from a
// process started after a crash and from uninstall (RemoveAll).
func (b *windowsBackend) Remove(ctx context.Context) error {
	if err := b.deleteNamed(ctx, windowsStagingName); err != nil {
		return err
	}
	if err := b.deleteNamed(ctx, WindowsRuleName); err != nil {
		return err
	}
	if err := wfpRelease(b.wfp); err != nil && !errors.Is(err, ErrWFPUnavailable) {
		return err
	}
	b.scope, b.wfpErr = "", nil
	return nil
}

// FirewallProfilesOff counts the profiles "netsh advfirewall show allprofiles
// state" reports as OFF. Lenient by design: a line it cannot read is not
// counted, so a localised Windows is not refused, only one that plainly says
// a profile is off.
func FirewallProfilesOff(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.EqualFold(f[0], "state") && strings.EqualFold(f[len(f)-1], "off") {
			n++
		}
	}
	return n
}

// NetshRules is the netsh argument lists that add the block rules for a plan.
func NetshRules(plan Plan) [][]string {
	keep := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		// Link-local IPv6 carries neighbour discovery and DHCPv6's replies.
		netip.MustParsePrefix("fe80::/10"),
	}
	for _, e := range plan.Allow {
		keep = append(keep, e.Prefix)
	}
	for _, r := range plan.Resolvers {
		keep = append(keep, netip.PrefixFrom(r, r.BitLen()))
	}
	v4 := ComplementRanges(keep, false)
	v6 := ComplementRanges(keep, true)
	all := strings.Join(append(append([]string{}, v4...), v6...), ",")

	udpOpen := []int{67, 68, 546, 547}
	var tcpOpen []int
	if plan.AnyDNS {
		udpOpen = append(udpOpen, 53)
		tcpOpen = append(tcpOpen, 53)
	}
	udpPorts := PortComplement(udpOpen)
	tcpPorts := PortComplement(tcpOpen)

	var out [][]string
	for _, dir := range []string{"out", "in"} {
		if all != "" {
			out = append(out, netshRule(dir, "TCP", all, tcpPorts))
			out = append(out, netshRule(dir, "UDP", all, udpPorts))
		}
		if len(v4) > 0 {
			out = append(out, netshRule(dir, "ICMPv4", strings.Join(v4, ","), ""))
		}
	}
	return out
}

func netshRule(dir, proto, remoteIP, remotePorts string) []string {
	args := []string{"advfirewall", "firewall", "add", "rule",
		"name=" + WindowsRuleName, "dir=" + dir, "action=block", "protocol=" + proto,
		"remoteip=" + remoteIP, "enable=yes", "profile=any",
		"description=DSS ONE device isolation. Removed on release, on expiry and on uninstall."}
	if remotePorts != "" {
		args = append(args, "remoteport="+remotePorts)
	}
	return args
}

// PortComplement is the remoteport list that covers every port except
// open, as netsh ranges. Empty when open is empty: no port restriction.
func PortComplement(open []int) string {
	if len(open) == 0 {
		return ""
	}
	o := append([]int(nil), open...)
	sort.Ints(o)
	var parts []string
	next := 1
	for _, p := range o {
		if p < next {
			continue
		}
		if p > next {
			parts = append(parts, portRange(next, p-1))
		}
		next = p + 1
	}
	if next <= 65535 {
		parts = append(parts, portRange(next, 65535))
	}
	return strings.Join(parts, ",")
}

func portRange(a, b int) string {
	if a == b {
		return strconv.Itoa(a)
	}
	return strconv.Itoa(a) + "-" + strconv.Itoa(b)
}

// ComplementRanges returns every address of one family (IPv6 when v6) that
// none of keep covers, as "first-last" ranges in netsh's format (a single
// address on its own).
func ComplementRanges(keep []netip.Prefix, v6 bool) []string {
	type span struct{ lo, hi netip.Addr }
	var spans []span
	for _, p := range keep {
		p = p.Masked()
		if !p.IsValid() || p.Addr().Is6() != v6 || (p.Addr().Is4In6()) {
			continue
		}
		spans = append(spans, span{p.Addr(), lastAddr(p)})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo.Less(spans[j].lo) })

	first, last := netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{255, 255, 255, 255})
	if v6 {
		first = netip.IPv6Unspecified()
		var all [16]byte
		for i := range all {
			all[i] = 0xff
		}
		last = netip.AddrFrom16(all)
	}

	var out []string
	cur := first
	done := false
	for _, s := range spans {
		if done {
			break
		}
		if s.hi.Less(cur) {
			continue
		}
		if cur.Less(s.lo) {
			out = append(out, rangeString(cur, s.lo.Prev()))
		}
		if s.hi == last {
			done = true
			break
		}
		if !s.hi.Less(cur) {
			cur = s.hi.Next()
		}
	}
	if !done {
		out = append(out, rangeString(cur, last))
	}
	return out
}

func rangeString(lo, hi netip.Addr) string {
	if lo == hi {
		return lo.String()
	}
	return lo.String() + "-" + hi.String()
}

// lastAddr is the highest address in a prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr()
	b := a.AsSlice()
	bits := p.Bits()
	for i := range b {
		for bit := 0; bit < 8; bit++ {
			if i*8+bit >= bits {
				b[i] |= 0x80 >> bit
			}
		}
	}
	out, _ := netip.AddrFromSlice(b)
	return out
}
