package isolation

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Linux: nftables first, iptables where nft is not installed.
//
// nftables gets a table of its own, inet dssone_isolation, with input, output
// and forward base chains whose policy is drop. A drop in any table is final
// in nftables, so the table does not have to sit before anyone else's; and an
// accept here does not override another table's drop, so nothing the
// administrator already blocks becomes reachable. The table is written with
// one `nft -f -` transaction that creates it, deletes it and creates it again,
// which makes a re-apply atomic and idempotent: there is no moment with half
// the rules.
//
// There is no blanket "established, related: accept". A connection opened
// before the isolation -- a remote shell, an exfiltration in progress -- must
// die with it, so a reply is let in only when it comes from an allowed
// destination's own address and port on a connection the device opened, and
// an outgoing packet only when its destination is allowed.
//
// iptables gets two chains, DSSONE-ISO-IN and DSSONE-ISO-OUT, jumped to from
// the top of INPUT and OUTPUT (and the same in ip6tables). A re-apply flushes
// and refills them, which leaves a moment with an empty chain; nftables is
// the backend to prefer and is the default on every current distribution.
//
// The control plane and its proxy (Endpoint.AgentOnly) are kept for the
// agent alone: their outgoing accept rules also match the agent's systemd
// service cgroup (nft "socket cgroupv2", iptables "-m cgroup --path"), so a
// browser, curl or anything else on the device is dropped by the chain's
// policy on its way to the corporate proxy. Where the agent is not in a
// service cgroup the firewall can match (Self.Cgroup is empty), or the
// cgroup match is refused -- nftables before 1.0 or a kernel before 5.13
// cannot express it, and a kernel without xt_cgroup cannot for iptables --
// the rules match the agent's user id instead ("meta skuid", "-m owner"),
// which admits every process of that user, and Scope says so. The agent runs
// as root, so in that case every root process can still reach them.
//
// A cgroup match is resolved to the cgroup's id when the rule is loaded, and
// systemd makes a fresh cgroup each time the service starts. The agent
// writes the rules again as soon as it starts (Manager.Run reconciles at
// once, and a restarted agent's first reconcile re-applies), which picks up
// the new id; until then the restarted agent's own connection is the one
// refused, never anyone else's.
//
// Replies are not scoped: a reply comes in only on a connection the device
// opened to that address and port, and only the agent could open one.

// NFTTable is the dedicated table.
const NFTTable = "dssone_isolation"

type nftBackend struct {
	run   Runner
	scope string
}

func (b *nftBackend) Name() string { return "nftables" }

func (b *nftBackend) Scope() string { return b.scope }

func (b *nftBackend) Apply(ctx context.Context, plan Plan) error {
	_, err := b.run(ctx, "nft", []string{"-f", "-"}, []byte(NFTScript(plan)))
	if err != nil && plan.Self.Cgroup != "" {
		// nft or the kernel cannot match a cgroup v2 path, or the cgroup is
		// gone: match the agent's user instead, and say so.
		plan.Self.Cgroup = ""
		if _, err2 := b.run(ctx, "nft", []string{"-f", "-"}, []byte(NFTScript(plan))); err2 != nil {
			return errors.Join(err, err2)
		}
		err = nil
	}
	if err == nil {
		b.scope = linuxScope(plan.Self)
	}
	return err
}

// nftAgentMatch is what an nft rule adds to match only the agent's own
// sockets, with a leading space; empty when nothing can single it out.
func nftAgentMatch(s Self) string {
	switch {
	case s.Cgroup != "":
		return fmt.Sprintf(" socket cgroupv2 level %d %q", cgroupLevel(s.Cgroup), s.Cgroup)
	case s.UID >= 0:
		return fmt.Sprintf(" meta skuid %d", s.UID)
	}
	return ""
}

// iptAgentMatch is the same for iptables.
func iptAgentMatch(s Self) []string {
	switch {
	case s.Cgroup != "":
		return []string{"-m", "cgroup", "--path", s.Cgroup}
	case s.UID >= 0:
		return []string{"-m", "owner", "--uid-owner", strconv.Itoa(s.UID)}
	}
	return nil
}

func (b *nftBackend) Remove(ctx context.Context) error {
	out, err := b.run(ctx, "nft", []string{"delete", "table", "inet", NFTTable}, nil)
	if err != nil && notThere(string(out)+err.Error()) {
		return nil
	}
	return err
}

func notThere(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "no such file") || strings.Contains(s, "does not exist") ||
		strings.Contains(s, "no chain/target/match") || strings.Contains(s, "bad rule") ||
		strings.Contains(s, "no rules match")
}

// NFTScript is the nft program for a plan.
func NFTScript(plan Plan) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("table inet %s", NFTTable)
	w("delete table inet %s", NFTTable)
	w("table inet %s {", NFTTable)

	w("\tchain input {")
	w("\t\ttype filter hook input priority -10; policy drop;")
	w("\t\tiif \"lo\" accept")
	w("\t\tmeta l4proto ipv6-icmp accept")
	// ICMP errors (fragmentation needed, unreachable) about a flow the
	// device is allowed to have.
	w("\t\tmeta l4proto icmp ct state related accept")
	w("\t\tudp sport 67 udp dport 68 accept")
	w("\t\tudp sport 547 udp dport 546 accept")
	if plan.AnyDNS {
		w("\t\tudp sport 53 ct state established accept")
		w("\t\ttcp sport 53 ct state established accept")
	}
	for _, r := range plan.Resolvers {
		fam := "ip"
		if r.Is6() {
			fam = "ip6"
		}
		w("\t\t%s saddr %s udp sport 53 ct state established accept", fam, r)
		w("\t\t%s saddr %s tcp sport 53 ct state established accept", fam, r)
	}
	for _, e := range plan.Allow {
		if e.Port == 0 && e.AgentOnly {
			w("\t\t%s saddr %s ct state established accept", family(e), e.Prefix)
			continue
		}
		if e.Port == 0 {
			w("\t\t%s saddr %s accept", family(e), e.Prefix)
			continue
		}
		w("\t\t%s saddr %s tcp sport %d ct state established accept", family(e), e.Prefix, e.Port)
		w("\t\t%s saddr %s udp sport %d ct state established accept", family(e), e.Prefix, e.Port)
	}
	w("\t}")

	w("\tchain forward {")
	w("\t\ttype filter hook forward priority -10; policy drop;")
	w("\t}")

	w("\tchain output {")
	w("\t\ttype filter hook output priority -10; policy drop;")
	w("\t\toif \"lo\" accept")
	w("\t\tmeta l4proto ipv6-icmp accept")
	w("\t\tudp sport 68 udp dport 67 accept")
	w("\t\tudp sport 546 udp dport 547 accept")
	if plan.AnyDNS {
		w("\t\tudp dport 53 accept")
		w("\t\ttcp dport 53 accept")
	}
	for _, r := range plan.Resolvers {
		fam := "ip"
		if r.Is6() {
			fam = "ip6"
		}
		w("\t\t%s daddr %s udp dport 53 accept", fam, r)
		w("\t\t%s daddr %s tcp dport 53 accept", fam, r)
	}
	agent := nftAgentMatch(plan.Self)
	for _, e := range plan.Allow {
		m := ""
		if e.AgentOnly {
			m = agent
		}
		if e.Port == 0 {
			w("\t\t%s daddr %s%s accept", family(e), e.Prefix, m)
			continue
		}
		w("\t\t%s daddr %s tcp dport %d%s accept", family(e), e.Prefix, e.Port, m)
		w("\t\t%s daddr %s udp dport %d%s accept", family(e), e.Prefix, e.Port, m)
	}
	w("\t}")
	w("}")
	return b.String()
}

func family(e Endpoint) string {
	if e.Prefix.Addr().Is6() {
		return "ip6"
	}
	return "ip"
}

// Chain names for the iptables fallback.
const (
	IPTChainIn  = "DSSONE-ISO-IN"
	IPTChainOut = "DSSONE-ISO-OUT"
)

type iptablesBackend struct {
	run   Runner
	v6    bool
	scope string
}

func (b *iptablesBackend) Name() string { return "iptables" }

func (b *iptablesBackend) Scope() string { return b.scope }

func (b *iptablesBackend) tools() []string {
	if b.v6 {
		return []string{"iptables", "ip6tables"}
	}
	return []string{"iptables"}
}

func (b *iptablesBackend) Apply(ctx context.Context, plan Plan) error {
	err := b.apply(ctx, plan)
	if err != nil && plan.Self.Cgroup != "" {
		// No xt_cgroup in this kernel, or an iptables without --path: match
		// the agent's user instead, and say so. This writes the chains
		// again from the top.
		plan.Self.Cgroup = ""
		if err2 := b.apply(ctx, plan); err2 != nil {
			return errors.Join(err, err2)
		}
		err = nil
	}
	if err == nil {
		b.scope = linuxScope(plan.Self)
	}
	return err
}

func (b *iptablesBackend) apply(ctx context.Context, plan Plan) error {
	for _, tool := range b.tools() {
		for _, args := range IPTablesApply(plan, tool == "ip6tables") {
			out, err := b.run(ctx, tool, args, nil)
			if err != nil {
				// Creating a chain that exists is the one failure expected
				// on a re-apply.
				if args[0] == "-N" && strings.Contains(strings.ToLower(string(out)+err.Error()), "exists") {
					continue
				}
				// Nor is deleting a jump the first apply has not made yet.
				if args[0] == "-D" && notThere(string(out)+err.Error()) {
					continue
				}
				return err
			}
		}
	}
	return nil
}

func (b *iptablesBackend) Remove(ctx context.Context) error {
	var errs []error
	for _, tool := range b.tools() {
		for _, args := range IPTablesRemove() {
			out, err := b.run(ctx, tool, args, nil)
			if err != nil && !notThere(string(out)+err.Error()) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// IPTablesApply is the sequence of iptables (or ip6tables, when v6) argument
// lists that installs the plan for one address family.
func IPTablesApply(plan Plan, v6 bool) [][]string {
	var cmds [][]string
	add := func(args ...string) { cmds = append(cmds, args) }
	for _, c := range []string{IPTChainIn, IPTChainOut} {
		add("-N", c)
		add("-F", c)
	}
	// Input.
	// No blanket ESTABLISHED accept: see the package note above. A reply
	// comes in only from an allowed address and port, on a connection the
	// device opened.
	established := func(src string, proto string, sport string) {
		add("-A", IPTChainIn, "-s", src, "-p", proto, "--sport", sport,
			"-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT")
	}
	add("-A", IPTChainIn, "-i", "lo", "-j", "ACCEPT")
	if v6 {
		add("-A", IPTChainIn, "-p", "ipv6-icmp", "-j", "ACCEPT")
		add("-A", IPTChainIn, "-p", "udp", "--sport", "547", "--dport", "546", "-j", "ACCEPT")
	} else {
		add("-A", IPTChainIn, "-p", "icmp", "-m", "conntrack", "--ctstate", "RELATED", "-j", "ACCEPT")
		add("-A", IPTChainIn, "-p", "udp", "--sport", "67", "--dport", "68", "-j", "ACCEPT")
	}
	anyAddr := "0.0.0.0/0"
	if v6 {
		anyAddr = "::/0"
	}
	if plan.AnyDNS {
		established(anyAddr, "udp", "53")
		established(anyAddr, "tcp", "53")
	}
	for _, r := range plan.Resolvers {
		if r.Is6() != v6 {
			continue
		}
		established(r.String(), "udp", "53")
		established(r.String(), "tcp", "53")
	}
	for _, e := range plan.Allow {
		if e.Prefix.Addr().Is6() != v6 {
			continue
		}
		if e.Port == 0 && e.AgentOnly {
			add("-A", IPTChainIn, "-s", e.Prefix.String(),
				"-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT")
			continue
		}
		if e.Port == 0 {
			add("-A", IPTChainIn, "-s", e.Prefix.String(), "-j", "ACCEPT")
			continue
		}
		established(e.Prefix.String(), "tcp", strconv.Itoa(e.Port))
		established(e.Prefix.String(), "udp", strconv.Itoa(e.Port))
	}
	add("-A", IPTChainIn, "-j", "DROP")
	// Output.
	add("-A", IPTChainOut, "-o", "lo", "-j", "ACCEPT")
	if v6 {
		add("-A", IPTChainOut, "-p", "ipv6-icmp", "-j", "ACCEPT")
		add("-A", IPTChainOut, "-p", "udp", "--sport", "546", "--dport", "547", "-j", "ACCEPT")
	} else {
		add("-A", IPTChainOut, "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT")
	}
	if plan.AnyDNS {
		add("-A", IPTChainOut, "-p", "udp", "--dport", "53", "-j", "ACCEPT")
		add("-A", IPTChainOut, "-p", "tcp", "--dport", "53", "-j", "ACCEPT")
	}
	for _, r := range plan.Resolvers {
		if r.Is6() != v6 {
			continue
		}
		add("-A", IPTChainOut, "-d", r.String(), "-p", "udp", "--dport", "53", "-j", "ACCEPT")
		add("-A", IPTChainOut, "-d", r.String(), "-p", "tcp", "--dport", "53", "-j", "ACCEPT")
	}
	agent := iptAgentMatch(plan.Self)
	for _, e := range plan.Allow {
		if e.Prefix.Addr().Is6() != v6 {
			continue
		}
		var m []string
		if e.AgentOnly {
			m = agent
		}
		accept := func(args ...string) {
			args = append(append(args, m...), "-j", "ACCEPT")
			add(args...)
		}
		if e.Port == 0 {
			accept("-A", IPTChainOut, "-d", e.Prefix.String())
			continue
		}
		p := strconv.Itoa(e.Port)
		accept("-A", IPTChainOut, "-d", e.Prefix.String(), "-p", "tcp", "--dport", p)
		accept("-A", IPTChainOut, "-d", e.Prefix.String(), "-p", "udp", "--dport", p)
	}
	add("-A", IPTChainOut, "-j", "DROP")
	// The jumps, at the top. Deleted first so a re-apply does not stack them;
	// on the first apply there is nothing to delete and the backend lets that
	// failure pass.
	add("-D", "INPUT", "-j", IPTChainIn)
	add("-D", "OUTPUT", "-j", IPTChainOut)
	add("-I", "INPUT", "1", "-j", IPTChainIn)
	add("-I", "OUTPUT", "1", "-j", IPTChainOut)
	return cmds
}

// IPTablesRemove takes the jumps out (twice, in case one was stacked), then
// empties and deletes the chains.
func IPTablesRemove() [][]string {
	return [][]string{
		{"-D", "INPUT", "-j", IPTChainIn},
		{"-D", "INPUT", "-j", IPTChainIn},
		{"-D", "OUTPUT", "-j", IPTChainOut},
		{"-D", "OUTPUT", "-j", IPTChainOut},
		{"-F", IPTChainIn},
		{"-F", IPTChainOut},
		{"-X", IPTChainIn},
		{"-X", IPTChainOut},
	}
}
