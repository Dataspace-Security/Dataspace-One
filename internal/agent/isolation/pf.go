package isolation

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// macOS: pf, in an anchor of the agent's own.
//
// The stock /etc/pf.conf evaluates every anchor under com.apple/ ("anchor
// \"com.apple/*\""), so rules loaded into com.apple/dssone-isolation take
// effect without editing pf.conf, and flushing the anchor takes them out
// again without touching anything else. Every rule is "quick", so the first
// match decides and nothing in the main ruleset after the anchor can
// override it; the last rule blocks everything the ones before did not pass.
//
// pf is often disabled on a Mac. `pfctl -E` enables it and returns a
// reference token; the token is kept (in the agent's state) and given back
// with `pfctl -X` on release, which disables pf again only if nothing else
// holds a reference. A token that has been lost leaves pf enabled with an
// empty anchor, which filters nothing.
//
// The control plane and its proxy (Endpoint.AgentOnly) pass only for sockets
// of the agent's user ("user <uid>"); everything else to them falls through
// to the final block. pf has no notion of a process or a launchd job, and
// the agent runs as root, so every other root process can still reach them
// (Scope reports protocol.IsolationScopeRoot).

// PFAnchor is the dedicated anchor.
const PFAnchor = "com.apple/dssone-isolation"

type pfBackend struct {
	run    Runner
	tokens TokenStore
	scope  string
}

func (b *pfBackend) Name() string { return "pf" }

func (b *pfBackend) Scope() string { return b.scope }

var pfToken = regexp.MustCompile(`(?i)token\s*:\s*(\d+)`)

// PFTokenFrom reads the reference token `pfctl -E` prints.
func PFTokenFrom(out string) string {
	if m := pfToken.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

func (b *pfBackend) Apply(ctx context.Context, plan Plan) error {
	// The main ruleset must evaluate com.apple/*; it does once pf.conf is
	// loaded, which launchd does at boot. Load it if it is not.
	if out, err := b.run(ctx, "pfctl", []string{"-s", "rules"}, nil); err != nil || !strings.Contains(string(out), "com.apple") {
		if _, err := b.run(ctx, "pfctl", []string{"-f", "/etc/pf.conf"}, nil); err != nil {
			return fmt.Errorf("isolation: could not load /etc/pf.conf: %w", err)
		}
	}
	if _, err := b.run(ctx, "pfctl", []string{"-a", PFAnchor, "-f", "-"}, []byte(PFRules(plan))); err != nil {
		return err
	}
	b.scope = uidScope(plan.Self.UID)
	if b.tokens.PFToken() == "" {
		out, err := b.run(ctx, "pfctl", []string{"-E"}, nil)
		if err != nil {
			return fmt.Errorf("isolation: could not enable pf: %w", err)
		}
		b.tokens.SetPFToken(PFTokenFrom(string(out)))
		// pf lets a packet through on an existing state without looking at
		// the rules, so a connection open before the isolation (a remote
		// shell) would outlive it. Kill every state once, when the isolation
		// starts; the agent's own connection simply reconnects through the
		// new rules. Not on a re-apply, which would drop it every time.
		for _, all := range []string{"0.0.0.0/0", "::/0"} {
			_, _ = b.run(ctx, "pfctl", []string{"-k", all}, nil)
		}
	}
	return nil
}

func (b *pfBackend) Remove(ctx context.Context) error {
	out, err := b.run(ctx, "pfctl", []string{"-a", PFAnchor, "-F", "all"}, nil)
	if err != nil && !notThere(string(out)+err.Error()) {
		return err
	}
	if t := b.tokens.PFToken(); t != "" {
		// A token pf no longer knows (a reboot) is not worth failing over.
		_, _ = b.run(ctx, "pfctl", []string{"-X", t}, nil)
		b.tokens.SetPFToken("")
	}
	return nil
}

// PFRules is the anchor's ruleset for a plan.
func PFRules(plan Plan) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("pass quick on lo0 all")
	w("pass out quick inet6 proto icmp6 all")
	w("pass in quick inet6 proto icmp6 all")
	w("pass out quick inet proto udp from any port 68 to any port 67")
	w("pass in quick inet proto udp from any port 67 to any port 68")
	w("pass out quick inet6 proto udp from any port 546 to any port 547")
	w("pass in quick inet6 proto udp from any port 547 to any port 546")
	if plan.AnyDNS {
		w("pass out quick proto { tcp udp } from any to any port 53")
	}
	for _, r := range plan.Resolvers {
		w("pass out quick proto { tcp udp } from any to %s port 53", r)
	}
	user := ""
	if plan.Self.UID >= 0 {
		user = fmt.Sprintf(" user %d", plan.Self.UID)
	}
	for _, e := range plan.Allow {
		if e.AgentOnly {
			// "user" matches TCP and UDP sockets only, so the rule names
			// both even without a port; replies ride the state it creates.
			if e.Port == 0 {
				w("pass out quick proto { tcp udp } from any to %s%s", e.Prefix, user)
				continue
			}
			w("pass out quick proto { tcp udp } from any to %s port %d%s", e.Prefix, e.Port, user)
			continue
		}
		if e.Port == 0 {
			w("pass out quick from any to %s", e.Prefix)
			w("pass in quick from %s to any", e.Prefix)
			continue
		}
		w("pass out quick proto { tcp udp } from any to %s port %d", e.Prefix, e.Port)
	}
	w("block drop quick all")
	return b.String()
}
