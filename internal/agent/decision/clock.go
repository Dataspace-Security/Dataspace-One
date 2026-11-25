package decision

import (
	"sort"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
)

// Rules that end by themselves -- a device-control allow's expires_at, a
// policy exception's expiry, an override's -- are judged against Input.At.
// Taken from the device's clock alone, setting that clock back would keep an
// expired allow alive. So the time a decision is taken at is the device's
// clock, but never earlier than the latest time the control plane has
// vouched for: the compile time inside the signed bundle the device holds,
// and the server time on the last heartbeat. Neither needs anything new on
// the wire, and neither is persisted: the bundle's time is on disk with the
// bundle already, and the heartbeat's comes back within one beat of a
// restart.
//
// The heartbeat floor is held in memory only and starts again from nothing
// when the agent restarts. Until the next heartbeat succeeds, the floor is
// the compiled_at of the signed bundle on disk, so how far back a clock can
// be set to revive an expired allow is bounded by that bundle's last publish.

// ObserveServerTime records a time the control plane reported, such as a
// heartbeat response's server_time. Decisions are never taken at an earlier
// time than the latest one seen. A zero time is ignored.
func (l *Loop) ObserveServerTime(t time.Time) {
	if t.IsZero() {
		return
	}
	n := t.UnixNano()
	for {
		cur := l.serverTime.Load()
		if n <= cur || l.serverTime.CompareAndSwap(cur, n) {
			return
		}
	}
}

// decisionTime is the time rules are evaluated at: the latest of the
// device's clock, the bundle's compile time and the last server time seen.
func (l *Loop) decisionTime(b *policy.Bundle) time.Time {
	at := l.opt.Now().UTC()
	if b != nil && b.CompiledAt.After(at) {
		at = b.CompiledAt.UTC()
	}
	if n := l.serverTime.Load(); n != 0 {
		if seen := time.Unix(0, n).UTC(); seen.After(at) {
			at = seen
		}
	}
	return at
}

// deadlineIndex counts how many of a bundle's deadlines (policy.Deadlines)
// a decision time has reached, for the verdict cache: its key leaves the
// time out, so without this a verdict cached while an allow still applied
// would be served after the allow expired, for as long as the entry lived.
// The deadlines are listed once per bundle, not per decision.
type deadlineIndex struct {
	mu    sync.Mutex
	first *policy.Policy
	n     int
	at    []time.Time
}

func (d *deadlineIndex) passed(b *policy.Bundle, at time.Time) int {
	if b == nil || len(b.Policies) == 0 {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// A new bundle is a new slice; the grants laid over a bundle per
	// decision (Bundle.WithGrants) share its policies, so they share this.
	if d.first != &b.Policies[0] || d.n != len(b.Policies) {
		d.first, d.n, d.at = &b.Policies[0], len(b.Policies), policy.Deadlines(b.Policies)
	}
	return sort.Search(len(d.at), func(i int) bool { return d.at[i].After(at) })
}
