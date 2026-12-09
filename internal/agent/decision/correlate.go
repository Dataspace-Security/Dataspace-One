package decision

import (
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// AgentOS is the operating system name events carry (protocol.Event.OS), in
// the words the device record and the console already use: "windows",
// "macos", "linux". The version is not probed here -- the server fills it in
// from the device record, which the agent reported at enrollment.
func AgentOS() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

// Correlation windows. A user action is a burst: the files of one folder copy
// arrive close together, and the next file of the same copy is rarely more
// than a few seconds behind the last. CorrelationIdle is how long a quiet gap
// may be before the next observation counts as a new action, and
// CorrelationMaxSpan caps how long one action can run, so a person who copies
// to the same stick all afternoon does not get one correlation id for the day.
const (
	CorrelationIdle    = 10 * time.Second
	CorrelationMaxSpan = 5 * time.Minute
	// correlationMaxKeys bounds the map. Each entry is a few strings; past
	// this the oldest are evicted, which at worst splits one action in two.
	correlationMaxKeys = 1024
)

// Correlator assigns correlation ids (protocol.Event.CorrelationID): one per
// user action, shared by every event of it.
//
// The agent cannot see "an action" directly -- the operating system reports
// files, not the drag that moved them -- so it infers one from what the
// observations share: the same channel and operation, by the same user and
// process, to the same destination (the same USB volume, the same web
// domain, the same printer or folder), close together in time. That is a
// heuristic and is documented as one; a producer that knows better (it saw
// one print job, one multi-file form post) sets Observation.CorrelationID
// itself and this is skipped.
//
// Safe for concurrent use: the decision workers share one.
type Correlator struct {
	mu   sync.Mutex
	now  func() time.Time
	next func() string
	open map[string]*correlation
}

type correlation struct {
	id    string
	start time.Time
	last  time.Time
}

// NewCorrelator returns a Correlator. now and next may be nil (wall clock and
// a fresh UUIDv7).
func NewCorrelator(now func() time.Time, next func() string) *Correlator {
	if now == nil {
		now = time.Now
	}
	if next == nil {
		next = newEventID
	}
	return &Correlator{now: now, next: next, open: map[string]*correlation{}}
}

// For returns the correlation id for obs: its own when the producer set one,
// otherwise the id of the action it continues, otherwise a new one.
func (c *Correlator) For(obs collector.Observation) string {
	if id := strings.TrimSpace(obs.CorrelationID); id != "" {
		return id
	}
	key := actionKey(obs)
	at := obs.OccurredAt
	if at.IsZero() {
		at = c.now()
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.open[key]; ok {
		gap := at.Sub(cur.last)
		if gap < 0 {
			gap = -gap
		}
		if gap <= CorrelationIdle && at.Sub(cur.start) <= CorrelationMaxSpan {
			if at.After(cur.last) {
				cur.last = at
			}
			return cur.id
		}
	}
	if len(c.open) >= correlationMaxKeys {
		c.evict(at)
	}
	cur := &correlation{id: c.next(), start: at, last: at}
	c.open[key] = cur
	return cur.id
}

// evict drops every action that can no longer be continued, and if that
// frees nothing, the one quiet the longest. Called with mu held.
func (c *Correlator) evict(at time.Time) {
	var (
		oldestKey string
		oldest    time.Time
	)
	for k, v := range c.open {
		if at.Sub(v.last) > CorrelationIdle || at.Sub(v.start) > CorrelationMaxSpan {
			delete(c.open, k)
			continue
		}
		if oldestKey == "" || v.last.Before(oldest) {
			oldestKey, oldest = k, v.last
		}
	}
	if len(c.open) >= correlationMaxKeys && oldestKey != "" {
		delete(c.open, oldestKey)
	}
}

// actionKey is what two observations of one action have in common. The
// object itself is deliberately absent -- the files differ, that is the
// point -- and so is the destination path's file name, for the same reason: a
// copy of forty files into one folder is forty destination paths in one
// folder.
func actionKey(obs collector.Observation) string {
	dest := obs.Destination
	where := strings.Join([]string{
		dest.Kind, dest.Volume, dest.Serial, strings.ToLower(dest.Domain),
	}, "\x00")
	if dest.Path != "" {
		where += "\x00" + filepath.Dir(dest.Path)
	}
	return strings.Join([]string{
		obs.Channel, obs.Operation, obs.Actor.User, obs.Actor.SID, obs.Actor.Process, where,
	}, "\x01")
}
