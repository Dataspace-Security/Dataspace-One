package decision

import (
	"container/list"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/fileowner"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Policy context (PRD 3.2) and the label lifecycle (PRD 1.4) in the loop.
//
// The context facts are read once per decision from sources that are
// themselves cached -- the network reading every 30 s, the server's device
// context from the signed ops document on disk -- so a decision never waits
// on the network and an offline device decides with the last facts it held.

// ContextSource supplies the facts the loop cannot read from an observation.
// internal/agent wires it to netctx and the ops document; nil leaves every
// context fact unknown, which no context condition matches.
type ContextSource interface {
	// Network is the device's network facts.
	Network() policy.NetworkFacts
	// Device is the server's context for this device, nil when none is held.
	Device() *protocol.DeviceContext
}

// contextState is the loop's context and label-lifecycle state.
type contextState struct {
	src    atomic.Pointer[ContextSource]
	labels labelTracker
}

// SetContextSource installs the context source. Safe at any time; decisions
// already running keep the source they started with.
func (l *Loop) SetContextSource(src ContextSource) {
	if src == nil {
		l.ctx.src.Store(nil)
		return
	}
	l.ctx.src.Store(&src)
}

func (l *Loop) contextSource() ContextSource {
	if p := l.ctx.src.Load(); p != nil {
		return *p
	}
	return nil
}

// fillContext sets the context facts on in.
func (l *Loop) fillContext(b *policy.Bundle, obs collector.Observation, in *policy.Input) {
	in.LocalZone = l.opt.Zone
	if in.LocalZone == nil {
		in.LocalZone = time.Local
	}
	if b == nil {
		return
	}
	src := l.contextSource()
	var dc *protocol.DeviceContext
	if src != nil {
		dc = src.Device()
		if !b.CorporateNetwork.Empty() {
			in.CorporateNetwork, in.Site, in.Country = b.CorporateNetwork.Decide(src.Network())
		}
	}
	if dc != nil {
		// The corporate subnet's site says where the device is now; the
		// device record's site is where it belongs, used when the network
		// does not say.
		if in.Site == "" {
			in.Site, in.Country = dc.Site, dc.Country
		}
		risk := policy.DeviceContext{UserRisk: dc.UserRisk, RiskKnown: dc.RiskKnown}
		in.UserRisk = risk.RiskOf(in.User, b.IdentityDomains)
		if len(dc.Compliance) > 0 {
			in.Compliance = maps.Clone(dc.Compliance)
		}
	}
	// An owner lookup is a system call per file: only when a rule reads it.
	if obs.Object.Path != "" && b.UsesContext() {
		in.FileOwner = fileowner.Lookup(obs.Object.Path)
	}
}

// eventContext is the context in reports on the event, for the simulator.
func eventContext(in policy.Input) *protocol.EventContext {
	c := &protocol.EventContext{
		CorporateNetwork: in.CorporateNetwork,
		Site:             in.Site,
		Country:          in.Country,
		UserRisk:         in.UserRisk,
		Compliance:       in.Compliance,
		FileOwner:        in.FileOwner,
	}
	if in.LocalZone != nil && !in.At.IsZero() {
		_, off := in.At.In(in.LocalZone).Zone()
		m := off / 60
		c.UTCOffsetMinutes = &m
	}
	if c.Empty() {
		return nil
	}
	return c
}

// labelOrigin is what set an observation's label, for the event.
type labelOrigin struct {
	source        string
	ruleID        string
	inheritedFrom string
}

// classifyLifecycle applies the classification rules and label inheritance to
// found, after content, exact data, fingerprints and the label floors have had
// their say, and remembers the result for the copies to come.
//
// Both only ever raise. A rule labels a file by who or what wrote it
// (policy.ContextLabel). Inheritance gives a file the label of the file it is
// a copy of: a copy has the same bytes, so the content hash identifies the
// source wherever the copy lands -- a USB stick, a share, an upload -- even
// though no sensor sees the copy happen. A label that came from content is
// not remembered, because the copy's own content gives it the same label
// anyway; one from a floor, a rule or an earlier inheritance is, because the
// copy does not carry the sidecar or the writer with it.
func (l *Loop) classifyLifecycle(b *policy.Bundle, obs collector.Observation, hash string,
	found *detection.Result, floored bool) labelOrigin {

	origin := labelOrigin{source: protocol.LabelSourceContent}
	if floored {
		origin.source = protocol.LabelSourceFloor
	}
	if b == nil {
		return origin
	}
	user := obs.Actor.User
	if user == "" {
		user = l.opt.DefaultUser
	}
	if label, rule, ok := policy.ContextLabel(b, obs.Operation, user, obs.Actor.Process); ok &&
		label.Rank > found.Label.Rank {
		found.Label = label
		origin = labelOrigin{source: protocol.LabelSourceRule, ruleID: rule}
	}
	if b.LabelInheritance && hash != "" {
		if src, ok := l.ctx.labels.get(hash); ok && src.label.Rank > found.Label.Rank &&
			src.path != obs.Object.Path {
			found.Label = src.label
			origin = labelOrigin{source: protocol.LabelSourceInherited, inheritedFrom: src.path}
		}
		if origin.source != protocol.LabelSourceContent && obs.Object.Path != "" {
			from := obs.Object.Path
			if origin.inheritedFrom != "" {
				from = origin.inheritedFrom
			}
			l.ctx.labels.put(hash, trackedLabel{label: found.Label, path: from})
		}
	}
	return origin
}

// labelTrackerSize bounds how many labelled files the agent remembers. A
// restart forgets them; the label history on the server does not.
const labelTrackerSize = 4096

type trackedLabel struct {
	label detection.Label
	path  string
}

// labelTracker is a small LRU from content hash to the highest non-content
// label seen on a file with that content.
type labelTracker struct {
	mu    sync.Mutex
	order *list.List
	items map[string]*list.Element
}

type trackerEntry struct {
	hash string
	val  trackedLabel
}

func (t *labelTracker) get(hash string) (trackedLabel, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.items == nil {
		return trackedLabel{}, false
	}
	e, ok := t.items[hash]
	if !ok {
		return trackedLabel{}, false
	}
	t.order.MoveToFront(e)
	return e.Value.(*trackerEntry).val, true
}

func (t *labelTracker) put(hash string, v trackedLabel) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.items == nil {
		t.items, t.order = map[string]*list.Element{}, list.New()
	}
	if e, ok := t.items[hash]; ok {
		cur := e.Value.(*trackerEntry)
		if v.label.Rank >= cur.val.label.Rank {
			cur.val = v
		}
		t.order.MoveToFront(e)
		return
	}
	t.items[hash] = t.order.PushFront(&trackerEntry{hash: hash, val: v})
	for t.order.Len() > labelTrackerSize {
		last := t.order.Back()
		t.order.Remove(last)
		delete(t.items, last.Value.(*trackerEntry).hash)
	}
}
