// Package isolation holds the device's ops document (protocol.OpsSettings)
// and carries out what it says about network isolation: cut the device off
// from everything but its control plane and the administrator's exceptions,
// until a time on the device's own clock.
//
// # Trust
//
// Nothing is believed because of where it came from. The ops document is
// verified under the tenant key pinned at enrolment whenever it arrives --
// polled, or inside an isolate or release command -- and again when it is
// read back from disk. A document older than the one held is refused, so a
// captured "not isolated" document cannot be replayed after an isolation.
// Editing the state file can only lose the document, and a document that does
// not verify on load takes every isolation rule out: the safe side of not
// knowing is a device that can reach the network, not one cut off for good.
//
// # Never stuck
//
// An isolation always ends on its own: at the order's expiry, measured on the
// device's clock, and in any case no later than protocol.MaxIsolation after
// the order was received, whatever the clock says. The control plane stays
// reachable throughout, so a release from the console lands within a poll. A
// device that cannot reach the control plane can still be released by an
// offline release code from the helpdesk (internal/exceptioncode's scheme,
// bound to this isolation of this device), typed into the browser block
// panel or given to `dssone-agent isolation release -code`.
//
// # What the person sees
//
// On Windows the agent shows a message box in the active session, through the
// same WTSSendMessageW path the patch prompt uses: "Isolated by <org> until
// <time>", and "network access restored" when it ends. macOS and Linux agents
// have no user-facing surface of their own: there the notice goes to the
// agent log and to isolation-status.txt in the agent's data directory, which
// an administrator at the machine (or `dssone-agent isolation status`) reads.
// The browser block panel accepts a release code on every platform.
package isolation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// MaxFailures wrong release codes are allowed per FailureWindow, the same
// throttle the exception codes have.
const (
	MaxFailures   = 5
	FailureWindow = 15 * time.Minute
)

// ReapplyInterval is how often the rules are written again while isolated,
// which refreshes the addresses host names resolve to.
const ReapplyInterval = 10 * time.Minute

// Files in the data directory.
const (
	StateFile          = "ops.json"
	StatusFile         = "isolation-status.txt"
	ReleaseRequestFile = "isolation-release-request.json"
	ReleaseResultFile  = "isolation-release-result.json"
)

// Errors a person or a command may be told.
var (
	ErrNotIsolated  = errors.New("isolation: this device is not isolated")
	ErrTooManyTries = errors.New("isolation: too many wrong codes; wait a few minutes and try again")
	ErrNoKey        = errors.New("isolation: this device has not received what it needs to check release codes")
	ErrStale        = errors.New("isolation: the ops document is older than the one held")
)

// Options configure a Manager.
type Options struct {
	// Dir is the agent's data directory. Empty keeps everything in memory.
	Dir      string
	DeviceID string
	// Pinned is the tenant key pinned at enrolment.
	Pinned ed25519.PublicKey
	// ServerURL and Proxy are what must stay reachable.
	ServerURL string
	// Proxy is the explicit proxy setting. When it is empty, the control
	// plane connection rides the environment and the system proxy instead,
	// and those are what must stay reachable: EffectiveProxy reports them.
	Proxy string
	// EffectiveProxy reports the proxy the control plane connection will
	// actually use while Proxy is empty (client.EffectiveProxy). Nil keeps
	// only the explicit setting, as before.
	EffectiveProxy func() string
	// Backend writes the rules. Nil picks the platform's (NewBackend).
	Backend Backend
	// Self says how the firewall can recognise the agent, so the control
	// plane and its proxy stay reachable for it alone; nil is DetectSelf.
	Self func() Self
	// Resolve looks host names up; nil is DefaultResolver.
	Resolve Resolver
	// Resolvers lists the device's DNS servers; nil is SystemResolvers.
	Resolvers func() []netip.Addr
	// Report sends one report to the control plane. Nil queues them.
	Report func(ctx context.Context, r protocol.IsolationReport) error
	// Notify tells the person at the device. Called on its own goroutine;
	// nil tells nobody (the status file and log still say it).
	Notify func(title, message string)
	Now    func() time.Time
	Log    *slog.Logger
}

// applied is the isolation the rules on the device carry now.
type applied struct {
	ID         string    `json:"id"`
	ReceivedAt time.Time `json:"received_at"`
	// Until is when it ends: the order's expiry or ReceivedAt plus
	// MaxIsolation, whichever is sooner.
	Until     time.Time `json:"until"`
	Backend   string    `json:"backend,omitempty"`
	AppliedAt time.Time `json:"applied_at"`
	// Scope is Backend.Scope after the last apply: who besides the agent
	// can reach the control plane and its proxy.
	Scope string `json:"scope,omitempty"`
	Plan  *Plan  `json:"-"`
}

type persisted struct {
	Signed  *protocol.SignedOpsSettings `json:"signed,omitempty"`
	Applied *applied                    `json:"applied,omitempty"`
	// Received remembers when each order was first seen, so restarting the
	// agent does not restart the MaxIsolation clock.
	Received map[string]time.Time `json:"received,omitempty"`
	// Released are isolations ended here (a code, an expiry) that a stale
	// document may still name, with when they would have ended anyway.
	Released map[string]time.Time       `json:"released,omitempty"`
	Pending  []protocol.IsolationReport `json:"pending,omitempty"`
	Failures []time.Time                `json:"failures,omitempty"`
	PFToken  string                     `json:"pf_token,omitempty"`
}

// Manager is the device's ops document and its isolation.
type Manager struct {
	opt Options

	mu         sync.Mutex
	st         persisted
	doc        *protocol.OpsSettings
	backend    Backend
	backendErr error
	lastApply  time.Time
	plan       *Plan
}

// Open loads what the device held, verifying it again. It does not touch the
// firewall; Reconcile (or Run) does.
func Open(opt Options) *Manager {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Resolvers == nil {
		opt.Resolvers = SystemResolvers
	}
	if opt.Self == nil {
		opt.Self = DetectSelf
	}
	m := &Manager{opt: opt}
	m.st = persisted{Received: map[string]time.Time{}, Released: map[string]time.Time{}}
	if opt.Dir != "" {
		if raw, err := os.ReadFile(filepath.Join(opt.Dir, StateFile)); err == nil {
			var p persisted
			if err := json.Unmarshal(raw, &p); err != nil {
				opt.Log.Warn("isolation: saved state is unreadable; starting with none", "err", err)
			} else {
				m.st = p
				if m.st.Received == nil {
					m.st.Received = map[string]time.Time{}
				}
				if m.st.Released == nil {
					m.st.Released = map[string]time.Time{}
				}
			}
		}
	}
	if m.st.Signed != nil {
		doc, err := m.st.Signed.Open(opt.Pinned, opt.DeviceID)
		if err != nil {
			opt.Log.Warn("isolation: saved ops document does not verify; ignoring it", "err", err)
			m.st.Signed = nil
		} else {
			m.doc = &doc
		}
	}
	m.backend = opt.Backend
	return m
}

// PFToken and SetPFToken keep pf's enable token in the state file.
func (m *Manager) PFToken() string     { return m.st.PFToken }
func (m *Manager) SetPFToken(t string) { m.st.PFToken = t }

func (m *Manager) backendLocked() (Backend, error) {
	if m.backend != nil {
		return m.backend, nil
	}
	if m.backendErr != nil {
		return nil, m.backendErr
	}
	m.backend, m.backendErr = NewBackend(goos, nil, nil, m)
	return m.backend, m.backendErr
}

// Settings are what the held document says; the zero value when none.
type Settings struct {
	OrgName      string
	Capabilities protocol.OpsCapabilities
	FIM          protocol.FIMSettings
}

// Settings returns the held document's switches. With no document held,
// every capability is off.
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil {
		return Settings{}
	}
	return Settings{OrgName: m.doc.OrgName, Capabilities: m.doc.Capabilities, FIM: m.doc.FIM}
}

// Context returns the held document's policy context (PRD 3.2), nil when
// none is held. The document is persisted, so this survives a restart and an
// offline device keeps deciding with the last facts it was given.
func (m *Manager) Context() *protocol.DeviceContext {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil {
		return nil
	}
	return m.doc.Context
}

// AppControl returns the held document's app-control list (nil while the
// capability is off) and the document's issue time, which changes whenever
// the list might have.
func (m *Manager) AppControl() (*protocol.AppControlSettings, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil || !m.doc.Capabilities.AppControl {
		return nil, time.Time{}
	}
	return m.doc.AppControl, m.doc.IssuedAt
}

// HostReport returns what the held document asks the host report to carry,
// nil when it asks for none.
func (m *Manager) HostReport() *protocol.HostReportSettings {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil || m.doc.HostReport == nil {
		return nil
	}
	hr := *m.doc.HostReport
	return &hr
}

// Relay returns the held document's patch relay assignment (feature 35), nil
// when this device is not a relay.
func (m *Manager) Relay() *protocol.RelaySettings {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil || m.doc.Relay == nil {
		return nil
	}
	r := *m.doc.Relay
	return &r
}

// Distribution returns the held document's distribution region, nil when
// the workspace has none. Safe on a nil manager (the agent built without
// one): the patch downloader holds this method value either way.
func (m *Manager) Distribution() *protocol.DistributionSettings {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil || m.doc.Distribution == nil {
		return nil
	}
	d := *m.doc.Distribution
	d.Relays = append([]protocol.RegionRelay(nil), d.Relays...)
	return &d
}

// NetworkScan returns the held document's network-scan assignment (PRD 33),
// nil unless the workspace switch is on and this device is a designated
// scanner -- both said by the signed document, nothing else.
func (m *Manager) NetworkScan() *protocol.NetworkScanSettings {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil || !m.doc.Capabilities.NetworkScan || m.doc.NetworkScan == nil {
		return nil
	}
	s := *m.doc.NetworkScan
	s.Ports = append([]int(nil), s.Ports...)
	return &s
}

// WUfB returns the held document's Windows Update for Business policy (nil:
// off for this device) and whether a document is held at all, so a device
// that has not yet heard from the server changes nothing.
func (m *Manager) WUfB() (*protocol.WUfBPolicy, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil {
		return nil, false
	}
	if m.doc.WUfB == nil {
		return nil, true
	}
	p := *m.doc.WUfB
	return &p, true
}

// Baseline returns the held document's configuration baseline (nil: none
// applies and nothing is ordered).
func (m *Manager) Baseline() *protocol.BaselineSettings {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.doc == nil || m.doc.Baseline == nil {
		return nil
	}
	b := *m.doc.Baseline
	b.Rules = append([]protocol.BaselineRule(nil), b.Rules...)
	b.Orders = append([]protocol.BaselineOrder(nil), b.Orders...)
	return &b
}

// Capabilities is Settings().Capabilities.
func (m *Manager) Capabilities() protocol.OpsCapabilities { return m.Settings().Capabilities }

// Isolated reports the isolation in force, if any.
func (m *Manager) Isolated() (id string, until time.Time, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.Applied == nil {
		return "", time.Time{}, false
	}
	return m.st.Applied.ID, m.st.Applied.Until, true
}

// Result is the command answer for the current state.
func (m *Manager) Result() protocol.IsolationCommandResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resultLocked()
}

func (m *Manager) resultLocked() protocol.IsolationCommandResult {
	if m.st.Applied == nil {
		return protocol.IsolationCommandResult{}
	}
	until := m.st.Applied.Until
	return protocol.IsolationCommandResult{
		IsolationID: m.st.Applied.ID, Isolated: true, Until: &until, Backend: m.st.Applied.Backend,
		ControlPathScope: m.st.Applied.Scope,
	}
}

// Apply verifies and adopts a document -- from the poll or from a command --
// and brings the firewall in line with it. The error is about the document
// or the firewall; the result is the state afterwards either way.
func (m *Manager) Apply(ctx context.Context, signed protocol.SignedOpsSettings) (protocol.IsolationCommandResult, error) {
	doc, err := signed.Open(m.opt.Pinned, m.opt.DeviceID)
	if err != nil {
		return m.Result(), err
	}
	m.mu.Lock()
	if m.doc != nil && doc.IssuedAt.Before(m.doc.IssuedAt) {
		m.mu.Unlock()
		return m.Result(), ErrStale
	}
	s := signed
	m.st.Signed, m.doc = &s, &doc
	err = m.reconcileLocked(ctx)
	res := m.resultLocked()
	m.saveLocked()
	m.mu.Unlock()
	m.Flush(ctx)
	return res, err
}

// Reconcile brings the firewall in line with the held document and the
// clock: applies an order that should be in force, removes one that should
// not. Run calls it on start and on every tick.
func (m *Manager) Reconcile(ctx context.Context) error {
	m.mu.Lock()
	err := m.reconcileLocked(ctx)
	m.saveLocked()
	m.mu.Unlock()
	m.Flush(ctx)
	return err
}

// desiredLocked is the order that should be in force now, or nil.
func (m *Manager) desiredLocked(now time.Time) *protocol.IsolationOrder {
	if m.doc == nil || m.doc.Isolation == nil || !m.doc.Capabilities.DeviceIsolation {
		return nil
	}
	o := m.doc.Isolation
	if o.ID == "" {
		return nil
	}
	if _, gone := m.st.Released[o.ID]; gone {
		return nil
	}
	if !now.Before(m.untilLocked(*o, now)) {
		return nil
	}
	return o
}

// untilLocked is when an order ends on this device.
func (m *Manager) untilLocked(o protocol.IsolationOrder, now time.Time) time.Time {
	received, ok := m.st.Received[o.ID]
	if !ok {
		received = now
	}
	until := received.Add(protocol.MaxIsolation)
	if o.ExpiresAt.Before(until) {
		until = o.ExpiresAt
	}
	return until
}

func (m *Manager) reconcileLocked(ctx context.Context) error {
	now := m.opt.Now()
	m.pruneLocked(now)
	if m.doc != nil && m.doc.Isolation != nil && m.doc.Isolation.ID != "" {
		if _, ok := m.st.Received[m.doc.Isolation.ID]; !ok {
			m.st.Received[m.doc.Isolation.ID] = now
		}
	}
	want := m.desiredLocked(now)
	cur := m.st.Applied

	switch {
	case cur != nil && (want == nil || want.ID != cur.ID):
		state, method := protocol.IsolationStateReleased, protocol.IsolationReleaseCommand
		if !now.Before(cur.Until) {
			state, method = protocol.IsolationStateExpired, protocol.IsolationReleaseExpiry
			m.st.Released[cur.ID] = cur.Until
		}
		if err := m.removeLocked(ctx, cur.ID, state, method); err != nil {
			return err
		}
		if want == nil {
			return nil
		}
		return m.applyLocked(ctx, *want, now)
	case cur == nil && want != nil:
		return m.applyLocked(ctx, *want, now)
	case cur == nil && m.doc != nil && m.doc.Isolation != nil && m.doc.Isolation.ID != "" &&
		m.doc.Capabilities.DeviceIsolation:
		// An order this device never put in force because its time had
		// already passed: say so once, so the console does not wait on it.
		o := m.doc.Isolation
		if _, gone := m.st.Released[o.ID]; !gone {
			until := m.untilLocked(*o, now)
			m.st.Released[o.ID] = until
			m.queueLocked(protocol.IsolationReport{IsolationID: o.ID, State: protocol.IsolationStateExpired,
				Method: protocol.IsolationReleaseExpiry, At: now})
		}
	case cur != nil && now.Sub(m.lastApply) >= ReapplyInterval:
		// Same order, still in force: write the rules again, which refreshes
		// what host names resolve to and puts back anything removed by hand.
		return m.writeLocked(ctx, *want, false)
	}
	return nil
}

func (m *Manager) applyLocked(ctx context.Context, o protocol.IsolationOrder, now time.Time) error {
	m.plan = nil
	m.st.Applied = &applied{ID: o.ID, ReceivedAt: m.st.Received[o.ID], Until: m.untilLocked(o, now)}
	if err := m.writeLocked(ctx, o, true); err != nil {
		return err
	}
	org := m.orgLocked()
	status := fmt.Sprintf("Isolated by %s until %s.\n", org, untilWords(m.st.Applied.Until))
	if w := ScopeWords(m.st.Applied.Scope); w != "" {
		status += w + "\n"
	}
	m.writeStatusLocked(status)
	m.notify("Network isolated by "+org,
		fmt.Sprintf("Isolated by %s until %s. Only %s's management server is reachable. "+
			"Contact your IT helpdesk; they can give you a release code.", org, untilWords(m.st.Applied.Until), org))
	m.opt.Log.Warn("device isolated", "isolation_id", o.ID, "until", m.st.Applied.Until, "backend", m.st.Applied.Backend)
	return nil
}

// writeLocked builds the plan and writes the rules. first says this is the
// order's first apply, which is reported; a failed first apply takes out
// whatever half was written and reports the failure.
func (m *Manager) writeLocked(ctx context.Context, o protocol.IsolationOrder, first bool) error {
	now := m.opt.Now()
	fail := func(err error) error {
		if first {
			if b, berr := m.backendLocked(); berr == nil {
				_ = b.Remove(ctx)
			}
			m.st.Applied = nil
			// Not retried on every tick: the console shows the failure, and
			// isolating again is a new order, which is tried afresh.
			m.st.Released[o.ID] = m.untilLocked(o, now)
			m.queueLocked(protocol.IsolationReport{IsolationID: o.ID, State: protocol.IsolationStateFailed,
				At: now, Error: err.Error()})
		}
		m.opt.Log.Error("could not isolate this device", "isolation_id", o.ID, "err", err)
		return err
	}
	b, err := m.backendLocked()
	if err != nil {
		return fail(err)
	}
	proxy := m.opt.Proxy
	if proxy == "" && m.opt.EffectiveProxy != nil {
		// No explicit setting: the connection rides the environment or the
		// system proxy, and that must stay reachable too.
		proxy = m.opt.EffectiveProxy()
	}
	targets, err := ControlPlaneTargets(m.opt.ServerURL, proxy)
	if err != nil {
		return fail(err)
	}
	plan, err := BuildPlan(ctx, o, targets, m.opt.Resolvers(), m.opt.Resolve, m.plan)
	if err != nil {
		return fail(err)
	}
	plan.Self = m.opt.Self()
	if err := b.Apply(ctx, plan); err != nil {
		return fail(err)
	}
	m.plan = &plan
	m.lastApply = now
	scope := b.Scope()
	scopeChanged := false
	if m.st.Applied != nil {
		m.st.Applied.Backend = b.Name()
		if first {
			m.st.Applied.AppliedAt = now
		}
		scopeChanged = m.st.Applied.Scope != scope
		m.st.Applied.Scope = scope
	}
	if scope != protocol.IsolationScopeAgent && (first || scopeChanged) {
		args := []any{"isolation_id", o.ID, "scope", scope, "backend", b.Name()}
		if se, ok := b.(interface{ ScopeError() error }); ok && se.ScopeError() != nil {
			args = append(args, "why", se.ScopeError().Error())
		}
		m.opt.Log.Warn("isolation: the control plane and its proxy stay reachable by more than the agent", args...)
	}
	// A re-apply whose scope moved (the agent restarted outside its service,
	// a cgroup match newly refused) is reported again, so the console never
	// shows a tighter scope than the device has.
	if first || scopeChanged {
		r := protocol.IsolationReport{IsolationID: o.ID, State: protocol.IsolationStateApplied, At: now,
			Backend: b.Name(), ControlPathScope: scope}
		if len(plan.Unresolved) > 0 {
			r.Error = "these exceptions did not resolve and are not reachable: " + strings.Join(plan.Unresolved, ", ")
		}
		m.queueLocked(r)
	}
	return nil
}

// ScopeWords is what a person at the device is told about a control path
// scope wider than the agent: "" for the agent alone.
func ScopeWords(scope string) string {
	switch scope {
	case protocol.IsolationScopeAgent, "":
		return ""
	case protocol.IsolationScopeRoot:
		return "Any program running as root on this device can still reach the management server and its proxy."
	case protocol.IsolationScopeAccount:
		return "Any program running as the agent's user account can still reach the management server and its proxy."
	}
	return "Every program on this device can still reach the management server and its proxy: this firewall cannot limit them to the agent."
}

func (m *Manager) removeLocked(ctx context.Context, id, state, method string) error {
	b, err := m.backendLocked()
	if err == nil {
		err = b.Remove(ctx)
	}
	if err != nil {
		m.opt.Log.Error("could not remove the isolation rules", "isolation_id", id, "err", err)
		return err
	}
	now := m.opt.Now()
	m.st.Applied = nil
	m.plan = nil
	m.queueLocked(protocol.IsolationReport{IsolationID: id, State: state, Method: method, At: now})
	m.writeStatusLocked(fmt.Sprintf("Not isolated. Network access restored at %s.\n", untilWords(now)))
	m.notify("Network access restored", "Your network access has been restored by "+m.orgLocked()+".")
	m.opt.Log.Info("device isolation ended", "isolation_id", id, "state", state, "method", method)
	return nil
}

func (m *Manager) orgLocked() string {
	if m.doc != nil && strings.TrimSpace(m.doc.OrgName) != "" {
		return strings.TrimSpace(m.doc.OrgName)
	}
	return "your organisation"
}

func (m *Manager) notify(title, msg string) {
	if m.opt.Notify != nil {
		go m.opt.Notify(title, msg)
	}
}

func (m *Manager) writeStatusLocked(text string) {
	if m.opt.Dir == "" {
		return
	}
	_ = os.WriteFile(filepath.Join(m.opt.Dir, StatusFile), []byte(text), 0o644) // #nosec G306 -- isolation status text for the person at the device to read
}

// ReleaseWithCode checks an offline release code against the isolation in
// force and, if it is genuine and unexpired, ends it.
func (m *Manager) ReleaseWithCode(ctx context.Context, typed string) error {
	m.mu.Lock()
	err := m.releaseWithCodeLocked(ctx, typed)
	m.saveLocked()
	m.mu.Unlock()
	m.Flush(ctx)
	return err
}

func (m *Manager) releaseWithCodeLocked(ctx context.Context, typed string) error {
	now := m.opt.Now()
	m.pruneLocked(now)
	cur := m.st.Applied
	if cur == nil {
		return ErrNotIsolated
	}
	if len(m.st.Failures) >= MaxFailures {
		return ErrTooManyTries
	}
	if m.doc == nil || len(m.doc.CodeKey) != exceptioncode.KeySize {
		return ErrNoKey
	}
	norm, err := exceptioncode.Normalize(typed)
	if err != nil {
		return err
	}
	_, err = exceptioncode.Verify(m.doc.CodeKey, m.opt.DeviceID, norm,
		[]string{protocol.IsolationReleasePolicy(cur.ID)}, now)
	if err != nil {
		if errors.Is(err, exceptioncode.ErrInvalid) {
			m.st.Failures = append(m.st.Failures, now)
		}
		return err
	}
	m.st.Released[cur.ID] = cur.Until
	return m.removeLocked(ctx, cur.ID, protocol.IsolationStateReleased, protocol.IsolationReleaseOfflineCode)
}

// Flush sends queued reports. Safe to call at any time; a report that does
// not go stays queued for the next call.
func (m *Manager) Flush(ctx context.Context) {
	if m.opt.Report == nil {
		return
	}
	m.mu.Lock()
	pending := append([]protocol.IsolationReport(nil), m.st.Pending...)
	m.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	var sent []protocol.IsolationReport
	for _, r := range pending {
		if err := m.opt.Report(ctx, r); err != nil {
			m.opt.Log.Debug("isolation report not sent; will retry", "err", err)
			break
		}
		sent = append(sent, r)
	}
	if len(sent) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.st.Pending[:0]
	for _, r := range m.st.Pending {
		if !containsReport(sent, r) {
			kept = append(kept, r)
		}
	}
	m.st.Pending = kept
	m.saveLocked()
}

func containsReport(list []protocol.IsolationReport, r protocol.IsolationReport) bool {
	for _, x := range list {
		if x.IsolationID == r.IsolationID && x.State == r.State && x.At.Equal(r.At) {
			return true
		}
	}
	return false
}

// maxPending bounds the report queue of a device that never gets through.
const maxPending = 50

func (m *Manager) queueLocked(r protocol.IsolationReport) {
	m.st.Pending = append(m.st.Pending, r)
	if len(m.st.Pending) > maxPending {
		m.st.Pending = m.st.Pending[len(m.st.Pending)-maxPending:]
	}
}

// pruneLocked forgets failures outside the window and releases that can no
// longer matter.
func (m *Manager) pruneLocked(now time.Time) {
	kept := m.st.Failures[:0]
	for _, f := range m.st.Failures {
		if now.Sub(f) < FailureWindow {
			kept = append(kept, f)
		}
	}
	m.st.Failures = kept
	for id, until := range m.st.Released {
		if now.Sub(until) > 24*time.Hour {
			delete(m.st.Released, id)
			delete(m.st.Received, id)
		}
	}
	for id, at := range m.st.Received {
		if now.Sub(at) > protocol.MaxIsolation+24*time.Hour {
			if m.doc == nil || m.doc.Isolation == nil || m.doc.Isolation.ID != id {
				delete(m.st.Received, id)
			}
		}
	}
}

func (m *Manager) saveLocked() {
	if m.opt.Dir == "" {
		return
	}
	data, err := json.Marshal(m.st)
	if err != nil {
		return
	}
	path := filepath.Join(m.opt.Dir, StateFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		m.opt.Log.Warn("isolation: could not save state", "err", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		m.opt.Log.Warn("isolation: could not save state", "err", err)
	}
}

// Run keeps the device in line with its document and clock until ctx ends:
// it reconciles at once (an unexpired isolation held from before a restart
// is put back; an expired one is taken out), then every tick ends an
// isolation whose time is up, writes the rules again every ReapplyInterval,
// answers release requests from the command line and sends queued reports.
func (m *Manager) Run(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = 2 * time.Second
	}
	if err := m.Reconcile(ctx); err != nil {
		m.opt.Log.Debug("isolation reconcile", "err", err)
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	lastFlush := m.opt.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.serveReleaseRequest(ctx)
		m.mu.Lock()
		now := m.opt.Now()
		due := m.st.Applied != nil && (!now.Before(m.st.Applied.Until) || now.Sub(m.lastApply) >= ReapplyInterval)
		due = due || (m.st.Applied == nil && m.desiredLocked(now) != nil)
		pending := len(m.st.Pending) > 0
		m.mu.Unlock()
		if due {
			_ = m.Reconcile(ctx)
		}
		if pending && now.Sub(lastFlush) >= 30*time.Second {
			m.Flush(ctx)
			lastFlush = now
		}
	}
}

// untilWords is a time in this device's local zone, the way a person reads
// it: "17:45 on Tue 24 Nov".
func untilWords(t time.Time) string {
	return t.Local().Format("15:04 on Mon 2 Jan")
}
