// Package status answers "is the platform up" for the public status page.
//
// Six components, each probed live rather than inferred from metrics: the
// page is read by someone whose console just failed to load, and a number
// that was true at the last scrape is not what they are asking. The probes
// are cheap -- a ping, a rolled-back insert, a count, a cached discovery
// document -- and the answer is held for thirty seconds, because the page
// is served without sign-in and a probe per request would hand anyone on the
// internet a way to make the database work.
//
// History is a different question from "now": it is what the sampling tick
// wrote to status_samples every five minutes, read back as one cell per day.
package status

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Component names. Stable strings: they are the keys status_samples is
// written under, so renaming one orphans its history.
const (
	Console        = "Console"
	AgentAPI       = "Agent API"
	EventIngestion = "Event ingestion"
	BundleSigning  = "Bundle signing"
	WebhooksSIEM   = "Webhooks & SIEM"
	SignIn         = "Sign-in (SSO, email codes)"
)

// Components lists every component in the order the page shows them.
var Components = []string{Console, AgentAPI, EventIngestion, BundleSigning, WebhooksSIEM, SignIn}

const (
	// CacheTTL is how long one set of probe results is served for.
	CacheTTL = 30 * time.Second
	// SampleInterval is how often the tick writes a row per component.
	SampleInterval = 5 * time.Minute
	// HistoryDays is the window the page draws and the samples are kept for.
	HistoryDays = 90
	// KeepIncidents is how long an operator-written incident stays on the
	// page, as its copy promises.
	KeepIncidents = 2 * 365 * 24 * time.Hour
	// ProbeTimeout bounds one full round of probes. The discovery check is
	// the only one that leaves the machine, and it is cached hourly.
	ProbeTimeout = 10 * time.Second

	// Latency bands for the database probes. Agents retry, so a slow answer
	// is degraded rather than down; past two seconds the agent's own request
	// deadline is in play and the honest word is outage.
	degradedAfter = 250 * time.Millisecond
	outageAfter   = 2 * time.Second
)

// Component is one row of the page's live state.
type Component struct {
	Name   string
	Note   string
	Status store.Status
}

// Options are the facts about the deployment the probes cannot discover
// from the database.
type Options struct {
	// ConsoleDir is where the built console is served from; empty when this
	// instance does not serve it (an API-only replica).
	ConsoleDir string
	// SignerLoaded is whether the bundle signing service is configured --
	// without it, no policy can be published.
	SignerLoaded bool
	// Discover checks that one identity provider's discovery document is
	// reachable. Nil when single sign-on is not configured on this
	// deployment, in which case the sign-in component reports on the email
	// code path only.
	Discover func(ctx context.Context, issuer string) error
	// Region is the static label for where this deployment runs, printed on
	// the page and stamped on incidents. Informational.
	Region string
	Now    func() time.Time
}

// Service probes, caches and samples.
type Service struct {
	db  *store.DB
	opt Options

	mu       sync.Mutex
	cached   *Snapshot
	cachedAt time.Time
}

// Snapshot is one answer to "how is the platform", with its history and the
// operator's incidents, all taken at the same moment.
type Snapshot struct {
	At         time.Time
	Region     string
	Components []Component
	Histories  map[string]store.StatusHistory
	Incidents  []store.StatusIncident
}

// Overall is the worst component: the banner at the top of the page.
func (s Snapshot) Overall() store.Status {
	worst := store.StatusOK
	for _, c := range s.Components {
		if c.Status.Worse(worst) {
			worst = c.Status
		}
	}
	return worst
}

func New(db *store.DB, opt Options) *Service {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Service{db: db, opt: opt}
}

// Region is the deployment's static region label.
func (s *Service) Region() string { return s.opt.Region }

// Snapshot returns the current state, probing only when the cached answer is
// older than CacheTTL.
func (s *Service) Snapshot(ctx context.Context) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached != nil && s.opt.Now().Sub(s.cachedAt) < CacheTTL {
		return *s.cached, nil
	}
	snap, err := s.take(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	s.cached, s.cachedAt = &snap, s.opt.Now()
	return snap, nil
}

// Invalidate drops the cached answer, so an incident just posted is on the
// page the operator reloads to check it.
func (s *Service) Invalidate() {
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
}

func (s *Service) take(ctx context.Context) (Snapshot, error) {
	now := s.opt.Now()
	components := s.Probe(ctx)
	histories, err := s.db.StatusHistories(ctx, now, HistoryDays)
	if err != nil {
		return Snapshot{}, err
	}
	incidents, err := s.db.ListStatusIncidents(ctx, 50)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		At: now, Region: s.opt.Region, Components: components,
		Histories: histories, Incidents: incidents,
	}, nil
}

// Probe runs every probe now, concurrently, bounded by ProbeTimeout. It
// never fails: a probe that errors is a component that is down, which is an
// answer, not an error.
func (s *Service) Probe(ctx context.Context) []Component {
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()

	probes := []func(context.Context) Component{
		s.probeConsole, s.probeAgentAPI, s.probeIngestion,
		s.probeSigning, s.probeSinks, s.probeSignIn,
	}
	out := make([]Component, len(probes))
	var wg sync.WaitGroup
	for i, probe := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = probe(ctx)
		}()
	}
	wg.Wait()
	return out
}

func (s *Service) probeConsole(context.Context) Component {
	c := Component{Name: Console, Status: store.StatusOK}
	if s.opt.ConsoleDir == "" {
		c.Note = "not served by this instance"
		return c
	}
	if _, err := os.Stat(filepath.Join(s.opt.ConsoleDir, "index.html")); err != nil {
		c.Status, c.Note = store.StatusOutage, "console is not built"
		return c
	}
	c.Note = "serving the built console"
	return c
}

func (s *Service) probeAgentAPI(ctx context.Context) Component {
	c := Component{Name: AgentAPI}
	started := s.opt.Now()
	err := s.db.AppPool().Ping(ctx)
	c.Status, c.Note = band(s.opt.Now().Sub(started), err, "database unreachable")
	if err == nil {
		c.Note = "check-in, events, bundles · db " + c.Note
	}
	return c
}

func (s *Service) probeIngestion(ctx context.Context) Component {
	c := Component{Name: EventIngestion}
	started := s.opt.Now()
	err := s.db.ProbeWritePath(ctx)
	c.Status, c.Note = band(s.opt.Now().Sub(started), err, "database refused a write")
	if err == nil {
		c.Note = "write path · " + c.Note
	}
	return c
}

func (s *Service) probeSigning(context.Context) Component {
	if !s.opt.SignerLoaded {
		return Component{Name: BundleSigning, Status: store.StatusOutage,
			Note: "no signing key loaded; policies cannot be published"}
	}
	return Component{Name: BundleSigning, Status: store.StatusOK, Note: "policy publish"}
}

func (s *Service) probeSinks(ctx context.Context) Component {
	c := Component{Name: WebhooksSIEM, Status: store.StatusOK}
	h, err := s.db.OutboundSinkHealth(ctx)
	switch {
	case err != nil:
		c.Status, c.Note = store.StatusOutage, "could not read destination health"
	case h.Enabled == 0:
		c.Note = "outbound delivery · no destinations configured"
	case h.Failing == 0:
		c.Note = "outbound delivery · all destinations delivering"
	case h.FailingTenants < 2:
		// Destinations are customers' own endpoints. One tenant pointing at a
		// collector that is down, or at a host that does not resolve, is not a
		// platform fault, and with few destinations on a deployment it used to
		// turn the public page -- and every user's banner -- to "outage".
		c.Note = "outbound delivery · destination failures are reported to the tenants that own them"
	default:
		// Several tenants failing together points at the platform's own egress.
		// Never "outage" from endpoints the platform does not control.
		c.Status, c.Note = store.StatusDegraded, "outbound delivery · destinations failing for several tenants"
	}
	// Count-free on purpose: the probe reads every tenant's destinations, and
	// this note is public. How many exist is deployment-wide scale, not news.
	return c
}

func (s *Service) probeSignIn(ctx context.Context) Component {
	c := Component{Name: SignIn, Status: store.StatusOK, Note: "identity"}
	if s.opt.Discover == nil {
		c.Note = "identity · single sign-on not configured; email codes only"
		return c
	}
	issuers, err := s.db.OIDCIssuers(ctx)
	if err != nil {
		c.Status, c.Note = store.StatusOutage, "could not read identity providers"
		return c
	}
	if len(issuers) == 0 {
		c.Note = "identity · no identity providers configured yet"
		return c
	}
	unreachable := 0
	for _, issuer := range issuers {
		if err := s.opt.Discover(ctx, issuer); err != nil {
			unreachable++
		}
	}
	// Each issuer is a workspace's own identity provider, as SIEM
	// destinations are their own collectors (probeSinks): one workspace
	// whose IdP is down, or whose issuer URL is mistyped, is not a platform
	// sign-in fault, and with few workspaces on a deployment it used to turn
	// the public page -- and every user's banner -- to "outage". Several
	// failing together points at the platform's own egress: degraded, never
	// outage, since email codes still sign everyone in.
	switch {
	case unreachable == 0:
		c.Note = "identity · all identity providers reachable"
	case unreachable < 2:
		c.Note = "identity · an identity provider's problems are reported to the workspace that owns it"
	default:
		c.Status, c.Note = store.StatusDegraded, "identity · identity providers unreachable for several workspaces; email codes still work"
	}
	return c
}

// band turns a probe's latency and error into a status and a note.
func band(took time.Duration, err error, down string) (store.Status, string) {
	switch {
	case err != nil:
		return store.StatusOutage, down
	case took > outageAfter:
		return store.StatusOutage, fmt.Sprintf("answered in %s", took.Round(time.Millisecond))
	case took > degradedAfter:
		return store.StatusDegraded, fmt.Sprintf("slow: %s", took.Round(time.Millisecond))
	}
	return store.StatusOK, took.Round(time.Millisecond).String()
}

// --- The sampling tick ----------------------------------------------------

// Run writes one sample per component every SampleInterval until ctx ends,
// and prunes what has aged out of the windows. Safe on every replica: the
// sample key is the minute, so two replicas agree rather than duplicate, and
// deleting a row the other already deleted is not an error.
func (s *Service) Run(ctx context.Context, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(SampleInterval)
	defer ticker.Stop()

	// Once before the first tick, for the same reason the fleet gauges do: a
	// restart must not leave a five-minute hole that reads as "no data".
	s.SampleOnce(ctx, log, reg)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.SampleOnce(ctx, log, reg)
		}
	}
}

// SampleOnce is one pass of Run.
func (s *Service) SampleOnce(ctx context.Context, log *slog.Logger, reg *metrics.Registry) {
	now := s.opt.Now()
	components := s.Probe(ctx)
	samples := make([]store.StatusSample, 0, len(components))
	for _, c := range components {
		samples = append(samples, store.StatusSample{Component: c.Name, Status: c.Status})
	}
	err := s.db.RecordStatusSamples(ctx, now, samples)
	if err == nil {
		_, err = s.db.PruneStatusSamples(ctx, now, HistoryDays*24*time.Hour)
	}
	if err == nil {
		_, err = s.db.PruneStatusIncidents(ctx, now, KeepIncidents)
	}
	reg.WorkerPass("status_samples", err)
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Warn("status samples not written", "err", err)
	}
}
