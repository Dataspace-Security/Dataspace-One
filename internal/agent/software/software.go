// Package software lists installed applications and reports them on a
// schedule -- the first slice of fleet visibility: a scheduled, searchable
// inventory, the Fleet/osquery-class capability actually used day to day,
// sequenced ahead of live ad-hoc query per docs/features/06-fleet-visibility.md.
//
// Deliberately not shaped like internal/agent/discovery. A discovery scan
// walks a filesystem and can run for hours, so it is checkpointed, resumable,
// and reports in batches with a generation the server uses to know when the
// scan finished. Listing installed software is a single, fast, in-memory
// operation -- a registry read, a package manager query -- so a Reporter here
// is a plain interval loop: list, send the whole thing, wait for the next
// tick. There is no partial state to resume and no generation to track.
package software

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Item is one installed application or package.
type Item struct {
	Name      string
	Version   string
	Publisher string
}

// Lister enumerates installed software on this device.
//
// Implementations must not retain the input to List, and must not retain the
// slice they return past the call: the caller is free to reuse or discard it.
type Lister interface {
	List() ([]Item, error)
}

// Publisher sends a report through whichever client is current.
type Publisher interface {
	PublishSoftware(ctx context.Context, report protocol.SoftwareReport) error
}

// Options configure a Reporter.
type Options struct {
	Lister    Lister
	Publisher Publisher
	Log       *slog.Logger
	Now       func() time.Time

	// Assess matches the listed software to the signed vulnerability catalogue.
	// A failure here does not stop the software report.
	Assess func(ctx context.Context, items []Item)

	// Interval is how often the inventory is collected and reported. Zero
	// means DefaultInterval.
	Interval time.Duration
}

// DefaultInterval. Installed software changes slowly compared to files
// crossing a channel -- once a day is frequent enough that a newly installed
// application shows up the same business day, and infrequent enough that a
// thousand-device fleet costs one registry read per device per day, not per
// hour.
const DefaultInterval = 24 * time.Hour

// Reporter runs Lister on an interval and publishes what it finds.
type Reporter struct {
	opt Options

	reports atomic.Int64
	errors  atomic.Int64
	// lastRun is unix seconds; zero means never. atomic rather than guarded by
	// a mutex because Stats is read from the heartbeat goroutine while Run
	// writes from its own.
	lastRun atomic.Int64
	// kick asks Run to collect now rather than at the next interval.
	kick chan struct{}
}

// New builds a Reporter. Lister and Publisher are required; a nil Lister
// would panic on the first tick, which is a programming error to catch at
// construction rather than three lines into a background goroutine's first
// run.
func New(opt Options) *Reporter {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Interval <= 0 {
		opt.Interval = DefaultInterval
	}
	return &Reporter{opt: opt, kick: make(chan struct{}, 1)}
}

// SetAssess attaches the vulnerability match. It may be set after New, before
// Run, once the platform that can read the OS version exists.
func (r *Reporter) SetAssess(fn func(context.Context, []Item)) {
	if r == nil {
		return
	}
	r.opt.Assess = fn
}

// RunNow asks a running reporter to collect and report now (the console's
// "Scan now"); a request while one is already pending is the same request.
// False when the reporter cannot run at all.
func (r *Reporter) RunNow() bool {
	if r == nil || r.opt.Lister == nil || r.opt.Publisher == nil {
		return false
	}
	select {
	case r.kick <- struct{}{}:
	default:
	}
	return true
}

// Stats are what the heartbeat reports.
type Stats struct {
	Reports int64
	Errors  int64
	// LastRun is when a report was last attempted, whether or not it
	// succeeded -- "is this still running" and "is it succeeding" are
	// different questions, and Errors answers the second.
	LastRun time.Time
}

func (r *Reporter) Stats() Stats {
	var lastRun time.Time
	if s := r.lastRun.Load(); s != 0 {
		lastRun = time.Unix(s, 0).UTC()
	}
	return Stats{Reports: r.reports.Load(), Errors: r.errors.Load(), LastRun: lastRun}
}

// Run collects and reports on Options.Interval until ctx ends.
//
// The first collection happens immediately rather than after the first
// interval: a freshly enrolled device should show up in the fleet's software
// inventory the same day, not up to a day later.
func (r *Reporter) Run(ctx context.Context) {
	if r.opt.Lister == nil || r.opt.Publisher == nil {
		r.opt.Log.Error("software reporter misconfigured; not running")
		return
	}

	for {
		r.runOnce(ctx)

		select {
		case <-ctx.Done():
			return
		case <-time.After(r.opt.Interval):
		case <-r.kick:
		}
	}
}

func (r *Reporter) runOnce(ctx context.Context) {
	r.lastRun.Store(r.opt.Now().Unix())

	items, err := r.opt.Lister.List()
	if err != nil {
		r.errors.Add(1)
		r.opt.Log.Warn("could not list installed software", "err", err)
		return
	}

	report := protocol.SoftwareReport{
		SentAt: r.opt.Now().UTC(),
		Items:  make([]protocol.SoftwareItem, 0, len(items)),
	}
	for _, it := range items {
		report.Items = append(report.Items, protocol.SoftwareItem{
			Name: it.Name, Version: it.Version, Publisher: it.Publisher,
		})
	}

	if r.opt.Assess != nil {
		r.opt.Assess(ctx, items)
	}

	if err := r.opt.Publisher.PublishSoftware(ctx, report); err != nil {
		r.errors.Add(1)
		r.opt.Log.Debug("software report failed", "err", err)
		return
	}
	r.reports.Add(1)
}
