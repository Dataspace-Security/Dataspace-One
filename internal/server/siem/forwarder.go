package siem

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Tuning for the forwarder loop.
const (
	// Interval is how often every destination is checked. A SOC wants events in
	// something close to real time; a minute of latency would be noticed.
	Interval = 10 * time.Second

	// Lag is how far behind "now" the cursor is allowed to read.
	//
	// This is the correctness knob, not a performance one. Events are ordered by
	// received_at, which is the ingest transaction's start time -- so a
	// transaction that started at T and commits at T+2s becomes visible *behind*
	// a cursor that has already passed T. Reading only up to now()-Lag leaves
	// room for those commits to land first.
	//
	// Thirty seconds is far beyond a batch insert's duration. The cost of the
	// margin is thirty seconds of delivery latency; the cost of not having it is
	// events that are silently never forwarded, which is the one failure a SIEM
	// feed must not have.
	Lag = 30 * time.Second

	// BatchSize bounds one delivery. Large enough to drain a burst in a few
	// passes, small enough that a failed send retries cheaply.
	BatchSize = 250

	// MaxBatchesPerPass stops one busy tenant from starving the others: after
	// this many full batches the forwarder moves on and comes back next tick.
	MaxBatchesPerPass = 8

	// DrainDeadline bounds one destination's whole pass, and LeaseTTL is how
	// long the claim on it survives without renewal.
	//
	// The relationship between them is the point, not the numbers. A pass that
	// could outlive its own lease would let a second forwarder claim a
	// destination the first is still draining -- both reading the same cursor,
	// which is the exact double-delivery the lease exists to prevent. Bounding
	// the drain makes that impossible rather than unlikely: the pass is over
	// well before the lease can expire.
	DrainDeadline = 90 * time.Second
	LeaseTTL      = 5 * time.Minute
)

// Forwarder delivers events to every enabled destination.
//
// One pass, sequentially, over all destinations. Not a goroutine per
// destination: the work is IO-bound on someone else's collector, the volume is
// a few hundred events a second across a deployment, and a sequential loop that
// is obviously correct beats a concurrent one that occasionally double-sends.
type Forwarder struct {
	db     *store.DB
	host   string
	reach  Reach
	sealer pki.Sealer
	// people shows each event's user under the tenant's pseudonym setting.
	people *people.Resolver

	// newSink is swappable so tests can deliver without a network.
	newSink func(Destination) (Sink, error)

	// planAllows, when set, says whether a tenant's plan includes SIEM
	// export; nil delivers for everyone (the private edition).
	planAllows func(context.Context, uuid.UUID) bool

	// panics counts passes that panicked and were recovered (Panics).
	panics atomic.Int64
}

// Panics is how many forwarder passes have panicked and been recovered.
func (f *Forwarder) Panics() int64 { return f.panics.Load() }

// PausedForPlan is what a destination shows while its workspace's plan does
// not include SIEM export.
const PausedForPlan = "Paused: SIEM export is on the Team plan. Nothing is sent until the workspace upgrades; events in the meantime are delivered then."

// WithPlanCheck makes the forwarder skip the destinations of workspaces whose
// plan does not include SIEM export. The cursor is left where it is, so an
// upgrade delivers what was held, at the usual MaxBatchesPerPass pace.
func (f *Forwarder) WithPlanCheck(allows func(context.Context, uuid.UUID) bool) *Forwarder {
	f.planAllows = allows
	return f
}

// NewForwarder builds the worker. host is what appears in the CEF header and
// syslog hostname -- the control plane's identity, since that is what the SOC
// needs in order to know which deployment a message came from.
func NewForwarder(db *store.DB, host string, reach Reach, sealer pki.Sealer) *Forwarder {
	if host == "" {
		host = "dlp"
	}
	return &Forwarder{
		db: db, host: host,
		reach: reach, sealer: sealer, newSink: NewSink,
		people: people.NewResolver(db, sealer),
	}
}

func (f *Forwarder) Run(ctx context.Context, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := f.passSafely(ctx, log); err != nil && ctx.Err() == nil {
			log.Warn("siem forwarder pass failed", "err", err)
		}
	}
}

// passSafely is Pass with a recover: one destination's bad data or a sink's
// bug must cost that pass, not the whole server process (this loop runs on
// its own goroutine, where an unrecovered panic is fatal). The panic is
// logged with its stack, counted, and the next tick runs as usual.
func (f *Forwarder) passSafely(ctx context.Context, log *slog.Logger) (err error) {
	defer func() {
		if v := recover(); v != nil {
			f.panics.Add(1)
			log.Error("siem forwarder pass panicked; recovered", "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
			err = fmt.Errorf("siem: forwarder pass panicked: %v", v)
		}
	}()
	return f.Pass(ctx, log)
}

// Pass runs one round over every enabled destination.
func (f *Forwarder) Pass(ctx context.Context, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	dests, err := f.db.EnabledSIEMDestinations(ctx)
	if err != nil {
		return fmt.Errorf("siem: list destinations: %w", err)
	}
	for _, d := range dests {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f.planAllows != nil {
			if !f.planAllows(ctx, d.TenantID) {
				if d.LastError != PausedForPlan {
					if err := f.db.RecordSIEMFailure(ctx, d.TenantID, d.ID, PausedForPlan); err != nil {
						log.Warn("could not record siem pause", "destination", d.Name, "err", err)
					}
				}
				continue
			}
			if d.LastError == PausedForPlan {
				if err := f.db.ClearSIEMFailure(ctx, d.TenantID, d.ID); err != nil {
					log.Warn("could not clear siem pause", "destination", d.Name, "err", err)
				}
			}
		}
		if err := f.drain(ctx, d); err != nil {
			if errors.Is(err, store.ErrSIEMLeaseLost) {
				log.Warn("siem drain lost its lease before recording progress", "destination", d.ID)
				continue
			}
			// Recorded on the destination so the console can show the tenant
			// why their feed is quiet. A SIEM feed failing invisibly is how a
			// SOC ends up believing it has coverage it does not have.
			if rerr := f.db.RecordSIEMFailure(ctx, d.TenantID, d.ID, err.Error()); rerr != nil {
				log.Warn("could not record siem failure", "destination", d.Name, "err", rerr)
			}
			log.Warn("siem delivery failed",
				"tenant", d.TenantID, "destination", d.Name, "kind", d.Kind, "err", err)
		}
	}
	return nil
}

// drain sends everything currently due for one destination.
func (f *Forwarder) drain(ctx context.Context, d store.SIEMDestination) error {
	dest, err := f.destination(ctx, d)
	if err != nil {
		return err
	}

	// Claim it. Another replica holding the lease is the normal case in a
	// multi-replica deployment and is not a failure -- the events are being
	// delivered, just not by us.
	// Identify this drain, not just this process: a replacement drain's
	// lease must not let an older drain in this process advance its cursor.
	holder := uuid.NewString()
	held, cursorAt, cursorID, err := f.db.LeaseSIEMDestination(ctx, d.TenantID, d.ID, holder, LeaseTTL)
	if err != nil {
		return fmt.Errorf("siem: lease: %w", err)
	}
	if !held {
		return nil
	}
	defer func() {
		// Detached from ctx: on shutdown the lease should still be released, and
		// a cancelled context would skip exactly that.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = f.db.ReleaseSIEMDestination(rctx, d.TenantID, d.ID, holder)
	}()
	d.CursorAt, d.CursorID = cursorAt, cursorID

	ctx, cancel := context.WithTimeout(ctx, DrainDeadline)
	defer cancel()

	sink, err := f.newSink(dest)
	if err != nil {
		return err
	}
	defer sink.Close()

	if err := f.drainEvents(ctx, d, dest, sink, holder); err != nil {
		return err
	}
	if is, ok := sink.(IncidentSink); ok {
		return f.drainIncidents(ctx, d, is, holder)
	}
	return nil
}

// drainEvents sends the events due for one destination.
func (f *Forwarder) drainEvents(ctx context.Context, d store.SIEMDestination, dest Destination, sink Sink, holder string) error {
	for i := 0; i < MaxBatchesPerPass; i++ {
		events, err := f.db.EventsAfter(ctx, d.TenantID, d.CursorAt, d.CursorID, Lag, BatchSize)
		if err != nil {
			return fmt.Errorf("siem: read events: %w", err)
		}
		if len(events) == 0 {
			return nil
		}

		// Filtered after reading, not in SQL. The cursor must advance past
		// events the destination did not want, or a destination with a high
		// MinRisk would re-read the same low-risk events on every pass forever.
		wanted := dest.Filter(events)
		if len(wanted) > 0 {
			// The SIEM gets the user the way the tenant's lists show it: a
			// pseudonym while pseudonyms are on, nothing if the setting
			// cannot be read. Events are forwarded within a minute, before
			// any case is opened, so a later reveal never reaches the SIEM.
			view, err := f.people.ForTenant(ctx, d.TenantID)
			if err != nil {
				view = people.Opaque()
			}
			for i := range wanted {
				wanted[i].ActorUser, _ = view.User(wanted[i].ActorUser, false)
				// The claimed mailbox is personal data under the same rule as
				// a user, so it travels under the tenant's pseudonym setting
				// too: a pseudonym while it is on, the address when it is
				// off. It is never copied into ActorUser -- an event whose
				// user is empty because only a mailbox was claimed must not
				// surface that address as who did it.
				wanted[i].UnverifiedMailbox, _ = view.User(wanted[i].UnverifiedMailbox, false)
				wanted[i].ObjectPath = view.Path(wanted[i].ObjectPath, false)
				wanted[i].DestinationDetail = view.Path(wanted[i].DestinationDetail, false)
			}
			if err := sink.Send(ctx, f.host, wanted); err != nil {
				return err
			}
		}

		last := events[len(events)-1]
		received := make([]time.Time, len(wanted))
		for i := range wanted {
			received[i] = wanted[i].ReceivedAt
		}
		if err := f.db.AdvanceSIEMCursor(ctx, d.TenantID, d.ID,
			last.ReceivedAt, last.ID, len(wanted), holder, store.SIEMBatchTiming(time.Now(), received)); err != nil {
			// The send succeeded and the cursor did not move, so the next pass
			// re-sends this batch. At-least-once, in the direction that keeps
			// events rather than loses them.
			return fmt.Errorf("siem: advance cursor: %w", err)
		}

		d.CursorAt, d.CursorID = last.ReceivedAt, ptr(last.ID)

		if len(events) < BatchSize {
			return nil
		}
	}
	return nil
}

// drainIncidents sends the incidents that changed since the destination's
// incident cursor, under the same rules as events: the user as the tenant's
// lists show it (never revealed), the cursor moved only past what was sent,
// and MinRisk not applied -- an incident's risk changes as it grows, and a
// SIEM that saw an incident open but never saw it resolve would hold a
// case open forever.
func (f *Forwarder) drainIncidents(ctx context.Context, d store.SIEMDestination, sink IncidentSink, holder string) error {
	at, id, err := f.db.SIEMIncidentCursor(ctx, d.TenantID, d.ID)
	if err != nil {
		return fmt.Errorf("siem: read incident cursor: %w", err)
	}
	for i := 0; i < MaxBatchesPerPass; i++ {
		incidents, err := f.db.IncidentsChangedAfter(ctx, d.TenantID, at, id, Lag, BatchSize)
		if err != nil {
			return fmt.Errorf("siem: read incidents: %w", err)
		}
		if len(incidents) == 0 {
			return nil
		}
		view, err := f.people.ForTenant(ctx, d.TenantID)
		if err != nil {
			view = people.Opaque()
		}
		for i := range incidents {
			incidents[i].UserRef, _ = view.User(incidents[i].UserRef, false)
		}
		if err := sink.SendIncidents(ctx, f.host, incidents); err != nil {
			return err
		}
		last := incidents[len(incidents)-1]
		if err := f.db.AdvanceSIEMIncidentCursor(ctx, d.TenantID, d.ID,
			last.UpdatedAt, last.ID, len(incidents), holder); err != nil {
			return fmt.Errorf("siem: advance incident cursor: %w", err)
		}
		at, id = last.UpdatedAt, ptr(last.ID)
		if len(incidents) < BatchSize {
			return nil
		}
	}
	return nil
}

// destination converts a stored row into the sink's view of it, unsealing the
// webhook secret at the last possible moment.
func (f *Forwarder) destination(ctx context.Context, d store.SIEMDestination) (Destination, error) {
	dest := Destination{
		Name:    d.Name,
		Kind:    d.Kind,
		URL:     d.URL,
		MinRisk: d.MinRisk,
		Reach:   f.reach,
		Config:  d.Config,
	}

	if len(d.SecretSealed) > 0 {
		if f.sealer == nil {
			return Destination{}, fmt.Errorf("siem: no sealer configured")
		}
		secret, err := f.sealer.Open(ctx, d.SecretSealed)
		if err != nil {
			return Destination{}, fmt.Errorf("siem: unseal webhook secret: %w", err)
		}
		dest.Secret = secret
	}
	return dest, nil
}

func ptr(id uuid.UUID) *uuid.UUID { return &id }
