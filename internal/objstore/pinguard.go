package objstore

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// PinGuard answers "may this deployment hold this tenant's objects?" for
// writers that are not routed through Residency (F1). A deployment serves
// one region, its home: a tenant with no pin, or a pin equal to home, is
// allowed; any other pin is ErrUnknownRegion. Pins are cached briefly so a
// per-event caller does not read the database for every record.
type PinGuard struct {
	home   string
	lookup func(ctx context.Context, tenant uuid.UUID) (string, error)
	ttl    time.Duration
	now    func() time.Time

	mu    sync.Mutex
	cache map[uuid.UUID]pinEntry
}

type pinEntry struct {
	pin string
	at  time.Time
}

// NewPinGuard builds a guard. lookup reads the tenant's data_residency pin;
// ttl <= 0 means one minute.
func NewPinGuard(home string, lookup func(ctx context.Context, tenant uuid.UUID) (string, error), ttl time.Duration) *PinGuard {
	if ttl <= 0 {
		ttl = time.Minute
	}
	return &PinGuard{home: strings.TrimSpace(home), lookup: lookup, ttl: ttl, now: time.Now, cache: map[uuid.UUID]pinEntry{}}
}

// Check returns nil when the tenant's objects may be written or read here.
// A lookup error is returned as is (fail closed, not "not configured").
func (g *PinGuard) Check(ctx context.Context, tenant uuid.UUID) error {
	if g == nil {
		return nil
	}
	now := g.now()
	g.mu.Lock()
	e, ok := g.cache[tenant]
	g.mu.Unlock()
	if !ok || now.Sub(e.at) >= g.ttl {
		pin, err := g.lookup(ctx, tenant)
		if err != nil {
			return fmt.Errorf("objstore: read residency pin: %w", err)
		}
		e = pinEntry{pin: strings.TrimSpace(pin), at: now}
		g.mu.Lock()
		g.cache[tenant] = e
		g.mu.Unlock()
	}
	switch {
	case e.pin == "":
		return nil
	case g.home == "":
		return fmt.Errorf("%w: tenant pin %q set but this deployment has no home region (-region)", ErrUnknownRegion, e.pin)
	case e.pin != g.home:
		return fmt.Errorf("%w: tenant pin %q is not served (home is %q)", ErrUnknownRegion, e.pin, g.home)
	}
	return nil
}
