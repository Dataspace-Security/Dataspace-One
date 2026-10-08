// Package bundle compiles, signs, and distributes policy bundles.
package bundle

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
)

// pollInterval is how often one replica asks the database whether any bundle
// changed. Policy distribution targets fifteen minutes fleet-wide, so a couple
// of seconds of detection latency is free.
const pollInterval = 2 * time.Second

type target struct {
	tenantID uuid.UUID
	groupID  uuid.UUID // uuid.Nil for the tenant-wide bundle
}

func targetOf(tenantID uuid.UUID, groupID *uuid.UUID) target {
	t := target{tenantID: tenantID}
	if groupID != nil {
		t.groupID = *groupID
	}
	return t
}

// Notifier wakes long-polling agents when a new bundle is published.
//
// One poller per replica queries for changes and fans out to every waiter, so a
// fleet of fifty thousand held connections costs one query per interval rather
// than fifty thousand. A publish on another replica is picked up the same way,
// which is why detection goes through the database rather than through an
// in-process signal alone.
type Notifier struct {
	mu      sync.Mutex
	waiters map[target]map[chan int64]struct{}
}

func NewNotifier() *Notifier {
	return &Notifier{waiters: make(map[target]map[chan int64]struct{})}
}

// Wait blocks until a bundle newer than `since` exists for the target, the
// context ends, or the timeout expires. It reports whether something arrived.
func (n *Notifier) Wait(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID,
	since int64, timeout time.Duration) bool {

	key := targetOf(tenantID, groupID)
	// Buffered: Notify must never block on a waiter that has already gone away.
	ch := make(chan int64, 1)

	n.mu.Lock()
	if n.waiters[key] == nil {
		n.waiters[key] = make(map[chan int64]struct{})
	}
	n.waiters[key][ch] = struct{}{}
	n.mu.Unlock()

	defer func() {
		n.mu.Lock()
		delete(n.waiters[key], ch)
		if len(n.waiters[key]) == 0 {
			delete(n.waiters, key)
		}
		n.mu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case version := <-ch:
			if version > since {
				return true
			}
			// A notification for a version this agent already holds. Keep
			// waiting rather than returning: answering with "no change" would
			// restart the poll cycle for nothing.
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// Notify wakes everything waiting on a target.
func (n *Notifier) Notify(tenantID uuid.UUID, groupID *uuid.UUID, version int64) {
	key := targetOf(tenantID, groupID)

	n.mu.Lock()
	defer n.mu.Unlock()

	for ch := range n.waiters[key] {
		select {
		case ch <- version:
		default:
			// Already has a pending notification; it will re-check the version.
		}
	}
}

// NotifyTenant wakes every waiter in the tenant, whatever its group.
//
// A ring promotion makes an existing bundle visible to more devices without
// publishing anything, so there is no group to address. Waking a waiter that
// then finds nothing new for its ring is cheap: it re-polls. Not waking it
// leaves the device on the old bundle until its long poll times out.
func (n *Notifier) NotifyTenant(tenantID uuid.UUID, version int64) {
	n.mu.Lock()
	defer n.mu.Unlock()

	for key, waiters := range n.waiters {
		if key.tenantID != tenantID {
			continue
		}
		for ch := range waiters {
			select {
			case ch <- version:
			default:
			}
		}
	}
}

// Run polls for bundles published anywhere -- including by another replica --
// and wakes the local waiters. It returns when ctx ends.
func (s *Service) Run(ctx context.Context, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	// Start slightly in the past so a bundle published during startup is not
	// missed by the first tick.
	since := s.now().Add(-pollInterval)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		checkedAt := s.now()
		heads, err := s.db.BundleHeadsSince(ctx, since)
		if err != nil {
			// Leave `since` where it is so the next tick re-covers this window.
			log.Warn("bundle poll failed", "err", err)
			continue
		}

		for _, h := range heads {
			s.notifier.Notify(h.TenantID, h.DeviceGroupID, h.Version)
		}
		since = checkedAt
	}
}
