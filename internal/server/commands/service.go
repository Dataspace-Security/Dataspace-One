package commands

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Clock is injected for tests, the same reason every other service in this
// codebase takes one rather than calling time.Now directly.
type Clock func() time.Time

// Service issues commands and wakes both ends of one.
type Service struct {
	db      *store.DB
	now     Clock
	pending *PendingNotifier
	results *ResultNotifier
}

func New(db *store.DB, now Clock) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, now: now, pending: NewPendingNotifier(), results: NewResultNotifier()}
}

// Pending exposes the notifier the agent-facing long-poll waits on.
func (s *Service) Pending() *PendingNotifier { return s.pending }

// Results exposes the notifier the console-facing dispatch-and-wait call
// waits on.
func (s *Service) Results() *ResultNotifier { return s.results }

// Run polls for commands queued or completed anywhere -- including by
// another replica -- and wakes the local waiters. Returns when ctx ends.
func (s *Service) Run(ctx context.Context, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	// Start slightly in the past so a command created during startup is not
	// missed by the first tick, the same reasoning bundle.Service.Run's own
	// `since` starts one interval early.
	queuedSince := s.now().Add(-pollInterval)
	completedSince := s.now().Add(-pollInterval)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		checkedAt := s.now()

		queued, err := s.db.CommandsQueuedSince(ctx, queuedSince)
		if err != nil {
			log.Warn("command queue poll failed", "err", err)
		} else {
			for _, t := range queued {
				s.pending.Notify(t.TenantID, t.DeviceID)
			}
			queuedSince = checkedAt
		}

		completed, err := s.db.CommandsCompletedSince(ctx, completedSince)
		if err != nil {
			log.Warn("command completion poll failed", "err", err)
		} else {
			for _, id := range completed {
				s.results.Notify(id)
			}
			completedSince = checkedAt
		}
	}
}
