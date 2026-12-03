package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// SignupSweepInterval is how often expired, unused sign-ups are deleted.
const SignupSweepInterval = time.Hour

// RunSignupSweep deletes sign-ups that expired without being used, until
// ctx ends. A consumed row is left in place. Idempotent, so every replica
// may run it.
func RunSignupSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(SignupSweepInterval)
	defer ticker.Stop()

	signupSweepOnce(ctx, db, log, reg)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			signupSweepOnce(ctx, db, log, reg)
		}
	}
}

func signupSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	n, err := db.SweepAbandonedSignups(ctx, time.Now())
	reg.WorkerPass("signups", err)
	if err != nil {
		log.Warn("sign-up sweep failed", "err", err)
		return
	}
	if n > 0 {
		log.Info("abandoned sign-ups deleted", "count", n)
	}
}
