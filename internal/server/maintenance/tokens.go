package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// TokenSweepInterval is how often expired and exhausted enrollment tokens
// are closed. Tokens are already unusable at expiry; the sweep records the
// close so the audit log shows it without an operator clicking revoke.
const TokenSweepInterval = time.Hour

// RunEnrollmentTokenSweep closes expired and exhausted enrollment tokens
// until ctx ends. Idempotent, so every replica may run it.
func RunEnrollmentTokenSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(TokenSweepInterval)
	defer ticker.Stop()

	enrollmentTokenSweepOnce(ctx, db, log, reg)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			enrollmentTokenSweepOnce(ctx, db, log, reg)
		}
	}
}

func enrollmentTokenSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	n, err := db.SweepEnrollmentTokens(ctx, time.Now())
	reg.WorkerPass("enrollment_tokens", err)
	if err != nil {
		log.Warn("enrollment token sweep failed", "err", err)
		return
	}
	if n > 0 {
		log.Info("enrollment tokens closed", "count", n)
	}
}
