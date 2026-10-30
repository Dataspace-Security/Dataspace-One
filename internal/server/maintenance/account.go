package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// AccountSweepInterval is how often the account clocks are advanced. The
// dunning schedule is measured in days (tenancy.DunningDays) and a trial
// ends at a timestamp; five minutes keeps the recorded step within minutes
// of the clock without making the sweep a load of its own -- it is three
// UPDATEs that touch only rows whose recorded state is behind.
const AccountSweepInterval = 5 * time.Minute

// RunAccountSweep advances every tenant's dunning step, marks consoles
// read-only when a trial ends or dunning reaches day 14, and suspends for
// non-payment at day 30, until ctx ends.
//
// The request path does not depend on this having run: the state function
// in internal/server/tenancy derives the same answer from the clocks on
// every request. What the sweep adds is the record -- which step was
// reached and when read-only began -- so a transition happens once and can
// be acted on once (an email per step is the obvious future caller). Safe
// on every replica for the same reason the quarantine sweep is: each
// statement is idempotent.
//
// Nothing here starts the dunning clock. payment_failed_at is set only by
// the platform endpoint POST /api/v1/account/payment-failed, because no
// payment processor is wired in yet; see docs/features/14-account-lifecycle.md.
func RunAccountSweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(AccountSweepInterval)
	defer ticker.Stop()

	accountSweepOnce(ctx, db, log, reg)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			accountSweepOnce(ctx, db, log, reg)
		}
	}
}

func accountSweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	res, err := db.AdvanceAccountStates(ctx, time.Now())
	reg.WorkerPass("account", err)
	if err != nil {
		log.Warn("account sweep failed", "err", err)
		return
	}
	if res.DunningAdvanced > 0 || res.ReadOnly > 0 || res.Suspended > 0 {
		// Worth a log line at info: each of these is a customer whose console
		// just got worse, and the second and third are support tickets.
		log.Info("account states advanced",
			"dunning_advanced", res.DunningAdvanced,
			"read_only", res.ReadOnly,
			"suspended", res.Suspended)
	}
}
