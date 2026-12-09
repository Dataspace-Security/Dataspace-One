package maintenance

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/discovery/cloud"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// DiscoverySweepInterval is how often connected directory and cloud sources
// are read (PRD 33). Six hours: machines appear over days, and each read is a
// full list from a provider's API, which has its own rate limits.
const DiscoverySweepInterval = 6 * time.Hour

// RunDiscoverySweep reads every connected discovery source, until ctx ends.
// The first pass waits a few minutes after start, so a server restarting in a
// loop does not hammer the providers.
func RunDiscoverySweep(ctx context.Context, db *store.DB, sealer pki.Sealer, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	if sealer == nil {
		return
	}
	first := time.NewTimer(5 * time.Minute)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	}
	t := time.NewTicker(DiscoverySweepInterval)
	defer t.Stop()
	for {
		discoverySweepOnce(ctx, db, sealer, notifier, log, reg)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func discoverySweepOnce(ctx context.Context, db *store.DB, sealer pki.Sealer, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry) {
	tenants, err := db.TenantsWithDiscoverySources(ctx)
	if err != nil {
		reg.WorkerPass("discovery", err)
		return
	}
	rd := &cloud.Reader{}
	var firstErr error
	for _, t := range tenants {
		sources, err := db.DiscoverySources(ctx, t)
		if err != nil {
			firstErr = err
			continue
		}
		for _, s := range sources {
			res, err := cloud.Sync(ctx, db, sealer, notifier, rd, t, s.Kind)
			if err != nil {
				// A provider refusing one workspace's credential is that
				// workspace's problem, recorded on its connection; it is not
				// the worker failing.
				log.Info("discovery: a source read failed", "tenant", t, "source", s.Kind, "err", err)
				continue
			}
			log.Debug("discovery: source read", "tenant", t, "source", s.Kind, "read", res.Read, "new", res.NewWithoutAgent)
		}
	}
	reg.WorkerPass("discovery", firstErr)
}
