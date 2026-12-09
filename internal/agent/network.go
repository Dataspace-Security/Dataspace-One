package agent

import (
	"context"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Network discovery (PRD 33): a device an administrator designated reports
// its operating system's neighbour table every networkReportEvery. The
// heartbeat answer carries the designation; an agent that was never
// designated reads nothing and sends nothing.

const (
	networkReportEvery = 6 * time.Hour
	networkFirstReport = 2 * time.Minute
)

func (a *Agent) networkLoop(ctx context.Context) {
	t := time.NewTimer(networkFirstReport)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if a.networkObserver.Load() {
			a.reportNeighbors(ctx)
		}
		t.Reset(networkReportEvery)
	}
}

func (a *Agent) reportNeighbors(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	ns, err := collectors.Neighbors(ctx)
	if err != nil {
		a.log.Debug("network discovery: could not read the neighbour table", "err", err)
		return
	}
	if len(ns) == 0 {
		return
	}
	if err := a.api().ReportNeighbors(ctx, protocol.NeighborReport{Neighbors: ns}); err != nil {
		a.log.Debug("network discovery: report not delivered", "err", err)
		return
	}
	a.log.Info("network discovery: reported neighbours", "count", len(ns))
}
