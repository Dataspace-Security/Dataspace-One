package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/agent/netscan"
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

// Active network discovery (PRD 33, internal/agent/netscan): a designated
// scanner sweeps its own subnets every IntervalHours while its signed ops
// document carries the assignment. The last run's time is kept in the data
// directory so a restart does not scan again at once.

const (
	scanCheckEvery = 10 * time.Minute
	scanFirstCheck = 5 * time.Minute
	// scanMaxRun bounds one run: a /22 at the slowest rate is
	// 1022 x 7 probes / 1 a second, about two hours.
	scanMaxRun   = 3 * time.Hour
	scanLastFile = "netscan-last.json"
)

func (a *Agent) networkScanLoop(ctx context.Context) {
	t := time.NewTimer(scanFirstCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s := a.ops.NetworkScan(); s != nil && scanDue(a.lastScan(), *s, time.Now()) {
			a.runNetworkScan(ctx, *s)
		}
		t.Reset(scanCheckEvery)
	}
}

// scanDue says whether a run is due under assignment s.
func scanDue(last time.Time, s protocol.NetworkScanSettings, now time.Time) bool {
	h := s.IntervalHours
	if h < protocol.NetworkScanMinIntervalHours {
		h = protocol.NetworkScanMinIntervalHours
	}
	return last.IsZero() || now.Sub(last) >= time.Duration(h)*time.Hour || now.Before(last)
}

func (a *Agent) lastScan() time.Time {
	b, err := os.ReadFile(filepath.Join(a.cfg.DataDir, scanLastFile))
	if err != nil {
		return time.Time{}
	}
	var v struct {
		At time.Time `json:"at"`
	}
	if json.Unmarshal(b, &v) != nil {
		return time.Time{}
	}
	return v.At
}

func (a *Agent) runNetworkScan(ctx context.Context, s protocol.NetworkScanSettings) {
	// Recorded before the run, so a run that crashes the agent or is cut
	// short is not retried in a loop.
	if b, err := json.Marshal(map[string]time.Time{"at": time.Now().UTC()}); err == nil {
		_ = os.WriteFile(filepath.Join(a.cfg.DataDir, scanLastFile), b, 0o600)
	}
	rctx, cancel := context.WithTimeout(ctx, scanMaxRun)
	defer cancel()
	// Stop at once if the assignment is withdrawn mid-run.
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-rctx.Done():
				return
			case <-tick.C:
				if a.ops.NetworkScan() == nil {
					cancel()
					return
				}
			}
		}
	}()
	a.log.Info("network discovery: active scan starting")
	rep := netscan.Run(rctx, netscan.System(), s, netscan.Options{})
	if err := a.api().ReportNetworkScan(ctx, rep); err != nil {
		a.log.Warn("network discovery: scan report not delivered", "err", err)
		return
	}
	a.log.Info("network discovery: active scan reported", "subnets", rep.Subnets, "probed", rep.Probed, "found", len(rep.Hosts))
}
