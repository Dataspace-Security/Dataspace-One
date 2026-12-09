package agent

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/osbaseline"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// OS configuration from the signed ops document: Windows Update for
// Business deferrals (PRD 7.5) and configuration baselines (PRD 7.20).
// Both act only on what the verified document says; the loop itself adds
// no authority.

// osConfigTick is how often the loop looks at the ops document it holds.
const osConfigTick = time.Minute

// wufbReapply re-applies an unchanged WUfB policy, so a value someone
// changed by hand comes back.
const wufbReapply = 6 * time.Hour

// minBaselineInterval bounds how often a document can make the device
// evaluate.
const minBaselineInterval = 15 * time.Minute

func (a *Agent) osConfigLoop(ctx context.Context) {
	if a.ops == nil {
		return
	}
	eval := osbaseline.New(osbaseline.NativeHost{}, filepath.Join(a.cfg.DataDir, "baseline"))
	var (
		wufbKey    string
		wufbAt     time.Time
		evalAt     time.Time
		ordersSeen string
	)
	for {
		if p, held := a.ops.WUfB(); held {
			key := fmt.Sprintf("%+v", p)
			if key != wufbKey || time.Since(wufbAt) >= wufbReapply {
				if err := patchengine.ApplyWUfB(p); err != nil {
					a.log.Warn("windows update for business policy not fully applied", "err", err)
				} else {
					wufbKey, wufbAt = key, time.Now()
				}
			}
		}
		if b := a.ops.Baseline(); b != nil {
			interval := time.Duration(b.IntervalMinutes) * time.Minute
			if interval < minBaselineInterval {
				interval = minBaselineInterval
			}
			orders := orderSet(b.Orders)
			if time.Since(evalAt) >= interval || orders != ordersSeen {
				rep := protocol.BaselineReport{
					Orders:  eval.Act(ctx, b.Orders),
					Results: eval.Evaluate(ctx, b.Rules),
				}
				if err := a.api().PostBaseline(ctx, rep); err != nil {
					a.log.Debug("baseline report not sent; will retry", "err", err)
				} else {
					evalAt, ordersSeen = time.Now(), orders
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(osConfigTick):
		}
	}
}

// orderSet names the listed orders, to notice a new one.
func orderSet(os []protocol.BaselineOrder) string {
	ids := make([]string, 0, len(os))
	for _, o := range os {
		ids = append(ids, o.ID)
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}
