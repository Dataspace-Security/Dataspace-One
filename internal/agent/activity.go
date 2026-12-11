package agent

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/activitylog"
	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// The full activity log (docs/design/ACTIVITY_LOG.md), on the agent's side:
// every evaluated observation becomes a metadata-only protocol.Activity,
// written to the device's one-year local store and uploaded to the control
// plane's archive; per-channel counts ride the heartbeat.

// activityBatch is how many records one upload carries at most.
const activityBatch = 1000

// activityNotServedWait is how long the agent waits before asking a control
// plane that does not take activity (an older server, or the archive switched
// off) again. Nothing is lost meanwhile: the records stay on the device.
const activityNotServedWait = time.Hour

// noteActivity records one decision in the activity log and the counters.
// reported is whether the same decision produced an event.
func (a *Agent) noteActivity(result decision.Result, reported bool, channel string) {
	day := time.Now().UTC().Format("2006-01-02")
	if result.Excluded {
		// Outside the monitoring scope: counted, never recorded. The event is
		// empty by design, so the channel comes from the observation.
		a.actCounts.add(day, channel, func(c *protocol.ActivityCount) { c.Excluded++ })
		return
	}
	a.actCounts.add(day, result.Event.Channel, func(c *protocol.ActivityCount) {
		c.Evaluated++
		if reported {
			c.Reported++
		}
		if !result.Inspected {
			c.NotInspected++
		}
	})
	if a.activity == nil {
		return
	}
	a.activity.Append(activityOf(result, reported))
}

// activityOf projects a decision onto an activity record. Field by field,
// deliberately: the event carries evidence and, on the AI channels, the
// transcript, and neither may reach the activity log.
func activityOf(r decision.Result, reported bool) protocol.Activity {
	ev := r.Event
	act := protocol.Activity{
		Schema:          protocol.ActivitySchema,
		ActivityID:      newActivityID(),
		DeviceID:        ev.DeviceID,
		OccurredAt:      ev.OccurredAt,
		Channel:         ev.Channel,
		Operation:       ev.Operation,
		CorrelationID:   ev.CorrelationID,
		SourceComponent: ev.SourceComponent,
		Actor:           protocol.Actor{User: ev.Actor.User, SID: ev.Actor.SID, Process: ev.Actor.Process},
		Object:          ev.Object,
		Destination:     ev.Destination,
		Label:           ev.Classification.Label,
		Inspected:       r.Inspected,
		Detectors:       ev.Matches,
		Datasets:        ev.Datasets,
		Fingerprints:    ev.Fingerprints,
		Verdict:         string(r.Verdict),
		Applied:         r.Applied,
		PolicyID:        ev.Verdict.PolicyID,
		PolicyVersion:   ev.Verdict.PolicyVersion,
		AgentVersion:    ev.Agent.Version,
		BundleVersion:   ev.Agent.BundleVersion,
		Mode:            ev.Agent.Mode,
	}
	if act.Verdict == "" {
		act.Verdict = "allow"
	}
	if reported {
		act.EventID = ev.EventID
	}
	return act
}

func newActivityID() string {
	if id, err := uuid.NewV7(); err == nil {
		return id.String()
	}
	return uuid.NewString()
}

// activityLoop flushes the local log, uploads it with its daily receipts, and
// prunes it, until ctx ends. The final flush is Run's, after the decision loop
// has drained.
func (a *Agent) activityLoop(ctx context.Context) {
	if a.activity == nil {
		return
	}
	every := a.cfg.ActivityUploadInterval
	if every <= 0 {
		every = 5 * time.Minute
	}
	flush := time.NewTicker(15 * time.Second)
	defer flush.Stop()
	upload := time.NewTimer(jitter(every))
	defer upload.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	_ = a.activity.Prune()
	notServedLogged := false

	for {
		select {
		case <-ctx.Done():
			return
		case <-flush.C:
			if a.activity.Due() {
				if err := a.activity.Flush(); err != nil {
					a.log.Warn("could not write the activity log", "err", err)
				}
			}
		case <-prune.C:
			if err := a.activity.Prune(); err != nil {
				a.log.Warn("could not prune the activity log", "err", err)
			}
		case <-upload.C:
			wait, err := a.uploadActivity(ctx)
			switch {
			case err == nil:
				notServedLogged = false
			case client.IsNotServed(err):
				if !notServedLogged {
					a.log.Info("the control plane does not take activity uploads; keeping activity on this device",
						"err", err, "retry_in", activityNotServedWait)
					notServedLogged = true
				}
				wait = activityNotServedWait
			default:
				a.log.Debug("activity upload failed", "err", err)
			}
			if wait <= 0 {
				wait = every
			}
			upload.Reset(wait)
		}
	}
}

// uploadActivity sends everything pending, batch by batch, then the receipts
// for completed days. It returns the wait the server asked for, if any.
func (a *Agent) uploadActivity(ctx context.Context) (time.Duration, error) {
	if err := a.activity.Flush(); err != nil {
		return 0, err
	}
	for ctx.Err() == nil {
		recs, cur, err := a.activity.Pending(activityBatch)
		if err != nil {
			return 0, err
		}
		receipts, err := a.activity.Receipts()
		if err != nil {
			return 0, err
		}
		if len(receipts) > protocol.MaxActivityReceipts {
			receipts = receipts[:protocol.MaxActivityReceipts]
		}
		if len(recs) == 0 && len(receipts) == 0 {
			return 0, nil
		}
		ack, err := a.api().UploadActivity(ctx, protocol.ActivityBatch{
			DeviceID: a.id.DeviceID, SentAt: time.Now().UTC(), Records: recs, Receipts: receipts,
		})
		if err != nil {
			var rl *client.RateLimitedError
			if errors.As(err, &rl) {
				return rl.RetryAfter, err
			}
			return 0, err
		}
		if len(recs) > 0 {
			if err := a.activity.Commit(cur, len(recs)); err != nil {
				return 0, err
			}
		}
		if err := a.activity.CommitReceipts(receipts, ack.Receipts); err != nil {
			return 0, err
		}
		if len(recs) < activityBatch {
			// Receipts for days this upload completed go next time round.
			return 0, nil
		}
	}
	return 0, ctx.Err()
}

// closeActivity writes what is buffered; called by Run after the drain.
func (a *Agent) closeActivity() {
	if a.activity == nil {
		return
	}
	if err := a.activity.Close(); err != nil {
		a.log.Warn("could not write the activity log on shutdown", "err", err)
	}
}

// openActivity opens the local store unless the log is switched off.
func openActivity(dir string, cfgDisabled bool, retention int, maxBytes int64, c activitylog.Cipher) (*activitylog.Store, error) {
	if cfgDisabled {
		return nil, nil
	}
	return activitylog.Open(activitylog.Options{Dir: dir, Cipher: c, RetentionDays: retention, MaxBytes: maxBytes})
}

// activityCounters accumulates Health.ActivityCounts between acknowledged
// beats.
type activityCounters struct {
	mu sync.Mutex
	m  map[[2]string]*protocol.ActivityCount
}

func (c *activityCounters) add(day, channel string, f func(*protocol.ActivityCount)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[[2]string]*protocol.ActivityCount{}
	}
	k := [2]string{day, channel}
	row := c.m[k]
	if row == nil {
		row = &protocol.ActivityCount{Day: day, Channel: channel}
		c.m[k] = row
	}
	f(row)
}

// snapshot is what the next heartbeat carries, in a stable order.
func (c *activityCounters) snapshot() []protocol.ActivityCount {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) == 0 {
		return nil
	}
	out := make([]protocol.ActivityCount, 0, len(c.m))
	for _, v := range c.m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		return out[i].Channel < out[j].Channel
	})
	return out
}

// commit subtracts what an acknowledged beat carried, so counts that arrived
// while it was in flight are kept for the next one.
func (c *activityCounters) commit(sent []protocol.ActivityCount) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range sent {
		k := [2]string{s.Day, s.Channel}
		row := c.m[k]
		if row == nil {
			continue
		}
		row.Evaluated -= s.Evaluated
		row.Reported -= s.Reported
		row.NotInspected -= s.NotInspected
		row.Excluded -= s.Excluded
		if row.Evaluated <= 0 && row.Reported <= 0 && row.NotInspected <= 0 && row.Excluded <= 0 {
			delete(c.m, k)
		}
	}
}
