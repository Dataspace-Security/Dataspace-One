package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// gaps-p3 sweeps: exception requests expire (GA10), and the notices for a
// known-exploited patch still missing and a SIEM destination that stopped or
// resumed delivering (GA3).

// RequestExpiryInterval is how often pending requests past their expiry are
// closed. The console shows the time left, so a minute late is invisible.
const RequestExpiryInterval = time.Minute

// RunRequestExpirySweep closes expired requests until ctx ends. Safe on every
// replica: ExpireDueApprovals is one UPDATE, so each request expires once.
func RunRequestExpirySweep(ctx context.Context, db *store.DB, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(RequestExpiryInterval)
	defer ticker.Stop()
	for {
		_, err := ExpireRequests(ctx, db, time.Now().UTC())
		reg.WorkerPass("request_expiry", err)
		if err != nil {
			log.Warn("request expiry sweep failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ExpireRequests closes every pending request past its expiry, each with
// its audit entry on its tenant's chain in the same transaction
// (store.ExpireDueApprovals), with no actor: nobody decided, the window ran
// out. Exported for tests.
//
// The device is not told. Its exceptions document carries only approved and
// denied decisions (an expiry is not a decline), so a device keeps treating
// the request as outstanding until its own cache of it ages out
// (browser.ApprovalCacheTTL); asking again then files a new request.
func ExpireRequests(ctx context.Context, db *store.DB, now time.Time) ([]store.ExpiredApproval, error) {
	return db.ExpireDueApprovals(ctx, now)
}

// NoticeSweepInterval is how often the KEV and SIEM notices are looked for.
const NoticeSweepInterval = 5 * time.Minute

// SIEMGapAfter is how long a destination must have been failing before the
// "stopped delivering" notice goes out: a single refused batch that the next
// pass delivers is not worth waking anyone for.
const SIEMGapAfter = 10 * time.Minute

// PatchStates is the slice of the patch service the KEV notice reads. Nil
// when this deployment has no patch control plane.
type PatchStates interface {
	PatchState(ctx context.Context, tenantID uuid.UUID, group string) (patch.PatchState, error)
}

// RunNoticeSweep sends the KEV and SIEM delivery notices until ctx ends. Each
// notice is claimed before it is sent, so it is safe on every replica.
func RunNoticeSweep(ctx context.Context, db *store.DB, patches PatchStates, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	if notifier == nil {
		return
	}
	ticker := time.NewTicker(NoticeSweepInterval)
	defer ticker.Stop()
	for {
		err := noticeSweepOnce(ctx, db, patches, notifier, time.Now().UTC())
		reg.WorkerPass("p3_notices", err)
		if err != nil {
			log.Warn("notice sweep failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func noticeSweepOnce(ctx context.Context, db *store.DB, patches PatchStates, notifier *notify.Service, now time.Time) error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if patches != nil {
		tenants, err := db.TenantsWithLiveDevices(ctx)
		keep(err)
		for _, t := range tenants {
			_, err := NotifyKEVPatches(ctx, db, patches, notifier, t)
			keep(err)
		}
	}
	tenants, err := db.TenantsWithSIEMDestinations(ctx)
	keep(err)
	for _, t := range tenants {
		_, err := NotifySIEMDelivery(ctx, db, notifier, t, now)
		keep(err)
	}
	return firstErr
}

// NotifyKEVPatches sends one notice per patch that fixes a known-exploited
// CVE and is missing on at least one device, the first time the sweep sees
// it so. It returns the package ids it notified about. Exported for tests.
func NotifyKEVPatches(ctx context.Context, db *store.DB, patches PatchStates, notifier *notify.Service, tenantID uuid.UUID) ([]string, error) {
	st, err := patches.PatchState(ctx, tenantID, "")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range st.Updates {
		if len(u.KEV) == 0 || u.Missing == 0 {
			continue
		}
		claimed, err := db.ClaimNotification(ctx, tenantID, string(notify.PatchKEV), u.PackageID)
		if err != nil {
			return out, err
		}
		if !claimed {
			continue
		}
		name := u.KB
		if name == "" {
			name = u.Title
		}
		notifier.Emit(ctx, tenantID, notify.PatchKEV, notify.Payload{
			Title: name + " is known exploited (KEV)",
			Body:  fmt.Sprintf("missing on %d %s", u.Missing, pluralWord(u.Missing, "device", "devices")),
			Link:  "/patches",
		})
		// The same claim starts the tenant's KEV workflows once per patch
		// (PRD 18).
		cves := make([]string, 0, len(u.KEV))
		for _, k := range u.KEV {
			cves = append(cves, k.CVE)
		}
		notifier.Event(ctx, tenantID, "vulnerability_kev", map[string]any{
			"event_id": "kev:" + u.PackageID, "package_id": u.PackageID, "title": u.Title, "kb": u.KB,
			"missing_devices": u.Missing, "cves": cves,
		})
		out = append(out, u.PackageID)
	}
	return out, nil
}

func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// SIEM delivery claims: "fail:<dest>:<unix of the last success>" when an
// outage is announced, "resume:<same>" when its end is. The last success
// before the outage names the outage, so a destination that fails, recovers
// and fails again gets a notice per outage.
const (
	siemFailPrefix   = "fail:"
	siemResumePrefix = "resume:"
)

// NotifySIEMDelivery announces SIEM destinations that have been failing for
// SIEMGapAfter, and the end of every announced outage. Paused deliveries
// (a plan without the SIEM feature) are not outages. Returns the claim keys
// it sent notices for. Exported for tests.
func NotifySIEMDelivery(ctx context.Context, db *store.DB, notifier *notify.Service, tenantID uuid.UUID, now time.Time) ([]string, error) {
	states, err := db.SIEMDeliveryStates(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var sent []string
	for _, d := range states {
		okAt := int64(0)
		if d.LastOKAt != nil {
			okAt = d.LastOKAt.Unix()
		}
		failing := d.Enabled && d.LastErrorAt != nil &&
			(d.LastOKAt == nil || d.LastErrorAt.After(*d.LastOKAt)) &&
			!strings.Contains(strings.ToLower(d.LastError), "paused")
		if failing {
			since := d.CreatedAt
			if d.LastOKAt != nil {
				since = *d.LastOKAt
			}
			if now.Sub(since) < SIEMGapAfter {
				continue
			}
			key := fmt.Sprintf("%s%s:%d", siemFailPrefix, d.ID, okAt)
			claimed, err := db.ClaimNotification(ctx, tenantID, string(notify.SIEMDelivery), key)
			if err != nil {
				return sent, err
			}
			if claimed {
				notifier.Emit(ctx, tenantID, notify.SIEMDelivery, notify.Payload{
					Title: d.Name + " delivery has stopped",
					Body:  "events are held and retried; none are dropped",
					Link:  "/siem",
				})
				sent = append(sent, key)
			}
			continue
		}
		// Healthy now: close any announced outage of this destination that
		// a later success ended.
		claims, err := db.NotificationClaims(ctx, tenantID, string(notify.SIEMDelivery), siemFailPrefix+d.ID.String()+":")
		if err != nil {
			return sent, err
		}
		for _, c := range claims {
			if d.LastOKAt == nil || !d.LastOKAt.After(c.ClaimedAt) {
				continue
			}
			rest := strings.TrimPrefix(c.Key, siemFailPrefix)
			key := siemResumePrefix + rest
			claimed, err := db.ClaimNotification(ctx, tenantID, string(notify.SIEMDelivery), key)
			if err != nil {
				return sent, err
			}
			if !claimed {
				continue
			}
			body := "no events were lost"
			if i := strings.LastIndexByte(rest, ':'); i >= 0 {
				if from, err := strconv.ParseInt(rest[i+1:], 10, 64); err == nil && from > 0 {
					gap := d.LastOKAt.Sub(time.Unix(from, 0))
					body = "after a " + gapWords(gap) + " gap · no events were lost"
				}
			}
			notifier.Emit(ctx, tenantID, notify.SIEMDelivery, notify.Payload{
				Title: d.Name + " delivery resumed",
				Body:  body,
				Link:  "/siem",
			})
			sent = append(sent, key)
		}
	}
	return sent, nil
}

// gapWords is an outage length the way the inbox reads it: "12-minute",
// "3-hour", "2-day".
func gapWords(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d-minute", max(1, int(d.Minutes())))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d-hour", int(d.Hours()))
	default:
		return fmt.Sprintf("%d-day", int(d.Hours()/24))
	}
}
