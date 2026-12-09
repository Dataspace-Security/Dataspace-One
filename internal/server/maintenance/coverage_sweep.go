package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/coverage"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// CoverageSweepInterval is how often device coverage is re-derived for the
// alert. Agents beat every three minutes and a device that misses three of
// them without a goodbye is a gap (coverage.GapMissedCheckins), so the sweep
// runs often enough that an administrator hears within about twenty minutes
// of an agent being killed. One indexed query per tenant every five minutes.
const CoverageSweepInterval = 5 * time.Minute

// CoverageSettleFor is how long a gap must have lasted before anyone is told:
// an extension that restarts, or a laptop between Wi-Fi networks, is not news.
// Missed check-ins already include their own three beats of patience.
const CoverageSettleFor = 10 * time.Minute

// CoverageQuietFor is how long after telling a tenant about a device the sweep
// stays quiet about it, whatever it does meanwhile. A device that flaps between
// gap and no gap is one notice a day, not one per flap. A gap that simply
// stands is told once, not again every day (store.ClaimCoverageAlerts).
const CoverageQuietFor = 24 * time.Hour

// RunCoverageSweep derives every live device's coverage gaps and tells each
// tenant about devices that newly developed one, until ctx ends.
//
// Safe on every replica: who sends a notice is decided by an atomic claim on
// the device's alert row (store.ClaimCoverageAlerts), so two replicas sweeping
// at once send it once.
func RunCoverageSweep(ctx context.Context, db *store.DB, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry) {
	if log == nil {
		log = slog.Default()
	}
	ticker := time.NewTicker(CoverageSweepInterval)
	defer ticker.Stop()

	coverageSweepOnce(ctx, db, notifier, log, reg, time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			coverageSweepOnce(ctx, db, notifier, log, reg, time.Now())
		}
	}
}

func coverageSweepOnce(ctx context.Context, db *store.DB, notifier *notify.Service, log *slog.Logger, reg *metrics.Registry, now time.Time) {
	tenants, err := db.TenantsWithLiveDevices(ctx)
	if err != nil {
		reg.WorkerPass("coverage", err)
		log.Warn("coverage sweep: list tenants failed", "err", err)
		return
	}
	var firstErr error
	for _, t := range tenants {
		if _, err := SweepTenantCoverage(ctx, db, notifier, t, now); err != nil {
			log.Warn("coverage sweep failed", "tenant", t, "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	reg.WorkerPass("coverage", firstErr)
}

// SweepTenantCoverage records one tenant's current gaps and notifies about the
// devices whose gap has settled and that nobody was told about in the last
// day. It returns the devices notified about. Exported for tests, which drive
// it with their own clock.
func SweepTenantCoverage(ctx context.Context, db *store.DB, notifier *notify.Service, tenantID uuid.UUID, now time.Time) ([]uuid.UUID, error) {
	settings, err := db.CoverageSettings(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	opt := coverage.OptionsFor(settings)

	devices, err := db.DeviceCoverageStates(ctx, tenantID, nil)
	if err != nil {
		return nil, err
	}
	prev, err := db.CoverageAlertStates(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	byID := make(map[uuid.UUID]store.DeviceCoverage, len(devices))
	gapsOf := make(map[uuid.UUID][]coverage.Gap, len(devices))
	var changed []store.CoverageAlertState
	var candidates []uuid.UUID
	for _, d := range devices {
		byID[d.ID] = d
		// Informational gaps (OCR unavailable) are shown, never alerted on.
		gaps := coverage.Actionable(coverage.Derive(d, now, opt))
		gapsOf[d.ID] = gaps
		kinds := coverage.KindsOf(gaps)
		slices.Sort(kinds)

		before, seen := prev[d.ID]
		next := store.CoverageAlertState{DeviceID: d.ID, Gaps: kinds, NotifiedAt: before.NotifiedAt}
		if len(kinds) > 0 {
			if seen && len(before.Gaps) > 0 && before.GapSince != nil {
				next.GapSince = before.GapSince
			} else {
				t := now
				next.GapSince = &t
			}
			candidates = append(candidates, d.ID)
		}
		if !seen || !sameKinds(before.Gaps, kinds) || !sameTime(before.GapSince, next.GapSince) {
			changed = append(changed, next)
		}
	}
	if err := db.SaveCoverageAlertStates(ctx, tenantID, changed, now); err != nil {
		return nil, err
	}

	claimed, err := db.ClaimCoverageAlerts(ctx, tenantID, candidates,
		now.Add(-CoverageSettleFor), now.Add(-CoverageQuietFor), now)
	if err != nil {
		return nil, err
	}
	if len(claimed) == 0 {
		return nil, nil
	}

	// One notice per tenant per pass, naming the devices. A fleet-wide cause
	// -- an extension update that broke, a site that lost egress -- is then one
	// line in the feed with a count, rather than a page of identical ones.
	slices.SortFunc(claimed, func(a, b uuid.UUID) int {
		return strings.Compare(byID[a].Hostname, byID[b].Hostname)
	})
	notifier.Emit(ctx, tenantID, notify.DeviceCoverageGap, coverageNotice(claimed, byID, gapsOf))
	// One workflow event per device (PRD 18), under the same claim, so a
	// device's gap starts a workflow when it is announced and not on every
	// pass. The gap's start is in the event id: a new gap is a new event.
	for _, id := range claimed {
		kinds := coverage.KindsOf(gapsOf[id])
		since := ""
		if st, ok := prevOrNow(prev, id); ok {
			since = st
		}
		notifier.Event(ctx, tenantID, "device_coverage_gap", map[string]any{
			"event_id":  "coverage:" + id.String() + ":" + since,
			"device_id": id.String(), "hostname": byID[id].Hostname,
			"gaps": kinds, "gap_count": len(kinds),
		})
	}
	return claimed, nil
}

// prevOrNow is the start of a device's current gap as recorded before this
// pass, as text for an event id; false for a gap first seen now.
func prevOrNow(prev map[uuid.UUID]store.CoverageAlertState, id uuid.UUID) (string, bool) {
	st, ok := prev[id]
	if !ok || st.GapSince == nil {
		return "", false
	}
	return st.GapSince.UTC().Format(time.RFC3339), true
}

// coverageNotice says which devices and what is wrong with each: a hostname and
// a few words per gap. Nothing about what anyone was doing on them.
func coverageNotice(ids []uuid.UUID, byID map[uuid.UUID]store.DeviceCoverage, gapsOf map[uuid.UUID][]coverage.Gap) notify.Payload {
	const named = 5
	lines := make([]string, 0, named+1)
	for i, id := range ids {
		if i == named {
			lines = append(lines, fmt.Sprintf("and %d more", len(ids)-named))
			break
		}
		labels := make([]string, 0, len(gapsOf[id]))
		for _, g := range gapsOf[id] {
			labels = append(labels, coverage.Label(g.Kind))
		}
		lines = append(lines, fmt.Sprintf("%s: %s", byID[id].Hostname, strings.Join(labels, "; ")))
	}
	title := fmt.Sprintf("%s: coverage gap", byID[ids[0]].Hostname)
	link := "/devices?device=" + ids[0].String()
	if len(ids) > 1 {
		title = fmt.Sprintf("%d devices developed a coverage gap", len(ids))
		link = "/devices?coverage=gaps"
	}
	return notify.Payload{Title: title, Body: strings.Join(lines, "\n"), Link: link}
}

func sameKinds(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}
