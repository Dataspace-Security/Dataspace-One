// Package insider runs the insider-risk anomaly detectors (PRD 4 and 5)
// over the events a tenant already holds, against each person's own
// baseline.
//
// Rule 23: a detection is an indicator queued for a person to review. This
// package writes review rows and tells the administrators there is something
// to look at. It does not block, restrict, report or score anyone into a
// sanction; nothing it does reaches a device.
package insider

import (
	"context"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

type key struct{ user, detector string }

// Detect checks the UTC day containing day for every person and detector,
// and records each detection. It returns how many were new.
func Detect(ctx context.Context, db *store.DB, n *notify.Service, tenantID uuid.UUID, day time.Time) (int, error) {
	settings, err := db.GetInsiderRiskSettings(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	today := time.Date(day.UTC().Year(), day.UTC().Month(), day.UTC().Day(), 0, 0, 0, 0, time.UTC)
	since := today.AddDate(0, 0, -risk.BaselineDays)
	rows, err := db.DetectorActivity(ctx, tenantID, since, today.AddDate(0, 0, 1))
	if err != nil {
		return 0, err
	}
	todays := map[key]float64{}
	prior := map[key][]float64{}
	for _, r := range rows {
		k := key{r.UserRef, r.Detector}
		if r.Day.UTC().Equal(today) {
			todays[k] += r.Value
		} else {
			prior[k] = append(prior[k], r.Value)
		}
	}
	units := map[string]string{}
	for _, d := range risk.Detectors {
		units[d.Name] = d.Unit
	}
	created := 0
	for k, v := range todays {
		a := risk.DetectAnomaly(risk.AnomalyInput{
			Today: v, Prior: prior[k], Multiplier: settings.AnomalyMultiplier, MinValue: float64(settings.AnomalyMinCount),
		})
		if !a.Fired {
			continue
		}
		isNew, err := db.UpsertAnomaly(ctx, tenantID, store.RiskAnomaly{
			Detector: k.detector, UserRef: k.user, Day: today, Observed: v, Baseline: a.Baseline, Unit: units[k.detector],
		})
		if err != nil {
			return created, err
		}
		if isNew {
			created++
		}
	}
	if created > 0 && n != nil {
		// Named recipients only (owners and admins), never the whole
		// workspace, and no person or number in the notice: the queue is
		// where a reviewer sees who, under their own people view.
		admins, err := db.ChangeApprovers(ctx, tenantID, false, uuid.Nil)
		if err != nil {
			return created, err
		}
		for i, id := range admins {
			id := id
			n.Emit(ctx, tenantID, notify.InsiderIndicator, notify.Payload{
				Title: "Insider-risk indicators to review",
				Body: fmt.Sprintf("%d unusual-activity indicator(s) were found for %s. They are for a person to review, "+
					"not findings of wrongdoing, and nothing has been done to anyone.", created, today.Format("2 Jan 2006")),
				Link: "/insider-risk", Recipient: &id, SkipRoutes: i > 0,
			})
		}
	}
	return created, nil
}
