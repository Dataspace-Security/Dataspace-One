package insights

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Executive analytics (PRD Part H, P3 item 8): risk over time, time to
// resolve by severity, the compliance trajectory, a forecast of SLA
// breaches, and department, site and group comparisons.
//
// Forecasts are a least-squares straight line through the recent series,
// nothing cleverer, and each carries its R2 so the console can say "the
// line explains little of the variation; read this as a direction, not a
// number" when it is low.

// ExecDays is how far back the trends read.
const ExecDays = 90

// Trend is a series with its fitted line.
type Trend struct {
	Line Line `json:"line"`
	// PerWeek is the line's slope over seven days.
	PerWeek float64 `json:"per_week"`
	// Direction is "rising", "falling" or "flat" (under 1% of the mean a week).
	Direction string `json:"direction"`
	// Reliable is false when the line explains under 30% of the variation
	// or there are fewer than 14 points.
	Reliable bool `json:"reliable"`
}

func trendOf(ys []float64, perStep float64) Trend {
	l := FitSeries(ys)
	t := Trend{Line: l, PerWeek: Round2(l.Slope * perStep)}
	l.Slope, l.Intercept, l.R2 = Round2(l.Slope), Round2(l.Intercept), Round2(l.R2)
	t.Line = l
	var mean float64
	for _, y := range ys {
		mean += y
	}
	if len(ys) > 0 {
		mean /= float64(len(ys))
	}
	switch {
	case math.Abs(t.PerWeek) <= 0.01*math.Abs(mean) || t.PerWeek == 0:
		t.Direction = "flat"
	case t.PerWeek > 0:
		t.Direction = "rising"
	default:
		t.Direction = "falling"
	}
	t.Reliable = len(ys) >= 14 && l.R2 >= 0.3
	return t
}

// ForecastPoint is one forecast period.
type ForecastPoint struct {
	Start    time.Time `json:"start"`
	Expected float64   `json:"expected"`
}

// Executive is the whole dashboard.
type Executive struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`

	Risk      []store.IncidentDay `json:"risk"`
	RiskTrend Trend               `json:"risk_trend"`

	MTTR []store.MTTR `json:"mttr"`

	PatchCompliance      []store.PatchComplianceDay `json:"patch_compliance"`
	PatchComplianceTrend Trend                      `json:"patch_compliance_trend"`
	// DaysToTarget is when patch compliance reaches Target on the line;
	// nil when it never does going forward, or is already there.
	Target       float64  `json:"target"`
	DaysToTarget *float64 `json:"days_to_target,omitempty"`

	Controls      []ControlsDay `json:"controls"`
	ControlsTrend Trend         `json:"controls_trend"`

	SLAWeeks    []store.DailyCount `json:"sla_weeks"`
	SLATrend    Trend              `json:"sla_trend"`
	SLAForecast []ForecastPoint    `json:"sla_forecast"`

	Departments []store.UnitComparison `json:"departments"`
	Locations   []store.UnitComparison `json:"locations"`
	Groups      []GroupCompliance      `json:"groups"`
}

// ControlsDay is the share of controls evidenced on one day.
type ControlsDay struct {
	Day       time.Time `json:"day"`
	Satisfied int       `json:"satisfied"`
	Total     int       `json:"total"`
	Percent   float64   `json:"percent"`
}

// GroupCompliance is one device group's patch compliance.
type GroupCompliance struct {
	Group     string  `json:"group"`
	Devices   int     `json:"devices"`
	Compliant int     `json:"compliant"`
	Percent   float64 `json:"percent"`
}

// ExecInput is what the dashboard reads.
type ExecInput struct {
	From, To    time.Time
	Risk        []store.IncidentDay
	MTTR        []store.MTTR
	Patch       []store.PatchComplianceDay
	Controls    []store.ComplianceSnapshot
	SLAWeeks    []store.DailyCount
	Departments []store.UnitComparison
	Locations   []store.UnitComparison
	PatchState  *patch.PatchState
	Target      float64
}

// BuildExecutive computes the dashboard.
func BuildExecutive(in ExecInput) Executive {
	if in.Target <= 0 {
		in.Target = 95
	}
	out := Executive{From: in.From, To: in.To, Risk: in.Risk, MTTR: in.MTTR, PatchCompliance: in.Patch,
		SLAWeeks: in.SLAWeeks, Departments: in.Departments, Locations: in.Locations, Target: in.Target,
		Controls: []ControlsDay{}, Groups: []GroupCompliance{}, SLAForecast: []ForecastPoint{}}

	// Risk: the daily average risk of incidents opened, days without any
	// incident left out (no incident is not a risk of zero).
	var risk []float64
	for _, d := range in.Risk {
		risk = append(risk, d.AvgRisk)
	}
	out.RiskTrend = trendOf(risk, 7)

	var pc []float64
	for _, d := range in.Patch {
		if d.Percent != nil {
			pc = append(pc, *d.Percent)
		}
	}
	out.PatchComplianceTrend = trendOf(pc, 7)
	if len(pc) >= 2 && pc[len(pc)-1] < in.Target {
		if steps, ok := FitSeries(pc).Crossing(len(pc)-1, in.Target); ok {
			v := math.Ceil(steps)
			out.DaysToTarget = &v
		}
	}

	snaps := append([]store.ComplianceSnapshot(nil), in.Controls...)
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].TakenOn.Before(snaps[j].TakenOn) })
	var cs []float64
	for _, s := range snaps {
		if s.Total == 0 {
			continue
		}
		p := Round1(100 * float64(s.Satisfied) / float64(s.Total))
		out.Controls = append(out.Controls, ControlsDay{Day: s.TakenOn, Satisfied: s.Satisfied, Total: s.Total, Percent: p})
		cs = append(cs, p)
	}
	out.ControlsTrend = trendOf(cs, 7)

	var sla []float64
	for _, w := range in.SLAWeeks {
		sla = append(sla, float64(w.Count))
	}
	out.SLATrend = trendOf(sla, 1)
	if len(in.SLAWeeks) >= 2 {
		l := FitSeries(sla)
		last := in.SLAWeeks[len(in.SLAWeeks)-1].Day
		for k := 1; k <= 4; k++ {
			v := math.Max(0, l.At(float64(len(sla)-1+k)))
			out.SLAForecast = append(out.SLAForecast, ForecastPoint{Start: last.AddDate(0, 0, 7*k), Expected: Round1(v)})
		}
	}

	if in.PatchState != nil {
		agg := map[string]*GroupCompliance{}
		for _, d := range in.PatchState.Devices {
			g := "(no group)"
			if len(d.Groups) > 0 {
				g = d.Groups[0]
			}
			a := agg[g]
			if a == nil {
				a = &GroupCompliance{Group: g}
				agg[g] = a
			}
			a.Devices++
			if d.State == patch.DeviceCompliant || d.State == patch.DeviceUpdatesAvailable {
				a.Compliant++
			}
		}
		for _, g := range sortedKeys(agg) {
			a := agg[g]
			if a.Devices > 0 {
				a.Percent = Round1(100 * float64(a.Compliant) / float64(a.Devices))
			}
			out.Groups = append(out.Groups, *a)
		}
		sort.SliceStable(out.Groups, func(i, j int) bool { return out.Groups[i].Percent < out.Groups[j].Percent })
	}
	return out
}

// ForecastNote is the sentence beside a forecast.
func ForecastNote(t Trend) string {
	if !t.Reliable {
		return fmt.Sprintf("The straight line explains %.0f%% of the variation, so read it as a direction, not a number.", t.Line.R2*100)
	}
	return fmt.Sprintf("A straight line through the series (it explains %.0f%% of the variation).", t.Line.R2*100)
}
