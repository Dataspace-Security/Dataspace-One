package reports

import (
	"context"
	"math"
	"time"

	"github.com/google/uuid"
)

// Definition is what a run produces: a built-in report, or a custom spec.
type Definition struct {
	// BuiltinID names a built-in report; empty for a custom one.
	BuiltinID string
	// Custom is the builder's spec when BuiltinID is empty.
	Custom Spec
	// Title and Description override the built-in's (a saved report's name).
	Title       string
	Description string
}

// Resolve turns a definition into the report it runs: a built-in as
// registered, or a custom spec as one section with summary metrics derived
// from it.
func Resolve(def Definition) (Builtin, error) {
	if def.BuiltinID != "" {
		b, ok := LookupBuiltin(def.BuiltinID)
		if !ok {
			return Builtin{}, invalid("unknown report %q", def.BuiltinID)
		}
		if def.Title != "" {
			b.Title = def.Title
		}
		if def.Description != "" {
			b.Description = def.Description
		}
		return b, nil
	}
	if err := Validate(def.Custom); err != nil {
		return Builtin{}, err
	}
	ds, _ := LookupDataset(def.Custom.Dataset)
	title := def.Title
	if title == "" {
		title = "Custom report: " + ds.Label
	}
	snapshot := ds.TimeColumn == "" && def.Custom.PeriodColumn == ""
	return Builtin{
		ID: "custom", Kind: "custom", Title: title, Description: def.Description,
		Metrics:  CustomMetrics(def.Custom),
		Sections: []Section{{ID: "result", Title: ds.Label, Spec: def.Custom, Snapshot: snapshot}},
	}, nil
}

// CustomMetrics derives the summary figures of a custom report: the number
// of matching rows, and each numeric summary taken over all of them rather
// than per group. These are what the previous period is compared on.
func CustomMetrics(spec Spec) []Metric {
	ds, ok := LookupDataset(spec.Dataset)
	if !ok {
		return nil
	}
	snapshot := ds.TimeColumn == "" && spec.PeriodColumn == ""
	base := Spec{Dataset: spec.Dataset, Filters: spec.Filters, PeriodColumn: spec.PeriodColumn}
	out := []Metric{}
	rows := base
	rows.Aggregates = []Aggregate{{Fn: "count"}}
	out = append(out, Metric{ID: "rows", Label: "Matching " + lower(ds.Label), Spec: rows, Snapshot: snapshot})
	for _, a := range spec.Aggregates {
		if a.Fn == "count" {
			continue
		}
		c, ok := ds.Column(a.Column)
		if !ok || ((a.Fn == "min" || a.Fn == "max") && c.Type != TNumber) {
			continue
		}
		m := base
		m.Aggregates = []Aggregate{a}
		unit := ""
		if a.Fn == "pct_true" {
			unit = "%"
		}
		out = append(out, Metric{ID: a.ID(), Label: aggLabel(a, c), Spec: m, Snapshot: snapshot, Unit: unit})
	}
	return out
}

func lower(s string) string {
	if s == "" {
		return s
	}
	b := []byte(s)
	if b[0] >= 'A' && b[0] <= 'Z' {
		b[0] += 'a' - 'A'
	}
	return string(b)
}

// MetricValue is one summary figure for the period, with the previous
// period's value and the change when the report was compared.
type MetricValue struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Unit   string `json:"unit,omitempty"`
	Better string `json:"better,omitempty"`
	// Snapshot figures describe now and are not compared.
	Snapshot bool     `json:"snapshot,omitempty"`
	Value    *float64 `json:"value"`
	Previous *float64 `json:"previous,omitempty"`
	Delta    *float64 `json:"delta,omitempty"`
	// DeltaPct is the change as a percentage of the previous value; absent
	// when the previous value was zero or missing.
	DeltaPct *float64 `json:"delta_pct,omitempty"`
}

// SectionOut is one section's result.
type SectionOut struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Chart    string `json:"chart,omitempty"`
	Snapshot bool   `json:"snapshot,omitempty"`
	Spec     Spec   `json:"spec"`
	Result   Result `json:"result"`
}

// Output is a run of one report.
type Output struct {
	ReportID    string        `json:"report_id"`
	Kind        string        `json:"kind"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Period      PeriodOut     `json:"period"`
	Previous    *PeriodOut    `json:"previous,omitempty"`
	Metrics     []MetricValue `json:"metrics"`
	Sections    []SectionOut  `json:"sections"`
	GeneratedAt time.Time     `json:"generated_at"`
}

// Rows is the number of data rows across the sections.
func (o Output) Rows() int {
	n := 0
	for _, s := range o.Sections {
		n += len(s.Result.Rows)
	}
	return n
}

// Run runs a report for a period and, when compare is set, the previous
// period of equal length.
func (s *Service) Run(ctx context.Context, tenantID uuid.UUID, def Definition, period Period, compare bool) (Output, error) {
	rep, err := Resolve(def)
	if err != nil {
		return Output{}, err
	}
	out := Output{
		ReportID: rep.ID, Kind: rep.Kind, Title: rep.Title, Description: rep.Description,
		Period: period.Out(), Metrics: []MetricValue{}, Sections: []SectionOut{},
		GeneratedAt: s.now().UTC(),
	}
	prev := period.Previous()
	if compare {
		po := prev.Out()
		out.Previous = &po
	}
	for _, m := range rep.Metrics {
		mv := MetricValue{ID: m.ID, Label: m.Label, Unit: m.Unit, Better: m.Better, Snapshot: m.Snapshot}
		cur, err := s.metric(ctx, tenantID, m, period)
		if err != nil {
			return Output{}, err
		}
		mv.Value = cur
		if compare && !m.Snapshot {
			p, err := s.metric(ctx, tenantID, m, prev)
			if err != nil {
				return Output{}, err
			}
			mv.Previous = p
			mv.Delta, mv.DeltaPct = Compare(cur, p)
		}
		out.Metrics = append(out.Metrics, mv)
	}
	for _, sec := range rep.Sections {
		var pp *Period
		if !sec.Snapshot {
			pp = &period
		}
		res, err := s.Query(ctx, tenantID, sec.Spec, pp)
		if err != nil {
			return Output{}, err
		}
		out.Sections = append(out.Sections, SectionOut{ID: sec.ID, Title: sec.Title, Chart: sec.Spec.Chart,
			Snapshot: sec.Snapshot, Spec: sec.Spec, Result: res})
	}
	return out, nil
}

func (s *Service) metric(ctx context.Context, tenantID uuid.UUID, m Metric, period Period) (*float64, error) {
	var pp *Period
	if !m.Snapshot {
		pp = &period
	}
	res, err := s.Query(ctx, tenantID, m.Spec, pp)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) == 0 {
		return nil, nil
	}
	if v, ok := res.Rows[0][0].(float64); ok {
		return &v, nil
	}
	return nil, nil
}

// Compare is the change from previous to current: the difference, and the
// difference as a percentage of previous. Either is nil when it cannot be
// stated: a missing value, or a percentage of zero.
func Compare(current, previous *float64) (delta, pct *float64) {
	if current == nil || previous == nil {
		return nil, nil
	}
	d := round2(*current - *previous)
	delta = &d
	if *previous != 0 {
		p := round2(d / math.Abs(*previous) * 100)
		pct = &p
	}
	return delta, pct
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
