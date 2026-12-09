package reports

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

func mustBuild(t *testing.T, spec Spec, period *Period) built {
	t.Helper()
	ds, ok := LookupDataset(spec.Dataset)
	if !ok {
		t.Fatalf("no dataset %q", spec.Dataset)
	}
	b, err := build(ds, spec, period, ds.providerArgs)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return b
}

func buildErr(t *testing.T, spec Spec, period *Period) error {
	t.Helper()
	ds, ok := LookupDataset(spec.Dataset)
	if !ok {
		return invalid("unknown dataset")
	}
	_, err := build(ds, spec, period, ds.providerArgs)
	return err
}

var idRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Every registered id is a plain identifier, every column has a type the
// operators know, and every default column exists: the registry is the
// allow-list, so it has to be well formed.
func TestRegistryIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, ds := range Datasets() {
		if !idRE.MatchString(ds.ID) || seen[ds.ID] {
			t.Errorf("dataset id %q is not a unique identifier", ds.ID)
		}
		seen[ds.ID] = true
		cols := map[string]bool{}
		for _, c := range ds.Columns {
			if !idRE.MatchString(c.ID) || cols[c.ID] {
				t.Errorf("%s: column id %q is not a unique identifier", ds.ID, c.ID)
			}
			cols[c.ID] = true
			if _, ok := opsByType[c.Type]; !ok {
				t.Errorf("%s.%s: unknown type %q", ds.ID, c.ID, c.Type)
			}
			if c.Expr == "" || c.Label == "" {
				t.Errorf("%s.%s: needs an expression and a label", ds.ID, c.ID)
			}
		}
		for _, id := range ds.DefaultColumns {
			if !cols[id] {
				t.Errorf("%s: default column %q is not registered", ds.ID, id)
			}
		}
		if ds.TimeColumn != "" && !cols[ds.TimeColumn] {
			t.Errorf("%s: time column %q is not registered", ds.ID, ds.TimeColumn)
		}
		// People and content stay out of reports.
		for _, c := range ds.Columns {
			for _, banned := range []string{"actor_user", "user_ref", "object_path", "destination_detail", "message", "evidence"} {
				if strings.Contains(c.Expr, banned) {
					t.Errorf("%s.%s reads %s, which reports must not expose", ds.ID, c.ID, banned)
				}
			}
		}
	}
}

// Every built-in report validates against the registry, with and without a
// period, so a typo in the catalogue is a test failure, not a 400 in
// production.
func TestEveryBuiltinValidates(t *testing.T) {
	p := &Period{From: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)}
	ids := map[string]bool{}
	kinds := map[string]int{}
	for _, b := range Builtins() {
		if ids[b.ID] {
			t.Errorf("built-in %q listed twice", b.ID)
		}
		ids[b.ID] = true
		kinds[b.Kind]++
		for _, m := range b.Metrics {
			if len(m.Spec.Aggregates) != 1 || len(m.Spec.GroupBy) != 0 {
				t.Errorf("%s.%s: a metric is one summary with no grouping", b.ID, m.ID)
			}
			var pp *Period
			if !m.Snapshot {
				pp = p
			}
			if err := buildErr(t, m.Spec, pp); err != nil {
				t.Errorf("%s.%s: %v", b.ID, m.ID, err)
			}
		}
		for _, s := range b.Sections {
			var pp *Period
			if !s.Snapshot {
				pp = p
			}
			if err := buildErr(t, s.Spec, pp); err != nil {
				t.Errorf("%s.%s: %v", b.ID, s.ID, err)
			}
		}
	}
	if kinds[KindExecutive] != 6 || kinds[KindOperational] != 10 {
		t.Errorf("want 6 executive and 10 operational reports, have %v", kinds)
	}
}

func TestUnknownIdentifiersAreRefusedBeforeAnySQL(t *testing.T) {
	for name, spec := range map[string]Spec{
		"dataset":        {Dataset: "users"},
		"column":         {Dataset: "devices", Columns: []string{"hostname", "secret_hash"}},
		"injected":       {Dataset: "devices", Columns: []string{"hostname; drop table devices"}},
		"filter column":  {Dataset: "devices", Filters: []Filter{{Column: "1=1 or hostname", Op: "eq", Value: "x"}}},
		"group column":   {Dataset: "devices", GroupBy: []string{"tenant_id"}},
		"agg column":     {Dataset: "devices", Aggregates: []Aggregate{{Fn: "sum", Column: "d.health_crashes"}}},
		"agg function":   {Dataset: "devices", Aggregates: []Aggregate{{Fn: "pg_sleep", Column: "health_crashes"}}},
		"sort key":       {Dataset: "devices", Columns: []string{"hostname"}, Sort: []Sort{{Key: "os"}}},
		"operator":       {Dataset: "devices", Filters: []Filter{{Column: "hostname", Op: "like", Value: "%"}}},
		"period column":  {Dataset: "incidents", PeriodColumn: "severity"},
		"chart":          {Dataset: "devices", Chart: "3d-pie"},
		"chart no group": {Dataset: "devices", Chart: "bar"},
	} {
		err := buildErr(t, spec, nil)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
}

// Values never reach the SQL text: they are parameters, whatever they say.
func TestFilterValuesAreParameters(t *testing.T) {
	evil := "x' or '1'='1"
	b := mustBuild(t, Spec{Dataset: "devices", Columns: []string{"hostname"}, Filters: []Filter{
		{Column: "hostname", Op: "eq", Value: evil},
		{Column: "hostname", Op: "contains", Value: "%_"},
		{Column: "os", Op: "in", Value: []any{"windows", "linux"}},
		{Column: "health_crashes", Op: "gt", Value: 2.0},
		{Column: "last_seen_at", Op: "within_days", Value: 7.0},
		{Column: "online", Op: "is_true"},
	}}, nil)
	if strings.Contains(b.sql, evil) || strings.Contains(b.sql, "%_") || strings.Contains(b.sql, "windows") {
		t.Fatalf("a value leaked into the SQL: %s", b.sql)
	}
	// eq, contains, in, gt, within_days, limit.
	if len(b.args) != 6 {
		t.Fatalf("args = %d (%v), want 6", len(b.args), b.args)
	}
	if b.args[0] != evil {
		t.Errorf("first arg = %v", b.args[0])
	}
	if list, ok := b.args[2].([]string); !ok || len(list) != 2 {
		t.Errorf("in list arg = %#v", b.args[2])
	}
	for _, want := range []string{"(d.hostname) = $1::text", "strpos(lower(d.hostname), lower($2::text)) > 0",
		"= any($3::text[])", "> $4::double precision", "make_interval(days => $5::int)", ") is true", "limit $6"} {
		if !strings.Contains(b.sql, want) {
			t.Errorf("SQL lacks %q:\n%s", want, b.sql)
		}
	}
}

func TestFilterValuesAreTypeChecked(t *testing.T) {
	for name, fl := range map[string]Filter{
		"number on number column": {Column: "health_crashes", Op: "gt", Value: "lots"},
		"string op on bool":       {Column: "online", Op: "eq", Value: "true"},
		"bool op on string":       {Column: "hostname", Op: "is_true"},
		"date not a date":         {Column: "last_seen_at", Op: "before", Value: "yesterday"},
		"days fractional":         {Column: "last_seen_at", Op: "within_days", Value: 1.5},
		"days too many":           {Column: "last_seen_at", Op: "within_days", Value: 99999.0},
		"in not a list":           {Column: "os", Op: "in", Value: "windows"},
		"in empty":                {Column: "os", Op: "in", Value: []any{}},
		"string too long":         {Column: "hostname", Op: "eq", Value: strings.Repeat("a", MaxValueLen+1)},
		"gt on string":            {Column: "hostname", Op: "gt", Value: "a"},
	} {
		err := buildErr(t, Spec{Dataset: "devices", Filters: []Filter{fl}}, nil)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
}

func TestGroupingSelectsGroupsAndAggregates(t *testing.T) {
	b := mustBuild(t, Spec{Dataset: "incidents", GroupBy: []string{"severity", "channel"},
		Aggregates: []Aggregate{{Fn: "count"}, {Fn: "avg", Column: "risk_score"}, {Fn: "pct_true", Column: "sla_breached"}},
		Sort:       []Sort{{Key: "avg_risk_score", Desc: true}}, Chart: "bar"}, nil)
	if !strings.Contains(b.sql, " group by 1, 2 ") {
		t.Errorf("no group by:\n%s", b.sql)
	}
	if !strings.Contains(b.sql, "order by 4 desc nulls last") {
		t.Errorf("sort by the average not applied:\n%s", b.sql)
	}
	ids := []string{}
	for _, c := range b.columns {
		ids = append(ids, c.ID)
	}
	if got := strings.Join(ids, ","); got != "severity,channel,count,avg_risk_score,pct_true_sla_breached" {
		t.Errorf("result columns = %s", got)
	}
	// Grouped by a day, the result is in date order by default.
	b = mustBuild(t, Spec{Dataset: "incidents", GroupBy: []string{"opened_on"}}, nil)
	if !strings.Contains(b.sql, "order by 1 asc") || b.columns[1].ID != "count" {
		t.Errorf("date grouping: %s %v", b.sql, b.columns)
	}
	// Aggregates are type-checked.
	if err := buildErr(t, Spec{Dataset: "incidents", Aggregates: []Aggregate{{Fn: "sum", Column: "severity"}}}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("sum of text: %v", err)
	}
	if err := buildErr(t, Spec{Dataset: "incidents", GroupBy: []string{"a", "b", "c", "d"}}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many groups: %v", err)
	}
}

func TestRowCountIsBounded(t *testing.T) {
	b := mustBuild(t, Spec{Dataset: "devices", Limit: 1_000_000}, nil)
	if b.limit != MaxRows || b.args[len(b.args)-1] != MaxRows+1 {
		t.Errorf("limit = %d, last arg %v; want %d (+1 to see truncation)", b.limit, b.args[len(b.args)-1], MaxRows)
	}
	b = mustBuild(t, Spec{Dataset: "devices"}, nil)
	if b.limit != DefaultRows {
		t.Errorf("default limit = %d", b.limit)
	}
}

func TestPeriodAppliesToTheTimeColumn(t *testing.T) {
	p := &Period{From: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)}
	b := mustBuild(t, Spec{Dataset: "incidents"}, p)
	if !strings.Contains(b.sql, "i.created_at >= $1::timestamptz and i.created_at < $2::timestamptz") {
		t.Errorf("period not on created_at:\n%s", b.sql)
	}
	if end := b.args[1].(time.Time); !end.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("end bound = %v, want the day after the period (exclusive)", end)
	}
	b = mustBuild(t, Spec{Dataset: "incidents", PeriodColumn: "resolved_at"}, p)
	if !strings.Contains(b.sql, "coalesce(i.resolved_at, i.closed_at) >= $1") {
		t.Errorf("period not on resolved_at:\n%s", b.sql)
	}
	// The event store is only read for a period.
	if err := buildErr(t, Spec{Dataset: "dlp_events"}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("unbounded event read: %v", err)
	}
	// A provider dataset numbers its own parameters after the provider's.
	b = mustBuild(t, Spec{Dataset: "missing_updates", Filters: []Filter{{Column: "kev", Op: "is_true"}, {Column: "severity", Op: "eq", Value: "high"}}}, nil)
	if !strings.Contains(b.sql, "m.severity) = $9::text") {
		t.Errorf("provider parameters not offset:\n%s", b.sql)
	}
}

func TestPeriodsAndComparison(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	p, err := ParsePeriod("", "", now)
	if err != nil || p.Days() != 30 || p.To.Format(time.DateOnly) != "2026-12-10" {
		t.Fatalf("default period = %+v (%d days), %v", p, p.Days(), err)
	}
	p, _ = ParsePeriod("2026-11-01", "2026-11-30", now)
	prev := p.Previous()
	if prev.From.Format(time.DateOnly) != "2026-10-02" || prev.To.Format(time.DateOnly) != "2026-10-31" || prev.Days() != 30 {
		t.Errorf("previous = %s..%s (%d)", prev.From.Format(time.DateOnly), prev.To.Format(time.DateOnly), prev.Days())
	}
	one, _ := ParsePeriod("2026-12-01", "2026-12-01", now)
	if pv := one.Previous(); pv.From.Format(time.DateOnly) != "2026-11-30" || pv.Days() != 1 {
		t.Errorf("one-day previous = %+v", pv)
	}
	for _, bad := range [][2]string{{"2026-12-05", "2026-12-01"}, {"2026-12-01", "2026-12-31"}, {"2024-01-01", "2026-12-01"}, {"x", "y"}} {
		if _, err := ParsePeriod(bad[0], bad[1], now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v: want ErrInvalid, got %v", bad, err)
		}
	}

	v := func(f float64) *float64 { return &f }
	d, pct := Compare(v(15), v(10))
	if *d != 5 || *pct != 50 {
		t.Errorf("15 vs 10 = %v, %v%%", *d, *pct)
	}
	d, pct = Compare(v(5), v(0))
	if *d != 5 || pct != nil {
		t.Errorf("5 vs 0: delta %v, pct %v (want no percentage of zero)", *d, pct)
	}
	d, pct = Compare(v(2), v(-4))
	if *d != 6 || *pct != 150 {
		t.Errorf("2 vs -4 = %v, %v%%", *d, *pct)
	}
	if d, pct = Compare(nil, v(1)); d != nil || pct != nil {
		t.Errorf("missing current: %v %v", d, pct)
	}
}

func TestCustomReportMetricsFollowTheSpec(t *testing.T) {
	spec := Spec{Dataset: "incidents", Filters: []Filter{{Column: "severity", Op: "eq", Value: "high"}},
		GroupBy: []string{"channel"}, Aggregates: []Aggregate{{Fn: "count"}, {Fn: "avg", Column: "risk_score"}, {Fn: "max", Column: "created_at"}}}
	ms := CustomMetrics(spec)
	if len(ms) != 2 || ms[0].ID != "rows" || ms[1].ID != "avg_risk_score" {
		t.Fatalf("metrics = %+v", ms)
	}
	for _, m := range ms {
		if len(m.Spec.Filters) != 1 || len(m.Spec.GroupBy) != 0 || m.Snapshot {
			t.Errorf("%s: %+v", m.ID, m.Spec)
		}
	}
	if ms := CustomMetrics(Spec{Dataset: "missing_updates"}); len(ms) != 1 || !ms[0].Snapshot {
		t.Errorf("a dataset with no time column compares nothing: %+v", ms)
	}
	if _, err := Resolve(Definition{Custom: Spec{Dataset: "nope"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad custom: %v", err)
	}
	if _, err := Resolve(Definition{BuiltinID: "nope"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad builtin: %v", err)
	}
}
