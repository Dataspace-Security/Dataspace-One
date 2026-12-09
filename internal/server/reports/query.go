package reports

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Bounds on what one query may ask for. MaxRows caps what a report reads,
// shows and exports; a report that hits it says so (Result.Truncated).
const (
	MaxRows       = 5000
	DefaultRows   = 1000
	MaxColumns    = 30
	MaxFilters    = 20
	MaxGroupBy    = 3
	MaxAggregates = 6
	MaxInValues   = 100
	MaxValueLen   = 200
)

// Spec is a report definition as the builder (or a built-in report) states
// it: ids and values only.
type Spec struct {
	Dataset    string      `json:"dataset"`
	Columns    []string    `json:"columns,omitempty"`
	Filters    []Filter    `json:"filters,omitempty"`
	GroupBy    []string    `json:"group_by,omitempty"`
	Aggregates []Aggregate `json:"aggregates,omitempty"`
	Sort       []Sort      `json:"sort,omitempty"`
	Limit      int         `json:"limit,omitempty"`
	// Chart is how the console draws the result: table, bar, line or pie.
	Chart string `json:"chart,omitempty"`
	// PeriodColumn overrides the dataset's time column for the period, for
	// a report about when things finished rather than when they began
	// (incidents resolved in the period, say). It must be a time or date
	// column of the dataset.
	PeriodColumn string `json:"period_column,omitempty"`
}

// Filter is one typed condition. Value is a string, number or boolean, or
// a list of strings for in / not_in; operators that take no value ignore it.
type Filter struct {
	Column string `json:"column"`
	Op     string `json:"op"`
	Value  any    `json:"value,omitempty"`
}

// Aggregate is one summary over the rows of a group.
type Aggregate struct {
	Fn     string `json:"fn"`
	Column string `json:"column,omitempty"`
}

// Sort orders the result by a column or an aggregate's id.
type Sort struct {
	Key  string `json:"key"`
	Desc bool   `json:"desc,omitempty"`
}

// Operators, by the column types that accept them.
var opsByType = map[ColType][]string{
	TString: {"eq", "ne", "contains", "not_contains", "starts_with", "in", "not_in", "is_empty", "not_empty"},
	TNumber: {"eq", "ne", "gt", "gte", "lt", "lte", "is_null", "not_null"},
	TTime:   {"before", "after", "within_days", "older_than_days", "is_null", "not_null"},
	TDate:   {"before", "after", "within_days", "older_than_days", "is_null", "not_null"},
	TBool:   {"is_true", "is_false"},
}

// Aggregate functions, by the column types they apply to. count takes no
// column.
var aggTypes = map[string][]ColType{
	"count":          nil,
	"count_distinct": {TString, TNumber, TDate, TTime, TBool},
	"sum":            {TNumber},
	"avg":            {TNumber},
	"min":            {TNumber, TTime, TDate},
	"max":            {TNumber, TTime, TDate},
	"pct_true":       {TBool},
}

// Charts the console can draw.
var charts = map[string]bool{"": true, "table": true, "bar": true, "line": true, "pie": true}

// Operators lists the operators by type, for the builder.
func Operators() map[ColType][]string { return opsByType }

// AggregateFns lists the aggregate functions by the types they take.
func AggregateFns() map[string][]ColType { return aggTypes }

// ID is the aggregate's result column id: "count", or fn_column.
func (a Aggregate) ID() string {
	if a.Fn == "count" {
		return "count"
	}
	return a.Fn + "_" + a.Column
}

// ResultColumn describes one column of a result.
type ResultColumn struct {
	ID    string  `json:"id"`
	Label string  `json:"label"`
	Type  ColType `json:"type"`
}

// Period is a report period: inclusive UTC dates.
type Period struct {
	From time.Time
	To   time.Time
}

// built is a statement ready to run.
type built struct {
	sql     string
	args    []any
	columns []ResultColumn
	limit   int
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func aggLabel(a Aggregate, c Column) string {
	switch a.Fn {
	case "count":
		return "Count"
	case "count_distinct":
		return "Distinct " + strings.ToLower(c.Label)
	case "sum":
		return "Total " + strings.ToLower(c.Label)
	case "avg":
		return "Average " + strings.ToLower(c.Label)
	case "min":
		return "Lowest " + strings.ToLower(c.Label)
	case "max":
		return "Highest " + strings.ToLower(c.Label)
	case "pct_true":
		return c.Label + " %"
	}
	return a.ID()
}

// Validate checks a spec against the registry without building it.
func Validate(spec Spec) error {
	ds, ok := LookupDataset(spec.Dataset)
	if !ok {
		return invalid("unknown dataset %q", spec.Dataset)
	}
	// Checked as it will run: with a period, which every run has.
	day := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	_, err := build(ds, spec, &Period{From: day, To: day}, ds.providerArgs)
	return err
}

// build turns a spec into one parameterised statement. base is how many
// parameters the dataset's FROM clause already uses ($1..$base).
func build(ds *Dataset, spec Spec, period *Period, base int) (built, error) {
	if !charts[spec.Chart] {
		return built{}, invalid("chart must be table, bar, line or pie")
	}
	args := []any{}
	param := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(base+len(args))
	}

	var where []string
	if ds.Where != "" {
		where = append(where, "("+ds.Where+")")
	}

	// The period.
	periodCol := spec.PeriodColumn
	if periodCol == "" {
		periodCol = ds.TimeColumn
	}
	if period != nil && periodCol != "" {
		c, ok := ds.Column(periodCol)
		if !ok || (c.Type != TTime && c.Type != TDate) {
			return built{}, invalid("period_column %q is not a date or time column of %s", periodCol, ds.ID)
		}
		from := period.From.UTC().Truncate(24 * time.Hour)
		end := period.To.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1)
		where = append(where, fmt.Sprintf("(%s >= %s::timestamptz and %s < %s::timestamptz)",
			c.Expr, param(from), c.Expr, param(end)))
	} else if spec.PeriodColumn != "" {
		if c, ok := ds.Column(spec.PeriodColumn); !ok || (c.Type != TTime && c.Type != TDate) {
			return built{}, invalid("period_column %q is not a date or time column of %s", spec.PeriodColumn, ds.ID)
		}
	}
	if ds.RequiresPeriod && period == nil {
		return built{}, invalid("%s is only read for a period", ds.Label)
	}

	// Filters.
	if len(spec.Filters) > MaxFilters {
		return built{}, invalid("at most %d filters", MaxFilters)
	}
	for _, f := range spec.Filters {
		cond, err := filterSQL(ds, f, param)
		if err != nil {
			return built{}, err
		}
		where = append(where, cond)
	}

	limit := spec.Limit
	if limit <= 0 {
		limit = DefaultRows
	}
	if limit > MaxRows {
		limit = MaxRows
	}

	var (
		selects []string
		cols    []ResultColumn
		groupBy string
		ids     = map[string]string{} // result id -> select ordinal
		types   = map[string]ColType{}
	)
	aggregate := len(spec.GroupBy) > 0 || len(spec.Aggregates) > 0
	if aggregate {
		if len(spec.GroupBy) > MaxGroupBy {
			return built{}, invalid("group by at most %d columns", MaxGroupBy)
		}
		if len(spec.Aggregates) > MaxAggregates {
			return built{}, invalid("at most %d summaries", MaxAggregates)
		}
		var ordinals []string
		for _, id := range spec.GroupBy {
			c, ok := ds.Column(id)
			if !ok {
				return built{}, invalid("unknown column %q in %s", id, ds.ID)
			}
			if _, dup := ids[id]; dup {
				return built{}, invalid("column %q is grouped twice", id)
			}
			selects = append(selects, selectExpr(c))
			cols = append(cols, ResultColumn{ID: c.ID, Label: c.Label, Type: c.Type})
			ids[id] = strconv.Itoa(len(selects))
			types[id] = c.Type
			ordinals = append(ordinals, strconv.Itoa(len(selects)))
		}
		aggs := spec.Aggregates
		if len(aggs) == 0 {
			aggs = []Aggregate{{Fn: "count"}}
		}
		for _, a := range aggs {
			expr, rc, err := aggregateSQL(ds, a)
			if err != nil {
				return built{}, err
			}
			if _, dup := ids[rc.ID]; dup {
				return built{}, invalid("summary %q is listed twice", rc.ID)
			}
			selects = append(selects, expr)
			cols = append(cols, rc)
			ids[rc.ID] = strconv.Itoa(len(selects))
			types[rc.ID] = rc.Type
		}
		if len(ordinals) > 0 {
			groupBy = " group by " + strings.Join(ordinals, ", ")
		}
		if spec.Chart != "" && spec.Chart != "table" && len(spec.GroupBy) == 0 {
			return built{}, invalid("a %s chart needs at least one group-by column", spec.Chart)
		}
	} else {
		if spec.Chart != "" && spec.Chart != "table" {
			return built{}, invalid("a %s chart needs grouping and a summary", spec.Chart)
		}
		columns := spec.Columns
		if len(columns) == 0 {
			columns = ds.DefaultColumns
		}
		if len(columns) > MaxColumns {
			return built{}, invalid("at most %d columns", MaxColumns)
		}
		for _, id := range columns {
			c, ok := ds.Column(id)
			if !ok {
				return built{}, invalid("unknown column %q in %s", id, ds.ID)
			}
			if _, dup := ids[id]; dup {
				return built{}, invalid("column %q is listed twice", id)
			}
			selects = append(selects, selectExpr(c))
			cols = append(cols, ResultColumn{ID: c.ID, Label: c.Label, Type: c.Type})
			ids[id] = strconv.Itoa(len(selects))
			types[id] = c.Type
		}
	}

	// Order. Sort keys must be result columns; by default a list is newest
	// first on its time column, a grouped result in date order when it is
	// grouped by a date, and otherwise largest first on the first summary.
	if len(spec.Sort) > 3 {
		return built{}, invalid("sort by at most 3 keys")
	}
	var order []string
	for _, s := range spec.Sort {
		ord, ok := ids[s.Key]
		if !ok {
			return built{}, invalid("sort by %q: not a column of the result", s.Key)
		}
		dir := " asc"
		if s.Desc {
			dir = " desc"
		}
		order = append(order, ord+dir+" nulls last")
	}
	if len(order) == 0 {
		switch {
		case aggregate && len(spec.GroupBy) > 0 && (types[spec.GroupBy[0]] == TDate || types[spec.GroupBy[0]] == TTime):
			order = append(order, ids[spec.GroupBy[0]]+" asc")
		case aggregate:
			order = append(order, strconv.Itoa(len(spec.GroupBy)+1)+" desc nulls last")
		case ids[ds.TimeColumn] != "":
			order = append(order, ids[ds.TimeColumn]+" desc nulls last")
		default:
			order = append(order, "1 asc")
		}
	}
	// A stable tie-break so a page of a large result is the same page
	// every time it is read.
	for i := 1; i <= len(selects) && i <= 3; i++ {
		order = append(order, strconv.Itoa(i))
	}

	var sb strings.Builder
	sb.WriteString("select ")
	sb.WriteString(strings.Join(selects, ", "))
	sb.WriteString(" from ")
	sb.WriteString(ds.From)
	if len(where) > 0 {
		sb.WriteString(" where ")
		sb.WriteString(strings.Join(where, " and "))
	}
	sb.WriteString(groupBy)
	sb.WriteString(" order by ")
	sb.WriteString(strings.Join(order, ", "))
	// One more than asked for, so the reader can tell the result was cut.
	sb.WriteString(" limit ")
	sb.WriteString(param(limit + 1))
	return built{sql: sb.String(), args: args, columns: cols, limit: limit}, nil
}

// selectExpr reads a column in the shape the scanner expects: numbers as
// double precision whatever their SQL type, so a result never carries a
// driver-specific numeric.
func selectExpr(c Column) string {
	if c.Type == TNumber {
		return "(" + c.Expr + ")::double precision"
	}
	return c.Expr
}

func aggregateSQL(ds *Dataset, a Aggregate) (string, ResultColumn, error) {
	types, ok := aggTypes[a.Fn]
	if !ok {
		return "", ResultColumn{}, invalid("unknown summary %q", a.Fn)
	}
	if a.Fn == "count" {
		if a.Column != "" {
			return "", ResultColumn{}, invalid("count takes no column (use count_distinct)")
		}
		return "count(*)::double precision", ResultColumn{ID: "count", Label: "Count", Type: TNumber}, nil
	}
	c, ok := ds.Column(a.Column)
	if !ok {
		return "", ResultColumn{}, invalid("unknown column %q in %s", a.Column, ds.ID)
	}
	allowed := false
	for _, t := range types {
		if t == c.Type {
			allowed = true
		}
	}
	if !allowed {
		return "", ResultColumn{}, invalid("%s does not apply to %s (a %s column)", a.Fn, c.ID, c.Type)
	}
	rc := ResultColumn{ID: a.ID(), Label: aggLabel(a, c), Type: TNumber}
	switch a.Fn {
	case "count_distinct":
		return "count(distinct " + c.Expr + ")::double precision", rc, nil
	case "sum":
		return "sum(" + c.Expr + ")::double precision", rc, nil
	case "avg":
		return "round(avg(" + c.Expr + ")::numeric, 2)::double precision", rc, nil
	case "min", "max":
		if c.Type == TNumber {
			return a.Fn + "(" + c.Expr + ")::double precision", rc, nil
		}
		rc.Type = c.Type
		return a.Fn + "(" + c.Expr + ")", rc, nil
	case "pct_true":
		return "round((100.0 * avg(case when " + c.Expr + " then 1 else 0 end))::numeric, 1)::double precision", rc, nil
	}
	return "", ResultColumn{}, invalid("unknown summary %q", a.Fn)
}

func filterSQL(ds *Dataset, f Filter, param func(any) string) (string, error) {
	c, ok := ds.Column(f.Column)
	if !ok {
		return "", invalid("unknown column %q in %s", f.Column, ds.ID)
	}
	if !contains(opsByType[c.Type], f.Op) {
		return "", invalid("operator %q does not apply to %s (a %s column)", f.Op, c.ID, c.Type)
	}
	e := c.Expr
	switch f.Op {
	case "is_true":
		return "(" + e + ") is true", nil
	case "is_false":
		return "(" + e + ") is not true", nil
	case "is_null":
		return "(" + e + ") is null", nil
	case "not_null":
		return "(" + e + ") is not null", nil
	case "is_empty":
		return "coalesce(" + e + ", '') = ''", nil
	case "not_empty":
		return "coalesce(" + e + ", '') <> ''", nil
	}

	switch c.Type {
	case TString:
		if f.Op == "in" || f.Op == "not_in" {
			list, err := stringList(f)
			if err != nil {
				return "", err
			}
			if f.Op == "in" {
				return "(" + e + ") = any(" + param(list) + "::text[])", nil
			}
			return "not ((" + e + ") = any(" + param(list) + "::text[]))", nil
		}
		s, err := stringValue(f)
		if err != nil {
			return "", err
		}
		switch f.Op {
		case "eq":
			return "(" + e + ") = " + param(s) + "::text", nil
		case "ne":
			return "(" + e + ") is distinct from " + param(s) + "::text", nil
		case "contains":
			// strpos, not LIKE: the value is matched literally, so a % or _
			// a person types is not a wildcard.
			return "strpos(lower(" + e + "), lower(" + param(s) + "::text)) > 0", nil
		case "not_contains":
			return "strpos(lower(coalesce(" + e + ", '')), lower(" + param(s) + "::text)) = 0", nil
		case "starts_with":
			p := param(s)
			return "left(lower(" + e + "), char_length(" + p + "::text)) = lower(" + p + "::text)", nil
		}
	case TNumber:
		n, err := numberValue(f)
		if err != nil {
			return "", err
		}
		sym := map[string]string{"eq": "=", "ne": "<>", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[f.Op]
		return "(" + e + ")::double precision " + sym + " " + param(n) + "::double precision", nil
	case TTime, TDate:
		switch f.Op {
		case "within_days", "older_than_days":
			n, err := numberValue(f)
			if err != nil {
				return "", err
			}
			if n < 0 || n > 3650 || n != math.Trunc(n) {
				return "", invalid("%s on %s takes a whole number of days up to 3650", f.Op, c.ID)
			}
			sym := ">="
			if f.Op == "older_than_days" {
				sym = "<"
			}
			return "(" + e + ")::timestamptz " + sym + " now() - make_interval(days => " + param(int(n)) + "::int)", nil
		default:
			t, err := timeValue(f)
			if err != nil {
				return "", err
			}
			sym := "<"
			if f.Op == "after" {
				sym = ">="
			}
			return "(" + e + ")::timestamptz " + sym + " " + param(t) + "::timestamptz", nil
		}
	}
	return "", invalid("operator %q does not apply to %s", f.Op, c.ID)
}

func stringValue(f Filter) (string, error) {
	switch v := f.Value.(type) {
	case string:
		if len(v) > MaxValueLen {
			return "", invalid("the value for %s is longer than %d characters", f.Column, MaxValueLen)
		}
		return v, nil
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case bool:
		return strconv.FormatBool(v), nil
	}
	return "", invalid("%s %s needs a text value", f.Column, f.Op)
}

func stringList(f Filter) ([]string, error) {
	raw, ok := f.Value.([]any)
	if !ok {
		if list, ok := f.Value.([]string); ok {
			raw = make([]any, len(list))
			for i, s := range list {
				raw[i] = s
			}
		} else {
			return nil, invalid("%s %s needs a list of values", f.Column, f.Op)
		}
	}
	if len(raw) == 0 || len(raw) > MaxInValues {
		return nil, invalid("%s %s takes between 1 and %d values", f.Column, f.Op, MaxInValues)
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, err := stringValue(Filter{Column: f.Column, Op: f.Op, Value: v})
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func numberValue(f Filter) (float64, error) {
	switch v := f.Value.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, invalid("%s %s needs a number", f.Column, f.Op)
		}
		return v, nil
	case int:
		return float64(v), nil
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err == nil && !math.IsNaN(n) && !math.IsInf(n, 0) {
			return n, nil
		}
	}
	return 0, invalid("%s %s needs a number", f.Column, f.Op)
}

func timeValue(f Filter) (time.Time, error) {
	s, ok := f.Value.(string)
	if ok {
		s = strings.TrimSpace(s)
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t, nil
		}
		if t, err := time.Parse(time.DateOnly, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, invalid("%s %s needs a date (YYYY-MM-DD)", f.Column, f.Op)
}
