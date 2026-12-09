package automation

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// Triggers a workflow starts on. Event sources call Workflows.Fire with one
// of these names and the fields the trigger declares below.
const (
	TriggerIncidentCreated   = "incident_created"
	TriggerIncidentChanged   = "incident_changed"
	TriggerCoverageGap       = "device_coverage_gap"
	TriggerVulnerabilityKEV  = "vulnerability_kev"
	TriggerPatchFailed       = "patch_failed"
	TriggerApprovalDecided   = "approval_decided"
	TriggerSchedule          = "schedule"
	TriggerManual            = "manual"
	fieldEventID             = "event_id"
	maxConditions            = 20
	maxConditionStringLength = 200
)

// Field types a trigger declares.
const (
	FieldString = "string"
	FieldNumber = "number"
	FieldBool   = "bool"
	FieldList   = "list"
	FieldUUID   = "uuid"
)

// FieldSpec is one field an event carries.
type FieldSpec struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// TriggerSpec is one trigger, as the catalogue shows it.
type TriggerSpec struct {
	Name   string      `json:"name"`
	Label  string      `json:"label"`
	Fields []FieldSpec `json:"fields"`
}

func (t TriggerSpec) field(name string) (FieldSpec, bool) {
	for _, f := range t.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return FieldSpec{}, false
}

var incidentFields = []FieldSpec{
	{"incident_id", FieldUUID, "Incident"},
	{"severity", FieldString, "Severity (low, medium, high, critical)"},
	{"risk_score", FieldNumber, "Risk score (0-100)"},
	{"channel", FieldString, "Channel"},
	{"policy_id", FieldUUID, "Policy"},
	{"device_id", FieldUUID, "Device"},
	{"hostname", FieldString, "Hostname"},
	{"status", FieldString, "Status"},
}

// Triggers is the trigger catalogue, in the order the console lists it.
var Triggers = []TriggerSpec{
	{TriggerIncidentCreated, "An incident is created (or reopened)", incidentFields},
	{TriggerIncidentChanged, "An incident changes (escalated)", append(slices.Clone(incidentFields),
		FieldSpec{"change", FieldString, "What changed"})},
	{TriggerCoverageGap, "A device has a coverage gap", []FieldSpec{
		{"device_id", FieldUUID, "Device"},
		{"hostname", FieldString, "Hostname"},
		{"gaps", FieldList, "Gap kinds"},
		{"gap_count", FieldNumber, "Number of gaps"},
	}},
	{TriggerVulnerabilityKEV, "A missing patch fixes a known-exploited vulnerability (KEV)", []FieldSpec{
		{"package_id", FieldString, "Patch package"},
		{"title", FieldString, "Title"},
		{"kb", FieldString, "KB"},
		{"missing_devices", FieldNumber, "Devices missing it"},
		{"cves", FieldList, "CVEs"},
	}},
	{TriggerPatchFailed, "A patch install fails on a device", []FieldSpec{
		{"deployment_id", FieldString, "Patch deployment"},
		{"device_id", FieldUUID, "Device"},
		{"package_id", FieldString, "Patch package"},
		{"exit_code", FieldNumber, "Exit code"},
		{"health_check", FieldBool, "Failed the post-install health check"},
		{"attempts", FieldNumber, "Attempts"},
	}},
	{TriggerApprovalDecided, "An approval is decided", []FieldSpec{
		{"request_id", FieldUUID, "Approval request"},
		{"request_type", FieldString, "Request type"},
		{"approved", FieldBool, "Approved"},
		{"decided_by", FieldUUID, "Decided by"},
	}},
	{TriggerSchedule, "On a schedule", []FieldSpec{
		{"slot", FieldString, "Schedule slot (wall time and zone)"},
	}},
}

// TriggerByName looks a trigger up.
func TriggerByName(name string) (TriggerSpec, bool) {
	for _, t := range Triggers {
		if t.Name == name {
			return t, true
		}
	}
	return TriggerSpec{}, false
}

// Condition operators.
const (
	OpEq       = "eq"
	OpNeq      = "neq"
	OpIn       = "in"
	OpGte      = "gte"
	OpLte      = "lte"
	OpContains = "contains"
	OpExists   = "exists"
)

// Condition is one test on a trigger field.
type Condition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value any    `json:"value,omitempty"`
}

// Conditions is all-of or any-of a list. No rules always holds.
type Conditions struct {
	Match string      `json:"match"` // "all" or "any"
	Rules []Condition `json:"rules"`
}

// opsFor lists the operators a field type takes.
func opsFor(typ string) []string {
	switch typ {
	case FieldNumber:
		return []string{OpEq, OpNeq, OpIn, OpGte, OpLte, OpExists}
	case FieldString:
		return []string{OpEq, OpNeq, OpIn, OpContains, OpExists}
	case FieldUUID:
		return []string{OpEq, OpNeq, OpIn, OpExists}
	case FieldBool:
		return []string{OpEq, OpNeq, OpExists}
	case FieldList:
		return []string{OpContains, OpExists}
	}
	return nil
}

// checkConditions validates conditions against a trigger's fields and
// returns them normalised: each value typed as its field is.
func checkConditions(c Conditions, trig TriggerSpec) (Conditions, error) {
	c.Match = strings.TrimSpace(c.Match)
	if c.Match == "" {
		c.Match = "all"
	}
	if c.Match != "all" && c.Match != "any" {
		return c, errors.New(`conditions match "all" or "any"`)
	}
	if len(c.Rules) > maxConditions {
		return c, fmt.Errorf("at most %d conditions", maxConditions)
	}
	out := Conditions{Match: c.Match, Rules: make([]Condition, 0, len(c.Rules))}
	for i, r := range c.Rules {
		n := i + 1
		f, ok := trig.field(strings.TrimSpace(r.Field))
		if !ok {
			return c, fmt.Errorf("condition %d: the %s trigger has no field %q", n, trig.Name, r.Field)
		}
		if !slices.Contains(opsFor(f.Type), r.Op) {
			return c, fmt.Errorf("condition %d: a %s field takes %s, not %q", n, f.Type,
				strings.Join(opsFor(f.Type), ", "), r.Op)
		}
		clean := Condition{Field: f.Name, Op: r.Op}
		var err error
		switch r.Op {
		case OpExists:
			if r.Value != nil {
				if _, isBool := r.Value.(bool); !isBool {
					return c, fmt.Errorf("condition %d: exists takes no value (or true/false)", n)
				}
				clean.Value = r.Value
			}
		case OpIn:
			list, isList := r.Value.([]any)
			if !isList || len(list) == 0 || len(list) > 50 {
				return c, fmt.Errorf("condition %d: in takes a list of 1 to 50 values", n)
			}
			vals := make([]any, len(list))
			for j, v := range list {
				if vals[j], err = typedValue(f.Type, v); err != nil {
					return c, fmt.Errorf("condition %d: %w", n, err)
				}
			}
			clean.Value = vals
		case OpContains:
			// A string field contains a substring; a list contains a value.
			s, isStr := r.Value.(string)
			if !isStr || s == "" || len(s) > maxConditionStringLength {
				return c, fmt.Errorf("condition %d: contains takes text of 1 to %d characters", n, maxConditionStringLength)
			}
			clean.Value = s
		default:
			if clean.Value, err = typedValue(f.Type, r.Value); err != nil {
				return c, fmt.Errorf("condition %d: %w", n, err)
			}
		}
		out.Rules = append(out.Rules, clean)
	}
	return out, nil
}

func typedValue(typ string, v any) (any, error) {
	switch typ {
	case FieldNumber:
		f, ok := toFloat(v)
		if !ok {
			return nil, fmt.Errorf("%v is not a number", v)
		}
		return f, nil
	case FieldBool:
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("%v is not true or false", v)
		}
		return b, nil
	case FieldUUID:
		s, _ := v.(string)
		id, err := uuid.Parse(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%v is not an id", v)
		}
		return id.String(), nil
	case FieldString:
		s, ok := v.(string)
		if !ok || len(s) > maxConditionStringLength {
			return nil, fmt.Errorf("a text value of at most %d characters is required", maxConditionStringLength)
		}
		return s, nil
	}
	return nil, fmt.Errorf("a %s field cannot be compared", typ)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// Eval reports whether an event's fields satisfy the conditions. A test on a
// field the event does not carry does not hold (except "exists": false),
// so a missing field never lets an action through by accident.
func (c Conditions) Eval(fields map[string]any) bool {
	if len(c.Rules) == 0 {
		return true
	}
	for _, r := range c.Rules {
		ok := r.eval(fields)
		if c.Match == "any" && ok {
			return true
		}
		if c.Match != "any" && !ok {
			return false
		}
	}
	return c.Match != "any"
}

func (r Condition) eval(fields map[string]any) bool {
	v, present := fields[r.Field]
	if v == nil {
		present = false
	}
	if r.Op == OpExists {
		want := true
		if b, ok := r.Value.(bool); ok {
			want = b
		}
		return present == want
	}
	if !present {
		return false
	}
	switch r.Op {
	case OpEq:
		return same(v, r.Value)
	case OpNeq:
		return !same(v, r.Value)
	case OpIn:
		list, _ := r.Value.([]any)
		for _, x := range list {
			if same(v, x) {
				return true
			}
		}
		return false
	case OpGte, OpLte:
		a, ok1 := toFloat(v)
		b, ok2 := toFloat(r.Value)
		if !ok1 || !ok2 {
			return false
		}
		if r.Op == OpGte {
			return a >= b
		}
		return a <= b
	case OpContains:
		want, _ := r.Value.(string)
		switch x := v.(type) {
		case string:
			return strings.Contains(strings.ToLower(x), strings.ToLower(want))
		case []string:
			return slices.Contains(x, want)
		case []any:
			for _, e := range x {
				if s, ok := e.(string); ok && s == want {
					return true
				}
			}
		}
		return false
	}
	return false
}

// same compares an event value with a condition value of the field's type.
func same(a, b any) bool {
	if fa, ok := toFloat(a); ok {
		fb, ok := toFloat(b)
		return ok && fa == fb
	}
	switch x := a.(type) {
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case string:
		y, ok := b.(string)
		return ok && strings.EqualFold(x, y)
	case uuid.UUID:
		y, ok := b.(string)
		return ok && x.String() == strings.ToLower(y)
	case fmt.Stringer:
		y, ok := b.(string)
		return ok && x.String() == y
	}
	return false
}
