// Package dyngroups decides which devices a dynamic device group's rule
// selects (PRD 11).
//
// A rule is a list of conditions joined by all (and) or any (or). Each
// condition names a device fact, an operator and a value:
//
//	{"match": "all", "conditions": [
//	    {"field": "os", "op": "eq", "value": "windows"},
//	    {"field": "os_version", "op": "lt", "value": "10.0.22631"},
//	    {"field": "tag", "op": "eq", "value": "server"}]}
//
// The facts are what the server already holds about a device; this package
// only compares. Matching is pure, so the live preview, the periodic sweep
// and the on-change evaluation give the same answer for the same facts.
package dyngroups

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Rule is a dynamic group's rule.
type Rule struct {
	// Match is "all" (every condition) or "any" (at least one).
	Match      string      `json:"match"`
	Conditions []Condition `json:"conditions"`
}

// Condition is one comparison.
type Condition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// Operators.
const (
	OpEq       = "eq"
	OpNe       = "ne"
	OpContains = "contains"
	OpPrefix   = "prefix"
	OpIn       = "in" // comma-separated values
	OpGt       = "gt" // numbers, or versions for os_version / agent_version
	OpLt       = "lt"
	OpExists   = "exists" // the fact is known (non-empty); value "false" for unknown
)

type kind int

const (
	text kind = iota
	number
	version
	list // a set of values (software, coverage gaps)
)

// Fields are the facts a rule may name, with their kind and a label for the
// console's rule builder.
var Fields = map[string]struct {
	Kind  kind
	Label string
}{
	"os":                    {text, "Operating system (windows, darwin, linux)"},
	"os_version":            {version, "OS version"},
	"hostname":              {text, "Hostname"},
	"agent_version":         {version, "Agent version"},
	"mode":                  {text, "Agent mode (monitor, enforce)"},
	"tag":                   {text, "Tag (server, kiosk)"},
	"site":                  {text, "Site"},
	"department":            {text, "Department (from directory or CMDB import)"},
	"location":              {text, "Location (from directory or CMDB import)"},
	"criticality":           {text, "Asset criticality"},
	"ring":                  {text, "Rollout ring (pilot, canary, early, broad, general)"},
	"hardware.manufacturer": {text, "Hardware manufacturer"},
	"hardware.model":        {text, "Hardware model"},
	"hardware.memory_gb":    {number, "Memory (GB)"},
	"hardware.cpu_cores":    {number, "CPU cores"},
	"software":              {list, "Installed software (name)"},
	"health":                {text, "Health (healthy, unhealthy)"},
	"coverage_gap":          {list, "Coverage gap"},
	"last_seen_days":        {number, "Days since last seen"},
}

var opsFor = map[kind]map[string]bool{
	text:    {OpEq: true, OpNe: true, OpContains: true, OpPrefix: true, OpIn: true, OpExists: true},
	number:  {OpEq: true, OpNe: true, OpGt: true, OpLt: true, OpExists: true},
	version: {OpEq: true, OpNe: true, OpGt: true, OpLt: true, OpPrefix: true, OpExists: true},
	list:    {OpEq: true, OpNe: true, OpContains: true, OpExists: true},
}

// Limits.
const (
	MaxConditions = 20
	MaxValueLen   = 200
)

// Parse decodes and checks a rule. The error names what is wrong in words
// an administrator can act on.
func Parse(raw []byte) (Rule, error) {
	var r Rule
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Rule{}, fmt.Errorf("the rule is not valid JSON of the expected shape")
	}
	return r, r.Validate()
}

// Validate checks a rule.
func (r *Rule) Validate() error {
	switch r.Match {
	case "":
		r.Match = "all"
	case "all", "any":
	default:
		return fmt.Errorf("match must be all or any")
	}
	if len(r.Conditions) == 0 {
		return fmt.Errorf("a rule needs at least one condition")
	}
	if len(r.Conditions) > MaxConditions {
		return fmt.Errorf("at most %d conditions", MaxConditions)
	}
	for i, c := range r.Conditions {
		f, ok := Fields[c.Field]
		if !ok {
			return fmt.Errorf("condition %d: unknown field %q", i+1, c.Field)
		}
		if !opsFor[f.Kind][c.Op] {
			return fmt.Errorf("condition %d: %q cannot be compared with %q", i+1, c.Field, c.Op)
		}
		if len(c.Value) > MaxValueLen || strings.ContainsAny(c.Value, "\x00\n\r") {
			return fmt.Errorf("condition %d: the value is too long or not one line", i+1)
		}
		if c.Op != OpExists && strings.TrimSpace(c.Value) == "" {
			return fmt.Errorf("condition %d: a value is required", i+1)
		}
		if f.Kind == number && c.Op != OpExists {
			if _, err := strconv.ParseFloat(c.Value, 64); err != nil {
				return fmt.Errorf("condition %d: %q is a number", i+1, c.Field)
			}
		}
	}
	return nil
}

// Facts are what the server knows about one device.
type Facts struct {
	OS, OSVersion, Hostname, AgentVersion, Mode string
	Tag, Site, Department, Location, Criticality  string
	Ring                                          string
	Manufacturer, Model                           string
	MemoryGB                                      float64
	CPUCores                                      float64
	// Software are installed application names, lower case.
	Software []string
	// Gaps are open coverage gaps; none means healthy.
	Gaps     []string
	LastSeen *time.Time
}

// value is a fact as text, number, or list.
func (f *Facts) value(field string, now time.Time) (string, float64, []string, bool) {
	switch field {
	case "os":
		return f.OS, 0, nil, f.OS != ""
	case "os_version":
		return f.OSVersion, 0, nil, f.OSVersion != ""
	case "hostname":
		return f.Hostname, 0, nil, f.Hostname != ""
	case "agent_version":
		return f.AgentVersion, 0, nil, f.AgentVersion != ""
	case "mode":
		return f.Mode, 0, nil, f.Mode != ""
	case "tag":
		return f.Tag, 0, nil, f.Tag != ""
	case "site":
		return f.Site, 0, nil, f.Site != ""
	case "department":
		return f.Department, 0, nil, f.Department != ""
	case "location":
		return f.Location, 0, nil, f.Location != ""
	case "criticality":
		return f.Criticality, 0, nil, f.Criticality != ""
	case "ring":
		return f.Ring, 0, nil, f.Ring != ""
	case "hardware.manufacturer":
		return f.Manufacturer, 0, nil, f.Manufacturer != ""
	case "hardware.model":
		return f.Model, 0, nil, f.Model != ""
	case "hardware.memory_gb":
		return "", f.MemoryGB, nil, f.MemoryGB > 0
	case "hardware.cpu_cores":
		return "", f.CPUCores, nil, f.CPUCores > 0
	case "software":
		return "", 0, f.Software, len(f.Software) > 0
	case "coverage_gap":
		return "", 0, f.Gaps, true
	case "health":
		if len(f.Gaps) == 0 {
			return "healthy", 0, nil, true
		}
		return "unhealthy", 0, nil, true
	case "last_seen_days":
		if f.LastSeen == nil {
			return "", 1e9, nil, false
		}
		return "", now.Sub(*f.LastSeen).Hours() / 24, nil, true
	}
	return "", 0, nil, false
}

// Matches reports whether the facts satisfy the rule.
func (r Rule) Matches(f Facts, now time.Time) bool {
	any := r.Match == "any"
	for _, c := range r.Conditions {
		ok := c.matches(&f, now)
		if any && ok {
			return true
		}
		if !any && !ok {
			return false
		}
	}
	return !any
}

// NeedsSoftware reports whether evaluating the rule needs installed
// software (the one costly fact to load).
func (r Rule) NeedsSoftware() bool {
	for _, c := range r.Conditions {
		if c.Field == "software" {
			return true
		}
	}
	return false
}

func (c Condition) matches(f *Facts, now time.Time) bool {
	s, n, l, known := f.value(c.Field, now)
	if c.Op == OpExists {
		return known == (c.Value != "false")
	}
	want := strings.TrimSpace(c.Value)
	switch Fields[c.Field].Kind {
	case number:
		v, _ := strconv.ParseFloat(want, 64)
		if !known && c.Field != "last_seen_days" {
			return c.Op == OpNe
		}
		switch c.Op {
		case OpEq:
			return n == v
		case OpNe:
			return n != v
		case OpGt:
			return n > v
		case OpLt:
			return n < v
		}
	case version:
		if !known {
			return c.Op == OpNe
		}
		switch c.Op {
		case OpEq:
			return CompareVersions(s, want) == 0
		case OpNe:
			return CompareVersions(s, want) != 0
		case OpGt:
			return CompareVersions(s, want) > 0
		case OpLt:
			return CompareVersions(s, want) < 0
		case OpPrefix:
			return strings.HasPrefix(s, want)
		}
	case list:
		w := strings.ToLower(want)
		has := false
		for _, item := range l {
			item = strings.ToLower(item)
			if (c.Op == OpContains && strings.Contains(item, w)) || (c.Op != OpContains && item == w) {
				has = true
				break
			}
		}
		if c.Op == OpNe {
			return !has
		}
		return has
	default:
		s, w := strings.ToLower(s), strings.ToLower(want)
		switch c.Op {
		case OpEq:
			return s == w
		case OpNe:
			return s != w
		case OpContains:
			return known && strings.Contains(s, w)
		case OpPrefix:
			return known && strings.HasPrefix(s, w)
		case OpIn:
			for _, v := range strings.Split(w, ",") {
				if strings.TrimSpace(v) == s && s != "" {
					return true
				}
			}
			return false
		}
	}
	return false
}

// CompareVersions compares dotted versions numerically part by part
// ("10.0.19045" < "10.0.22631", "1.10" > "1.9"); a part that is not a
// number compares as text.
func CompareVersions(a, b string) int {
	split := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == ' ' || r == '+' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		if x == "" {
			xn, xerr = 0, nil
		}
		if y == "" {
			yn, yerr = 0, nil
		}
		switch {
		case xerr == nil && yerr == nil:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return 0
}
