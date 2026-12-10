package dyngroups

import (
	"testing"
	"time"
)

func TestParseRefusesWhatCannotBeEvaluated(t *testing.T) {
	for _, bad := range []string{
		`{"match":"some","conditions":[{"field":"os","op":"eq","value":"x"}]}`,
		`{"match":"all","conditions":[]}`,
		`{"match":"all","conditions":[{"field":"colour","op":"eq","value":"x"}]}`,
		`{"match":"all","conditions":[{"field":"os","op":"gt","value":"x"}]}`,
		`{"match":"all","conditions":[{"field":"hardware.memory_gb","op":"gt","value":"lots"}]}`,
		`{"match":"all","conditions":[{"field":"os","op":"eq","value":""}]}`,
		`{"match":"all","conditions":[{"field":"os","op":"eq","value":"x"}],"extra":1}`,
		`not json`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	r, err := Parse([]byte(`{"conditions":[{"field":"tag","op":"exists","value":""}]}`))
	if err != nil || r.Match != "all" {
		t.Fatalf("default match: %+v %v", r, err)
	}
}

func TestMatches(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	seen := now.Add(-50 * time.Hour)
	f := Facts{OS: "windows", OSVersion: "10.0.19045", Hostname: "FIN-LAPTOP-7", Tag: "", Site: "Pune",
		Department: "Finance", Manufacturer: "Dell Inc.", MemoryGB: 16, CPUCores: 8,
		Software: []string{"zoom", "microsoft office 365"}, Gaps: []string{"stale_bundle"}, LastSeen: &seen, Ring: "broad"}
	cases := []struct {
		rule string
		want bool
	}{
		{`{"match":"all","conditions":[{"field":"os","op":"eq","value":"Windows"},{"field":"os_version","op":"lt","value":"10.0.22631"}]}`, true},
		{`{"match":"all","conditions":[{"field":"os","op":"eq","value":"windows"},{"field":"os_version","op":"gt","value":"10.0.22631"}]}`, false},
		{`{"match":"any","conditions":[{"field":"os","op":"eq","value":"linux"},{"field":"department","op":"eq","value":"finance"}]}`, true},
		{`{"conditions":[{"field":"hostname","op":"prefix","value":"fin-"}]}`, true},
		{`{"conditions":[{"field":"site","op":"in","value":"Mumbai, pune"}]}`, true},
		{`{"conditions":[{"field":"tag","op":"exists","value":"false"}]}`, true},
		{`{"conditions":[{"field":"tag","op":"eq","value":"server"}]}`, false},
		{`{"conditions":[{"field":"hardware.memory_gb","op":"gt","value":"8"},{"field":"hardware.cpu_cores","op":"eq","value":"8"}]}`, true},
		{`{"conditions":[{"field":"hardware.manufacturer","op":"contains","value":"dell"}]}`, true},
		{`{"conditions":[{"field":"software","op":"eq","value":"Zoom"}]}`, true},
		{`{"conditions":[{"field":"software","op":"contains","value":"office"}]}`, true},
		{`{"conditions":[{"field":"software","op":"ne","value":"anydesk"}]}`, true},
		{`{"conditions":[{"field":"health","op":"eq","value":"unhealthy"}]}`, true},
		{`{"conditions":[{"field":"coverage_gap","op":"eq","value":"stale_bundle"}]}`, true},
		{`{"conditions":[{"field":"last_seen_days","op":"gt","value":"2"}]}`, true},
		{`{"conditions":[{"field":"last_seen_days","op":"lt","value":"1"}]}`, false},
		{`{"conditions":[{"field":"ring","op":"eq","value":"broad"}]}`, true},
	}
	for _, c := range cases {
		r, err := Parse([]byte(c.rule))
		if err != nil {
			t.Fatalf("%s: %v", c.rule, err)
		}
		if got := r.Matches(f, now); got != c.want {
			t.Errorf("%s = %v, want %v", c.rule, got, c.want)
		}
	}
	// A device never seen is "seen long ago".
	never := Facts{OS: "linux"}
	r, _ := Parse([]byte(`{"conditions":[{"field":"last_seen_days","op":"gt","value":"30"}]}`))
	if !r.Matches(never, now) {
		t.Error("never seen must count as long ago")
	}
	if r.NeedsSoftware() || !mustParse(t, `{"conditions":[{"field":"software","op":"eq","value":"x"}]}`).NeedsSoftware() {
		t.Error("NeedsSoftware")
	}
}

func mustParse(t *testing.T, s string) Rule {
	t.Helper()
	r, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"10.0.19045", "10.0.22631", -1},
		{"1.10", "1.9", 1},
		{"14.2", "14.2.0", 0},
		{"6.8.0-151-generic", "6.8.0-90", 1},
		{"2.0.0", "2.0.0", 0},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d", c.a, c.b, got)
		}
	}
}
