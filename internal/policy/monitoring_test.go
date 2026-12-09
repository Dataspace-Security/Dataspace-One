package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// PRD 38: folders, sites and break times the agent must not watch.

func TestAMonitoringScopeIsNormalisedOrRefused(t *testing.T) {
	got, err := MonitoringScope{
		Paths:   []string{" Personal ", "/home/a/Private/", "Personal"},
		Hosts:   []string{"NetBanking.Example.com", "*.health.example", "netbanking.example.com"},
		Windows: []TimeWindow{{Days: []string{"MON", "fri"}, Start: "9:05", End: "13:30"}},
	}.Normalise()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Paths) != 2 || got.Paths[0] != "Personal" || got.Paths[1] != "/home/a/Private" {
		t.Errorf("paths = %q", got.Paths)
	}
	if len(got.Hosts) != 2 || got.Hosts[0] != "netbanking.example.com" {
		t.Errorf("hosts = %q", got.Hosts)
	}
	if w := got.Windows[0]; w.Start != "09:05" || w.End != "13:30" || w.Days[0] != "mon" {
		t.Errorf("window = %+v", w)
	}

	for name, bad := range map[string]MonitoringScope{
		"a whole disk":  {Paths: []string{"/"}},
		"not a host":    {Hosts: []string{"not a host"}},
		"a bad clock":   {Windows: []TimeWindow{{Start: "25:00", End: "26:00"}}},
		"an empty span": {Windows: []TimeWindow{{Start: "12:00", End: "12:00"}}},
		"a bad day":     {Windows: []TimeWindow{{Days: []string{"someday"}, Start: "12:00", End: "13:00"}}},
	} {
		if _, err := bad.Normalise(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTheScopeExcludesFoldersSitesAndBreaks(t *testing.T) {
	m := &MonitoringScope{
		Paths:   []string{"Personal", "/srv/health-records"},
		Hosts:   []string{"*.bank.example"},
		Windows: []TimeWindow{{Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "13:00", End: "14:00"}},
	}
	monday := time.Date(2026, 12, 7, 10, 0, 0, 0, time.Local)

	cases := []struct {
		name  string
		paths []string
		host  string
		at    time.Time
		want  string
	}{
		{"a file in a Personal folder", []string{"/home/a/Personal/tax.pdf"}, "", monday, "path"},
		{"the folder named directly", []string{"/home/a/Personal"}, "", monday, "path"},
		{"a file under an excluded path", []string{"/srv/health-records/x.csv"}, "", monday, "path"},
		{"a copy into an excluded folder", []string{"/work/report.xlsx", "/media/usb/Personal/r.xlsx"}, "", monday, "path"},
		{"a bank site", nil, "netbanking.bank.example", monday, "host"},
		{"the bank's own domain", nil, "bank.example", monday, "host"},
		{"lunch on a weekday", []string{"/work/a.docx"}, "", monday.Add(3*time.Hour + 30*time.Minute), "time"},
		{"a work file in work hours", []string{"/work/a.docx"}, "", monday, ""},
		{"a folder that only starts with the name", []string{"/home/a/Personal-work/a.docx"}, "", monday, ""},
		{"another site", nil, "drive.example.com", monday, ""},
		{"lunch time on a Saturday", nil, "", monday.AddDate(0, 0, 5).Add(3*time.Hour + 30*time.Minute), ""},
		{"the end of the window is outside it", nil, "", monday.Add(4 * time.Hour), ""},
	}
	for _, c := range cases {
		ok, why := m.Excludes(c.paths, c.host, c.at)
		if why != c.want || ok != (c.want != "") {
			t.Errorf("%s: excluded %v (%q), want %q", c.name, ok, why, c.want)
		}
	}

	var none *MonitoringScope
	if ok, _ := none.Excludes([]string{"/home/a/Personal/x"}, "bank.example", monday); ok {
		t.Error("no scope excluded something")
	}
}

func TestAnOvernightWindowBelongsToTheDayItStarts(t *testing.T) {
	m := &MonitoringScope{Windows: []TimeWindow{{Days: []string{"fri"}, Start: "22:00", End: "06:00"}}}
	friday := time.Date(2026, 12, 11, 0, 0, 0, 0, time.Local)
	for _, c := range []struct {
		at   time.Time
		want bool
	}{
		{friday.Add(23 * time.Hour), true},                   // Friday night
		{friday.AddDate(0, 0, 1).Add(5 * time.Hour), true},   // early Saturday
		{friday.AddDate(0, 0, 1).Add(23 * time.Hour), false}, // Saturday night
		{friday.Add(5 * time.Hour), false},                   // early Friday: Thursday's night
	} {
		if ok, _ := m.Excludes(nil, "", c.at); ok != c.want {
			t.Errorf("%s: excluded %v, want %v", c.at.Format("Mon 15:04"), ok, c.want)
		}
	}
}

func TestABundleWithNoScopeIsUnchanged(t *testing.T) {
	b, _ := json.Marshal(Bundle{Version: 1})
	if strings.Contains(string(b), "monitoring_exclusions") {
		t.Errorf("an empty scope appears in the bundle: %s", b)
	}
}
