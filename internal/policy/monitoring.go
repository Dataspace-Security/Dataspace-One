package policy

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// MonitoringScope is what the workspace has told its agents not to watch at
// all (PRD 38): folders that are a person's own, sites such as banking and
// health portals, and weekly windows such as lunch breaks. Inside it the
// agent does not observe -- it reads nothing, decides nothing and records
// nothing -- rather than observing and then not uploading.
//
// That is a deliberate hole in data protection, chosen by the workspace,
// and it is visible as one: it travels in the signed bundle like the
// policies (so a control plane cannot quietly add to it without the
// publish showing), it is set in the console by an administrator and
// audited, and the records of processing list it. An agent built before
// this field existed ignores it and keeps watching -- the failure is more
// monitoring, not less protection.
type MonitoringScope struct {
	// Paths are folder names (skipped anywhere) or paths (skipped with
	// everything under them), in the syntax discovery exclusions use
	// (protocol.DiscoveryExclusionOK). A rule that would cover a whole disk
	// is refused.
	Paths []string `json:"paths,omitempty"`
	// Hosts are site patterns ("netbanking.example.com", "*.bank.example")
	// in the syntax destination.domains uses.
	Hosts []string `json:"hosts,omitempty"`
	// Windows are weekly periods, in the device's local time, during which
	// nothing is watched.
	Windows []TimeWindow `json:"windows,omitempty"`
}

// TimeWindow is one weekly period. Days are "mon" to "sun"; none means
// every day. Start and End are "HH:MM", 24-hour, device-local; an End
// before the Start runs past midnight into the next day.
type TimeWindow struct {
	Days  []string `json:"days,omitempty"`
	Start string   `json:"start"`
	End   string   `json:"end"`
}

// Limits on a monitoring scope, so the bundle stays small and the list
// stays something a person can review.
const (
	MaxMonitoringPaths   = 40
	MaxMonitoringHosts   = 100
	MaxMonitoringWindows = 14
)

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// Empty reports whether the scope excludes nothing.
func (m *MonitoringScope) Empty() bool {
	return m == nil || (len(m.Paths) == 0 && len(m.Hosts) == 0 && len(m.Windows) == 0)
}

// Normalise checks every entry and returns the scope in the form it is
// stored and signed in: paths cleaned, hosts lower-cased, days lower-cased,
// duplicates dropped. An error names the first entry that cannot be used.
func (m MonitoringScope) Normalise() (MonitoringScope, error) {
	var out MonitoringScope
	if len(m.Paths) > MaxMonitoringPaths {
		return out, fmt.Errorf("at most %d folders", MaxMonitoringPaths)
	}
	if len(m.Hosts) > MaxMonitoringHosts {
		return out, fmt.Errorf("at most %d sites", MaxMonitoringHosts)
	}
	if len(m.Windows) > MaxMonitoringWindows {
		return out, fmt.Errorf("at most %d time windows", MaxMonitoringWindows)
	}
	seen := map[string]bool{}
	for _, raw := range m.Paths {
		p, ok := protocol.DiscoveryExclusionOK(raw)
		if !ok {
			return out, fmt.Errorf("folder %q: give a folder name or a path, and not one that covers a whole disk", raw)
		}
		if !seen["p:"+p] {
			seen["p:"+p] = true
			out.Paths = append(out.Paths, p)
		}
	}
	for _, raw := range m.Hosts {
		h, ok := NormaliseDomainPattern(raw)
		if !ok {
			return out, fmt.Errorf("site %q: give a host name such as bank.example or *.bank.example", raw)
		}
		if !seen["h:"+h] {
			seen["h:"+h] = true
			out.Hosts = append(out.Hosts, h)
		}
	}
	for i, w := range m.Windows {
		start, okS := clockMinutes(w.Start)
		end, okE := clockMinutes(w.End)
		if !okS || !okE {
			return out, fmt.Errorf("time window %d: start and end are HH:MM, 24-hour", i+1)
		}
		if start == end {
			return out, fmt.Errorf("time window %d: the start and end are the same time", i+1)
		}
		var days []string
		for _, d := range w.Days {
			d = strings.ToLower(strings.TrimSpace(d))
			if _, ok := weekdays[d]; !ok {
				return out, fmt.Errorf("time window %d: %q is not a day; use mon, tue, wed, thu, fri, sat or sun", i+1, d)
			}
			if !containsFold(days, d) {
				days = append(days, d)
			}
		}
		out.Windows = append(out.Windows, TimeWindow{Days: days, Start: formatClock(start), End: formatClock(end)})
	}
	return out, nil
}

// Excludes reports whether an operation is outside what may be watched, and
// which kind of entry put it there ("path", "host", "time"). paths are the
// file paths involved (the object, and a copy's destination); host is the
// site it went to; at is when, read in the device's own time zone.
func (m *MonitoringScope) Excludes(paths []string, host string, at time.Time) (bool, string) {
	if m.Empty() {
		return false, ""
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		if protocol.DiscoveryExcluded(p, lastElement(p), m.Paths) || underExcludedFolder(p, m.Paths) {
			return true, "path"
		}
	}
	if host != "" {
		for _, pattern := range m.Hosts {
			if domainMatch(pattern, host) {
				return true, "host"
			}
		}
	}
	if !at.IsZero() {
		for _, w := range m.Windows {
			if w.covers(at) {
				return true, "time"
			}
		}
	}
	return false, ""
}

// underExcludedFolder applies a bare folder name to every element of the
// path, not only the last: "Personal" excludes C:\Users\a\Personal\tax.pdf,
// where DiscoveryExcluded -- which walks a tree one directory at a time --
// would only have been asked about the file's own name.
func underExcludedFolder(path string, rules []string) bool {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' })
	if len(parts) < 2 {
		return false
	}
	for _, rule := range rules {
		if strings.ContainsAny(rule, `/\`) {
			continue
		}
		for _, dir := range parts[:len(parts)-1] {
			if strings.EqualFold(dir, rule) {
				return true
			}
		}
	}
	return false
}

func lastElement(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// covers reports whether at, in its own location, falls in the window. A
// window that runs past midnight belongs to the day it starts on.
func (w TimeWindow) covers(at time.Time) bool {
	start, okS := clockMinutes(w.Start)
	end, okE := clockMinutes(w.End)
	if !okS || !okE || start == end {
		return false
	}
	now := at.Hour()*60 + at.Minute()
	day := at.Weekday()
	if start < end {
		return now >= start && now < end && w.onDay(day)
	}
	// Overnight: the evening part is on the window's day, the morning part
	// on the day after it.
	if now >= start {
		return w.onDay(day)
	}
	if now < end {
		return w.onDay((day + 6) % 7)
	}
	return false
}

func (w TimeWindow) onDay(d time.Weekday) bool {
	if len(w.Days) == 0 {
		return true
	}
	for _, name := range w.Days {
		if wd, ok := weekdays[strings.ToLower(name)]; ok && wd == d {
			return true
		}
	}
	return false
}

func clockMinutes(s string) (int, bool) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok || len(m) != 2 || len(h) < 1 || len(h) > 2 {
		return 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, false
	}
	return hh*60 + mm, true
}

func formatClock(minutes int) string {
	return fmt.Sprintf("%02d:%02d", minutes/60, minutes%60)
}
