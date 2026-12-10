package insights

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Behaviour analytics (PRD Part H, P3 item 2).
//
// Per person and per device, a baseline of the last four weeks over several
// dimensions -- when they work (hour of the week), how much moves on each
// channel, where it goes, and with which applications -- built from medians
// and median absolute deviations, so one wild day does not become the new
// normal. The last 24 hours are compared with it, with the person's peers
// (their department, else their device group), and the daily series is
// checked for a sustained change in level.
//
// What comes out is an indicator with its arithmetic: "412 events on usb in
// the last 24 hours; the usual Tuesday is 9 (spread 3); 135 robust standard
// deviations above". It is for a person to review (Rule 23). It raises no
// incident, changes no risk score and blocks nothing; the console says so
// beside every list of them.

// Behaviour thresholds. Deliberately conservative: an indicator nobody acts
// on is worse than none, because it teaches people to ignore the list.
const (
	// BaselineDays is the history a baseline is built from.
	BaselineDays = 28
	// minHistoryDays is how many days of activity a subject needs before it
	// is judged at all. A new starter has no normal yet.
	minHistoryDays = 7
	// zIndicator is the robust z at which a dimension becomes an indicator.
	zIndicator = 4.0
	// minPeers is the smallest peer group a comparison is made against.
	minPeers = 5
)

// Contributor is one part of an explanation: what was measured, its value,
// and what it was compared with.
type Contributor struct {
	Name   string  `json:"name"`
	Value  float64 `json:"value"`
	Detail string  `json:"detail"`
}

// Indicator is one behaviour indicator.
type Indicator struct {
	SubjectKind  string        `json:"subject_kind"` // "user" or "device"
	SubjectID    string        `json:"subject_id"`
	SubjectLabel string        `json:"subject_label"`
	Kind         string        `json:"kind"`
	Severity     string        `json:"severity"`
	Score        float64       `json:"score"`
	Title        string        `json:"title"`
	Summary      string        `json:"summary"`
	Contributors []Contributor `json:"contributors"`
	Day          string        `json:"day"`
}

// Indicator kinds.
const (
	KindVolume        = "volume_spike"
	KindOffHours      = "unusual_hours"
	KindNewDest       = "new_destinations"
	KindNewApps       = "new_applications"
	KindPeerOutlier   = "peer_outlier"
	KindLevelShift    = "level_shift"
	SubjectUser       = "user"
	SubjectDevice     = "device"
	behaviourDayFmt   = "2006-01-02"
	bytesFloor        = 1 << 20 // 1 MB: below this a byte spike is noise
	eventsFloor       = 5.0
	minEventsForSpike = 10
)

// severityForZ maps a robust z to a severity. Never above "high", and high
// only for something tens of spreads away from normal.
func severityForZ(z float64) string {
	switch {
	case z >= 12:
		return "high"
	case z >= 7:
		return "medium"
	}
	return "low"
}

// subjectData is one subject's activity, folded from the hourly rows.
type subjectData struct {
	kind, id, label string
	peer            string
	// days: UTC day start -> channel -> events/bytes.
	events map[time.Time]map[string]float64
	bytes  map[time.Time]map[string]float64
	// hourly: hour start -> events; hourlyCh the same per channel, as
	// [events, bytes], for the last-24-hours totals.
	hourly   map[time.Time]float64
	hourlyCh map[time.Time]map[string][2]float64
	first    time.Time
}

func newSubject(kind, id, label string) *subjectData {
	return &subjectData{kind: kind, id: id, label: label,
		events: map[time.Time]map[string]float64{}, bytes: map[time.Time]map[string]float64{},
		hourly: map[time.Time]float64{}, hourlyCh: map[time.Time]map[string][2]float64{}}
}

func dayOf(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

func (s *subjectData) add(r store.ActivityRow) {
	d := dayOf(r.Hour)
	if s.events[d] == nil {
		s.events[d], s.bytes[d] = map[string]float64{}, map[string]float64{}
	}
	s.events[d][r.Channel] += float64(r.Events)
	s.bytes[d][r.Channel] += float64(r.Bytes)
	h := r.Hour.Truncate(time.Hour)
	s.hourly[h] += float64(r.Events)
	if s.hourlyCh[h] == nil {
		s.hourlyCh[h] = map[string][2]float64{}
	}
	c := s.hourlyCh[h][r.Channel]
	c[0] += float64(r.Events)
	c[1] += float64(r.Bytes)
	s.hourlyCh[h][r.Channel] = c
	if s.first.IsZero() || r.Hour.Before(s.first) {
		s.first = r.Hour
	}
}

// BehaviourInput is what the behaviour analytics read.
type BehaviourInput struct {
	Data store.BehaviourData
	// Devices gives each device's label and peer group.
	Devices map[uuid.UUID]store.InsightDevice
	// Now ends the window; the last 24 hours before it are "today".
	Now time.Time
}

// peerOf is a device's peer group: its department, else its device group.
func peerOf(d store.InsightDevice) string {
	if d.Department != "" {
		return "department " + d.Department
	}
	if d.Group != "" {
		return "group " + d.Group
	}
	return ""
}

// AnalyseBehaviour builds the indicators.
func AnalyseBehaviour(in BehaviourInput) []Indicator {
	now := in.Now.UTC()
	todayStart := now.Add(-24 * time.Hour)
	users := map[string]*subjectData{}
	devices := map[uuid.UUID]*subjectData{}
	// A person's peer group is that of the device they used most.
	userDevice := map[string]map[uuid.UUID]float64{}

	for _, r := range in.Data.Activity {
		dev := in.Devices[r.DeviceID]
		ds := devices[r.DeviceID]
		if ds == nil {
			label := dev.Hostname
			if label == "" {
				label = r.DeviceID.String()
			}
			ds = newSubject(SubjectDevice, r.DeviceID.String(), label)
			ds.peer = peerOf(dev)
			devices[r.DeviceID] = ds
		}
		ds.add(r)
		actor := strings.TrimSpace(r.Actor)
		if actor == "" {
			continue
		}
		key := strings.ToLower(actor)
		us := users[key]
		if us == nil {
			us = newSubject(SubjectUser, key, actor)
			users[key] = us
			userDevice[key] = map[uuid.UUID]float64{}
		}
		us.add(r)
		userDevice[key][r.DeviceID] += float64(r.Events)
	}
	for key, us := range users {
		var best uuid.UUID
		var most float64
		for id, n := range userDevice[key] {
			if n > most || (n == most && id.String() < best.String()) {
				best, most = id, n
			}
		}
		us.peer = peerOf(in.Devices[best])
	}

	var out []Indicator
	subjects := make([]*subjectData, 0, len(users)+len(devices))
	for _, s := range users {
		subjects = append(subjects, s)
	}
	for _, s := range devices {
		subjects = append(subjects, s)
	}
	// Stable output: the same data gives the same list in the same order.
	sort.Slice(subjects, func(i, j int) bool {
		if subjects[i].kind != subjects[j].kind {
			return subjects[i].kind < subjects[j].kind
		}
		return subjects[i].id < subjects[j].id
	})

	dests := firstUses(in.Data.Destinations)
	apps := firstUses(in.Data.Applications)
	peerToday := map[string][]float64{}
	subjectToday := map[*subjectData]float64{}

	for _, s := range subjects {
		histDays := int(todayStart.Sub(dayOf(s.first)).Hours() / 24)
		if histDays < minHistoryDays {
			continue
		}
		t := s.todayEvents(todayStart, now)
		subjectToday[s] = t
		if s.peer != "" {
			peerToday[s.kind+"|"+s.peer] = append(peerToday[s.kind+"|"+s.peer], t)
		}
		out = append(out, s.volume(todayStart, now)...)
		if ind, ok := s.offHours(todayStart, now); ok {
			out = append(out, ind)
		}
		if ind, ok := s.newValues(dests, KindNewDest, "destination", todayStart, now, 3); ok {
			out = append(out, ind)
		}
		if ind, ok := s.newValues(apps, KindNewApps, "application", todayStart, now, 2); ok {
			out = append(out, ind)
		}
		if ind, ok := s.levelShift(todayStart, now); ok {
			out = append(out, ind)
		}
	}
	for _, s := range subjects {
		t, judged := subjectToday[s]
		if !judged || s.peer == "" {
			continue
		}
		peers := peerToday[s.kind+"|"+s.peer]
		if len(peers) < minPeers {
			continue
		}
		b := NewBaseline(peers)
		z := b.RobustZ(t, eventsFloor)
		if z < zIndicator || t < minEventsForSpike || t < 3*b.Median {
			continue
		}
		out = append(out, Indicator{
			SubjectKind: s.kind, SubjectID: s.id, SubjectLabel: s.label, Kind: KindPeerOutlier,
			Severity: severityForZ(z), Score: Round1(z), Day: now.Format(behaviourDayFmt),
			Title: fmt.Sprintf("%s far above their peers (%s)", s.label, s.peer),
			Summary: fmt.Sprintf("%.0f events in the last 24 hours; the median among %d peers in %s is %.0f.",
				t, len(peers), s.peer, b.Median),
			Contributors: []Contributor{
				{Name: "events in the last 24 hours", Value: t, Detail: "all channels"},
				{Name: "peer median", Value: Round1(b.Median), Detail: fmt.Sprintf("%d peers, spread (MAD) %.1f", len(peers), b.MAD)},
				{Name: "robust z against peers", Value: Round1(z), Detail: fmt.Sprintf("an indicator from %.0f", zIndicator)},
			},
		})
	}
	return out
}

func (s *subjectData) todayEvents(from, to time.Time) float64 {
	var n float64
	for h, c := range s.hourly {
		if !h.Before(from) && h.Before(to) {
			n += c
		}
	}
	return n
}

// baselineDays lists the subject's baseline days: from its first day to the
// day before "today" began, oldest first.
func (s *subjectData) baselineDays(todayStart time.Time) []time.Time {
	var out []time.Time
	for d := dayOf(s.first); d.Before(dayOf(todayStart)); d = d.AddDate(0, 0, 1) {
		out = append(out, d)
	}
	return out
}

// seasonalDaily is the baseline for a daily value: the same weekday when
// there are at least three of them, else every baseline day.
func seasonalDaily(days []time.Time, value func(time.Time) float64, weekday time.Weekday) (Baseline, string) {
	var same, all []float64
	for _, d := range days {
		v := value(d)
		all = append(all, v)
		if d.Weekday() == weekday {
			same = append(same, v)
		}
	}
	if len(same) >= MinSlot {
		return NewBaseline(same), "same weekday"
	}
	return NewBaseline(all), "all days"
}

func (s *subjectData) channelsToday(from, to time.Time) (map[string]float64, map[string]float64) {
	ev, by := map[string]float64{}, map[string]float64{}
	// The last 24 hours, hour by hour; the baseline is whole calendar days,
	// which are also 24 hours long.
	for h, chans := range s.hourlyCh {
		if h.Before(from.Truncate(time.Hour)) || !h.Before(to) {
			continue
		}
		for c, v := range chans {
			ev[c] += v[0]
			by[c] += v[1]
		}
	}
	return ev, by
}

func (s *subjectData) volume(todayStart, now time.Time) []Indicator {
	days := s.baselineDays(todayStart)
	ev, by := s.channelsToday(todayStart, now)
	chans := make([]string, 0, len(ev))
	for c := range ev {
		chans = append(chans, c)
	}
	sort.Strings(chans)
	var out []Indicator
	for _, c := range chans {
		evB, lvl := seasonalDaily(days, func(d time.Time) float64 { return s.events[d][c] }, now.Weekday())
		byB, _ := seasonalDaily(days, func(d time.Time) float64 { return s.bytes[d][c] }, now.Weekday())
		zEv := evB.RobustZ(ev[c], eventsFloor)
		zBy := byB.RobustZ(by[c], bytesFloor)
		z := math.Max(zEv, zBy)
		if z < zIndicator || ev[c] < minEventsForSpike {
			continue
		}
		if ev[c] < 2*evB.Median && by[c] < 2*byB.Median {
			continue
		}
		out = append(out, Indicator{
			SubjectKind: s.kind, SubjectID: s.id, SubjectLabel: s.label, Kind: KindVolume,
			Severity: severityForZ(z), Score: Round1(z), Day: now.Format(behaviourDayFmt),
			Title: fmt.Sprintf("Unusual volume on %s for %s", c, s.label),
			Summary: fmt.Sprintf("%.0f events (%s) on %s in the last 24 hours; the usual day (%s) is %.0f events (%s).",
				ev[c], humanBytes(by[c]), c, lvl, evB.Median, humanBytes(byB.Median)),
			Contributors: []Contributor{
				{Name: "events in the last 24 hours", Value: Round1(ev[c]), Detail: "channel " + c},
				{Name: "baseline median events", Value: Round1(evB.Median), Detail: fmt.Sprintf("%s, %d days, MAD %.1f", lvl, evB.N, evB.MAD)},
				{Name: "robust z (events)", Value: Round1(zEv), Detail: "spread floored at 5 events"},
				{Name: "bytes in the last 24 hours", Value: by[c], Detail: humanBytes(by[c])},
				{Name: "baseline median bytes", Value: byB.Median, Detail: humanBytes(byB.Median)},
				{Name: "robust z (bytes)", Value: Round1(zBy), Detail: "spread floored at 1 MB"},
			},
		})
	}
	return out
}

func (s *subjectData) offHours(todayStart, now time.Time) (Indicator, bool) {
	days := s.baselineDays(todayStart)
	obs := map[SeasonalKey][]float64{}
	var total float64
	hourTotal := map[int]float64{}
	for _, d := range days {
		for h := 0; h < 24; h++ {
			at := d.Add(time.Duration(h) * time.Hour)
			v := s.hourly[at]
			k := SeasonalKey{Weekday: int(d.Weekday()), Hour: h}
			obs[k] = append(obs[k], v)
			total += v
			hourTotal[h] += v
		}
	}
	if total == 0 {
		return Indicator{}, false
	}
	seasonal := NewSeasonal(obs)
	var hours []string
	var contributors []Contributor
	var worst float64
	var sum float64
	for at := todayStart.Truncate(time.Hour); at.Before(now); at = at.Add(time.Hour) {
		v := s.hourly[at]
		if v < eventsFloor {
			continue
		}
		share := hourTotal[at.Hour()] / total
		b, lvl := seasonal.For(SeasonalKey{Weekday: int(at.Weekday()), Hour: at.Hour()})
		z := b.RobustZ(v, 3)
		// An unusual hour is one this subject rarely works in (under 2% of
		// their activity) that saw real activity today.
		if share >= 0.02 || z < zIndicator {
			continue
		}
		hours = append(hours, at.Format("Mon 15:00"))
		sum += v
		if z > worst {
			worst = z
		}
		contributors = append(contributors, Contributor{
			Name: at.Format("Mon 15:00") + " UTC", Value: v,
			Detail: fmt.Sprintf("usual %s median %.0f; %.1f%% of their activity falls in this hour; z %.1f", lvl, b.Median, share*100, z),
		})
	}
	if len(hours) == 0 {
		return Indicator{}, false
	}
	return Indicator{
		SubjectKind: s.kind, SubjectID: s.id, SubjectLabel: s.label, Kind: KindOffHours,
		Severity: severityForZ(worst), Score: Round1(worst), Day: now.Format(behaviourDayFmt),
		Title:        fmt.Sprintf("Activity at unusual hours for %s", s.label),
		Summary:      fmt.Sprintf("%.0f events in %d hour(s) this subject rarely works in: %s (UTC).", sum, len(hours), strings.Join(hours, ", ")),
		Contributors: contributors,
	}, true
}

// firstUses indexes first-use rows by subject: "user|<actor>" and
// "device|<id>" -> value -> first use.
func firstUses(rows []store.FirstUse) map[string]map[string]time.Time {
	out := map[string]map[string]time.Time{}
	put := func(k, v string, t time.Time) {
		if out[k] == nil {
			out[k] = map[string]time.Time{}
		}
		if cur, ok := out[k][v]; !ok || t.Before(cur) {
			out[k][v] = t
		}
	}
	for _, r := range rows {
		put(SubjectDevice+"|"+r.DeviceID.String(), r.Value, r.First)
		if a := strings.ToLower(strings.TrimSpace(r.Actor)); a != "" {
			put(SubjectUser+"|"+a, r.Value, r.First)
		}
	}
	return out
}

// newValues is the destinations and applications dimension: how many values
// were used for the first time in the last 24 hours, against how many were
// new on an ordinary day. The first week of the window is left out of the
// baseline, because everything is "new" on the window's first day.
func (s *subjectData) newValues(idx map[string]map[string]time.Time, kind, noun string, todayStart, now time.Time, minNew int) (Indicator, bool) {
	vals := idx[s.kind+"|"+s.id]
	if len(vals) == 0 {
		return Indicator{}, false
	}
	perDay := map[time.Time]float64{}
	var fresh []string
	for v, first := range vals {
		if !first.Before(todayStart) {
			fresh = append(fresh, v)
			continue
		}
		perDay[dayOf(first)]++
	}
	if len(fresh) < minNew {
		return Indicator{}, false
	}
	var series []float64
	for _, d := range s.baselineDays(todayStart) {
		if d.Before(dayOf(s.first).AddDate(0, 0, minHistoryDays)) {
			continue
		}
		series = append(series, perDay[d])
	}
	if len(series) < MinSlot {
		return Indicator{}, false
	}
	b := NewBaseline(series)
	z := b.RobustZ(float64(len(fresh)), 1)
	if z < zIndicator {
		return Indicator{}, false
	}
	sort.Strings(fresh)
	shown := fresh
	if len(shown) > 10 {
		shown = shown[:10]
	}
	return Indicator{
		SubjectKind: s.kind, SubjectID: s.id, SubjectLabel: s.label, Kind: kind,
		Severity: severityForZ(z), Score: Round1(z), Day: now.Format(behaviourDayFmt),
		Title: fmt.Sprintf("%d new %ss for %s", len(fresh), noun, s.label),
		Summary: fmt.Sprintf("%d %ss used for the first time in the last 24 hours; on a usual day %.0f are new. First ones: %s.",
			len(fresh), noun, b.Median, strings.Join(shown, ", ")),
		Contributors: []Contributor{
			{Name: "new " + noun + "s in the last 24 hours", Value: float64(len(fresh))},
			{Name: "usual new per day", Value: Round1(b.Median), Detail: fmt.Sprintf("%d days, MAD %.1f", b.N, b.MAD)},
			{Name: "robust z", Value: Round1(z), Detail: "spread floored at 1"},
		},
	}, true
}

func (s *subjectData) levelShift(todayStart, now time.Time) (Indicator, bool) {
	days := s.baselineDays(todayStart)
	days = append(days, dayOf(todayStart))
	if len(days) < 2*minHistoryDays {
		return Indicator{}, false
	}
	series := make([]float64, len(days))
	for i, d := range days {
		for _, n := range s.events[d] {
			series[i] += n
		}
	}
	cp, ok := DetectChangePoint(series, 5, 5, eventsFloor)
	if !ok || cp.After <= cp.Before || cp.After < 2*cp.Before || cp.After < minEventsForSpike {
		return Indicator{}, false
	}
	// Only a shift in the last two weeks is news; an older one is the
	// subject's normal by now.
	if len(series)-cp.Index > 14 {
		return Indicator{}, false
	}
	since := days[cp.Index]
	return Indicator{
		SubjectKind: s.kind, SubjectID: s.id, SubjectLabel: s.label, Kind: KindLevelShift,
		Severity: severityForZ(cp.Score), Score: Round1(cp.Score), Day: now.Format(behaviourDayFmt),
		Title: fmt.Sprintf("Sustained rise in activity for %s since %s", s.label, since.Format("2 Jan")),
		Summary: fmt.Sprintf("Daily events moved from a median of %.0f to %.0f from %s and stayed there.",
			cp.Before, cp.After, since.Format("2 Jan 2006")),
		Contributors: []Contributor{
			{Name: "median before", Value: Round1(cp.Before), Detail: fmt.Sprintf("%d days", cp.Index)},
			{Name: "median after", Value: Round1(cp.After), Detail: fmt.Sprintf("%d days", len(series)-cp.Index)},
			{Name: "shift in robust standard deviations", Value: Round1(cp.Score), Detail: "pooled spread, an indicator from 5"},
		},
	}, true
}

func humanBytes(b float64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", b/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", b/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", b/(1<<10))
	}
	return fmt.Sprintf("%.0f B", b)
}
