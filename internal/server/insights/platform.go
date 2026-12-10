package insights

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Finding is one result an analytics pass keeps (insight_findings): a
// behaviour indicator, a platform anomaly or a fleet recommendation.
type Finding struct {
	Area         string        `json:"area"`
	Kind         string        `json:"kind"`
	SubjectKind  string        `json:"subject_kind"`
	SubjectID    string        `json:"subject_id"`
	SubjectLabel string        `json:"subject_label"`
	Severity     string        `json:"severity"`
	Score        float64       `json:"score"`
	Title        string        `json:"title"`
	Summary      string        `json:"summary"`
	Contributors []Contributor `json:"contributors"`
	// Key identifies the finding across passes: the same key on the next
	// pass is the same finding, kept with the status a person gave it.
	Key string `json:"-"`
	// Draft, when set, is what "create a draft" files (optimisation only).
	Draft *Draft `json:"draft,omitempty"`
}

// Draft is a one-click draft a recommendation offers: a remediation
// proposal at the given risk level, never an action.
type Draft struct {
	Action     string         `json:"action"`
	RiskLevel  string         `json:"risk_level"`
	Title      string         `json:"title"`
	TargetKind string         `json:"target_kind"`
	TargetID   string         `json:"target_id"`
	Params     map[string]any `json:"params,omitempty"`
	Recovery   string         `json:"recovery,omitempty"`
}

// Areas.
const (
	AreaBehaviour    = "behaviour"
	AreaPlatform     = "platform"
	AreaOptimization = "optimization"
)

// FromIndicator turns a behaviour indicator into a stored finding. The key
// carries the day: tomorrow's spike is a new indicator, today's re-run is
// the same one.
func FromIndicator(in Indicator) Finding {
	return Finding{
		Area: AreaBehaviour, Kind: in.Kind, SubjectKind: in.SubjectKind, SubjectID: in.SubjectID,
		SubjectLabel: in.SubjectLabel, Severity: in.Severity, Score: in.Score, Title: in.Title,
		Summary: in.Summary, Contributors: in.Contributors,
		Key: in.Kind + "|" + in.SubjectKind + "|" + in.SubjectID + "|" + in.Day,
	}
}

// Platform anomaly detection (PRD Part H, P3 item 5): the platform watching
// itself. Each series is daily counts in 24-hour buckets ending now (bucket
// 0 is the last 24 hours), compared with the fourteen before it.
const (
	// PlatformDays is the history read: today plus fourteen.
	PlatformDays = 15
	// checkinMinBaseline: a site with fewer than this many devices on a
	// usual day is too small for a drop to mean anything.
	checkinMinBaseline = 3
)

// Platform anomaly kinds.
const (
	KindCheckinDrop    = "checkin_drop"
	KindRefusedSpike   = "refused_events_spike"
	KindInstallFailure = "install_failure_spike"
)

// bucketed folds daily counts into key -> bucket (0 = last 24 hours).
// DailyCount.Day is the bucket's start; the bucket is how many whole days
// before now it began.
func bucketed(rows []store.DailyCount, now time.Time) (map[string]map[int]store.DailyCount, map[string]int) {
	out := map[string]map[int]store.DailyCount{}
	oldest := map[string]int{}
	for _, r := range rows {
		b := int(math.Floor(now.Sub(r.Day).Hours() / 24))
		if b < 0 || b >= PlatformDays {
			continue
		}
		if out[r.Key] == nil {
			out[r.Key] = map[int]store.DailyCount{}
		}
		c := out[r.Key][b]
		c.Count += r.Count
		c.Total += r.Total
		out[r.Key][b] = c
		if b > oldest[r.Key] {
			oldest[r.Key] = b
		}
	}
	return out, oldest
}

// history is buckets 1..oldest of one key, zeros filled: a day with no
// check-ins at a site that existed is an observation of zero.
func history(m map[int]store.DailyCount, oldest int, total bool) []float64 {
	var xs []float64
	for b := 1; b <= oldest; b++ {
		if total {
			xs = append(xs, float64(m[b].Total))
		} else {
			xs = append(xs, float64(m[b].Count))
		}
	}
	return xs
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// PlatformInput is the series the platform anomalies read.
type PlatformInput struct {
	Checkins        []store.DailyCount // key = site
	Refused         []store.DailyCount // key = "all"
	InstallFailures []store.DailyCount // key = package id; Count failed, Total finished
	Now             time.Time
}

// DetectPlatformAnomalies finds sudden drops and spikes.
func DetectPlatformAnomalies(in PlatformInput) []Finding {
	now := in.Now.UTC()
	day := now.Format(behaviourDayFmt)
	var out []Finding

	sites, oldest := bucketed(in.Checkins, now)
	for _, site := range sortedKeys(sites) {
		m := sites[site]
		if oldest[site] < 7 {
			continue // a site younger than a week has no usual yet
		}
		b := NewBaseline(history(m, oldest[site], false))
		today := float64(m[0].Count)
		if b.Median < checkinMinBaseline {
			continue
		}
		z := b.RobustZ(today, 1)
		drop := 1 - today/b.Median
		if z > -3.5 || drop < 0.3 {
			continue
		}
		sev := "medium"
		if today == 0 || drop >= 0.7 {
			sev = "high"
		}
		out = append(out, Finding{
			Area: AreaPlatform, Kind: KindCheckinDrop, SubjectKind: "site", SubjectID: site, SubjectLabel: site,
			Severity: sev, Score: Round1(-z),
			Title: fmt.Sprintf("Check-ins at %s dropped %.0f%%", site, drop*100),
			Summary: fmt.Sprintf("%.0f devices at %s checked in during the last 24 hours; on a usual day %.0f do. "+
				"A network outage, a proxy or certificate change, or a broken agent update at that site would look like this.",
				today, site, b.Median),
			Contributors: []Contributor{
				{Name: "devices checking in, last 24 hours", Value: today},
				{Name: "usual day (median)", Value: Round1(b.Median), Detail: fmt.Sprintf("%d days, MAD %.1f", b.N, b.MAD)},
				{Name: "robust z", Value: Round1(z), Detail: "an alert at -3.5 or below with a drop of 30% or more"},
			},
			Key: KindCheckinDrop + "|" + site + "|" + day,
		})
	}

	refused, roldest := bucketed(in.Refused, now)
	for _, k := range sortedKeys(refused) {
		m := refused[k]
		hist := history(m, max(roldest[k], 7), false)
		b := NewBaseline(hist)
		today := float64(m[0].Count)
		z := b.RobustZ(today, 3)
		if z < 4 || today < 20 || today < 3*b.Median {
			continue
		}
		out = append(out, Finding{
			Area: AreaPlatform, Kind: KindRefusedSpike, SubjectKind: "workspace", SubjectID: k, SubjectLabel: "event pipeline",
			Severity: severityForZ(z), Score: Round1(z),
			Title: fmt.Sprintf("%.0f events refused in the last 24 hours", today),
			Summary: fmt.Sprintf("The control plane refused %.0f events in the last 24 hours against a usual %.0f a day. "+
				"Refused events are in Dead letters with their reason; a new agent version, a policy the server cannot read, "+
				"or a clock problem on devices are the usual causes.", today, b.Median),
			Contributors: []Contributor{
				{Name: "refused, last 24 hours", Value: today},
				{Name: "usual day (median)", Value: Round1(b.Median), Detail: fmt.Sprintf("%d days, MAD %.1f", b.N, b.MAD)},
				{Name: "robust z", Value: Round1(z), Detail: "an alert from 4, with at least 20 refused and three times the usual"},
			},
			Key: KindRefusedSpike + "|" + k + "|" + day,
		})
	}

	pkgs, poldest := bucketed(in.InstallFailures, now)
	for _, pkg := range sortedKeys(pkgs) {
		m := pkgs[pkg]
		today := m[0]
		if today.Count < 5 || today.Total == 0 {
			continue
		}
		rate := float64(today.Count) / float64(today.Total)
		var hf, ht float64
		for b := 1; b <= poldest[pkg]; b++ {
			hf += float64(m[b].Count)
			ht += float64(m[b].Total)
		}
		base := 0.0
		if ht > 0 {
			base = hf / ht
		}
		b := NewBaseline(history(m, max(poldest[pkg], 7), false))
		z := b.RobustZ(float64(today.Count), 2)
		if rate < 0.3 || rate < base+0.2 || z < 4 {
			continue
		}
		out = append(out, Finding{
			Area: AreaPlatform, Kind: KindInstallFailure, SubjectKind: "package", SubjectID: pkg, SubjectLabel: pkg,
			Severity: severityForZ(z), Score: Round1(z),
			Title: fmt.Sprintf("Installs of %s failing: %d of %d in the last 24 hours", pkg, today.Count, today.Total),
			Summary: fmt.Sprintf("%.0f%% of finished installs of %s failed in the last 24 hours, against %.0f%% before. "+
				"Consider pausing its deployment while the failures are looked at.", rate*100, pkg, base*100),
			Contributors: []Contributor{
				{Name: "failed, last 24 hours", Value: float64(today.Count), Detail: fmt.Sprintf("of %d finished", today.Total)},
				{Name: "failure rate, last 24 hours", Value: Round2(rate)},
				{Name: "failure rate, previous 14 days", Value: Round2(base), Detail: fmt.Sprintf("%.0f of %.0f", hf, ht)},
				{Name: "robust z (failures per day)", Value: Round1(z)},
			},
			Key: KindInstallFailure + "|" + pkg + "|" + day,
		})
	}
	return out
}
