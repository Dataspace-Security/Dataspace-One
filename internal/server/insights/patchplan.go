package insights

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Intelligent patch prioritisation (PRD Part H, P3 item 1): the documented
// priority score (patch/priority.go) plus the exposure context of the
// devices actually missing each patch (patch.ContextualPriority), with every
// contributor spelled out, and a "fix these first" plan for the week.

// PlanSize is how many patches the weekly plan names. A plan of forty is a
// backlog, not a plan.
const PlanSize = 10

// PublicAddress reports whether an address is routable on the internet.
func PublicAddress(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	return !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast())
}

// InternetFacing reports whether a device faces the internet and why: the
// administrator's flag, or a public address cloud discovery reports for it.
func InternetFacing(d store.InsightDevice) (bool, string) {
	if d.InternetFacingFlag {
		return true, "marked internet-facing"
	}
	for _, a := range d.CloudAddresses {
		if PublicAddress(a) {
			return true, "public address " + a + " in cloud discovery"
		}
	}
	return false, ""
}

// PriorityRow is one patch with its contextual priority.
type PriorityRow struct {
	PackageID string   `json:"package_id"`
	Title     string   `json:"title"`
	Vendor    string   `json:"vendor"`
	Severity  string   `json:"severity"`
	KEV       bool     `json:"kev"`
	KEVDue    string   `json:"kev_due,omitempty"`
	Deadline  string   `json:"deadline,omitempty"`
	CVEs      []string `json:"cves"`
	Missing   int      `json:"missing"`
	// Base is the documented score; Score adds the exposure context.
	Base         int                   `json:"base"`
	Score        int                   `json:"score"`
	BaseFactors  patch.PriorityFactors `json:"base_factors"`
	Context      patch.ContextFactors  `json:"context"`
	Exposure     patch.ExposureContext `json:"exposure"`
	Contributors []Contributor         `json:"contributors"`
	// InternetFacingHosts and SensitiveHosts name (some of) the devices
	// behind those parts.
	InternetFacingHosts []string `json:"internet_facing_hosts"`
	SensitiveHosts      []string `json:"sensitive_hosts"`
	Deployment          string   `json:"deployment,omitempty"`
}

// PlanItem is one line of the weekly plan.
type PlanItem struct {
	Rank     int         `json:"rank"`
	Row      PriorityRow `json:"row"`
	Approach string      `json:"approach"`
	Why      []string    `json:"why"`
}

// WeeklyPlan is "fix these first".
type WeeklyPlan struct {
	Week        string     `json:"week"` // ISO week, 2026-W50
	GeneratedAt time.Time  `json:"generated_at"`
	Items       []PlanItem `json:"items"`
	// Outstanding is how many patches are missing somewhere in all.
	Outstanding int `json:"outstanding"`
}

// PriorityInput is what prioritisation reads.
type PriorityInput struct {
	Patch    patch.PatchState
	Devices  []store.InsightDevice
	EPSS     map[string]float64 // CVE -> 30-day EPSS change
	Outcomes map[string]store.InstallOutcome
	Now      time.Time
}

// Prioritise scores every patch that some device misses, highest first.
func Prioritise(in PriorityInput) []PriorityRow {
	byID := map[string]store.InsightDevice{}
	for _, d := range in.Devices {
		byID[d.ID.String()] = d
	}
	missingOn := map[string][]patch.DeviceState{}
	for _, d := range in.Patch.Devices {
		for _, p := range d.Missing {
			missingOn[p] = append(missingOn[p], d)
		}
	}
	var out []PriorityRow
	for _, u := range in.Patch.Updates {
		if u.Missing <= 0 {
			continue
		}
		row := PriorityRow{PackageID: u.PackageID, Title: u.Title, Vendor: u.Vendor, Severity: u.Severity,
			KEV: len(u.KEV) > 0, KEVDue: u.KEVDue, Deadline: u.Deadline, CVEs: u.CVEs, Missing: u.Missing,
			Base: u.Priority, BaseFactors: u.PriorityFactors,
			InternetFacingHosts: []string{}, SensitiveHosts: []string{}}
		if row.CVEs == nil {
			row.CVEs = []string{}
		}
		if u.Deployment != nil {
			row.Deployment = u.Deployment.State
		}
		ctx := patch.ExposureContext{Missing: u.Missing}
		for _, ds := range missingOn[u.PackageID] {
			d, ok := byID[ds.EndpointID]
			if !ok {
				continue
			}
			if on, _ := InternetFacing(d); on {
				ctx.InternetFacing++
				row.InternetFacingHosts = append(row.InternetFacingHosts, d.Hostname)
			}
			if d.Sensitive > 0 {
				ctx.Sensitive++
				row.SensitiveHosts = append(row.SensitiveHosts, d.Hostname)
			}
		}
		var best *float64
		for _, c := range u.CVEs {
			if d, ok := in.EPSS[c]; ok && (best == nil || d > *best) {
				v := d
				best = &v
			}
		}
		ctx.EPSSDelta30d = best
		if o, ok := in.Outcomes[strings.ToLower(u.Vendor)]; ok {
			ctx.Installs, ctx.Failures = o.Installs, o.Failures
		}
		row.Exposure = ctx
		row.Score, row.Context = patch.ContextualPriority(u.Priority, ctx)
		sort.Strings(row.InternetFacingHosts)
		sort.Strings(row.SensitiveHosts)
		row.InternetFacingHosts = firstN(row.InternetFacingHosts, 10)
		row.SensitiveHosts = firstN(row.SensitiveHosts, 10)
		row.Contributors = explainPriority(row)
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		if out[i].Missing != out[j].Missing {
			return out[i].Missing > out[j].Missing
		}
		return out[i].PackageID < out[j].PackageID
	})
	return out
}

func firstN(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

// explainPriority lists every part that contributed, largest first.
func explainPriority(r PriorityRow) []Contributor {
	f, c, e := r.BaseFactors, r.Context, r.Exposure
	var out []Contributor
	add := func(name string, v float64, detail string) {
		if v != 0 {
			out = append(out, Contributor{Name: name, Value: v, Detail: detail})
		}
	}
	add("known exploited (CISA KEV)", f.KEV, "a CVE it fixes is in the KEV catalogue")
	cvss := "highest CVSS of its CVEs"
	if f.CVSSFromSeverity {
		cvss = "no CVSS imported; vendor severity " + r.Severity + " stands in"
	}
	add("CVSS", f.CVSS, cvss)
	add("EPSS", f.EPSS, "probability of exploitation in the next 30 days")
	add("asset criticality", f.Criticality, "most critical device missing it: "+f.Asset)
	add("exposure breadth", f.Breadth, fmt.Sprintf("%d device(s) miss it", r.Missing))
	add("internet-facing devices", c.InternetFacing, fmt.Sprintf("%d of %d missing devices face the internet", e.InternetFacing, e.Missing))
	add("sensitive data on the devices", c.Sensitive, fmt.Sprintf("%d of %d missing devices hold restricted data at rest", e.Sensitive, e.Missing))
	if e.EPSSDelta30d != nil {
		add("exploit maturity trend", c.Trend, fmt.Sprintf("EPSS changed by %+.3f over 30 days", *e.EPSSDelta30d))
	}
	if c.DeployRisk != 0 {
		add("deployment risk", -c.DeployRisk, fmt.Sprintf("%d of %d installs from %s failed in this fleet (180 days)", e.Failures, e.Installs, r.Vendor))
	}
	sort.SliceStable(out, func(i, j int) bool { return abs(out[i].Value) > abs(out[j].Value) })
	return out
}

func abs(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

// kevUrgent is a KEV row whose CISA due date is within two weeks (or past).
func kevUrgent(r PriorityRow, now time.Time) bool {
	if !r.KEV || r.KEVDue == "" {
		return false
	}
	due, err := time.Parse("2006-01-02", r.KEVDue)
	return err == nil && due.Before(now.AddDate(0, 0, 14))
}

// Plan is the weekly "fix these first": known-exploited patches due within
// two weeks come first (a due date is a deadline, not a weight), then the
// highest contextual scores, PlanSize in all.
func Plan(rows []PriorityRow, now time.Time) WeeklyPlan {
	y, w := now.ISOWeek()
	plan := WeeklyPlan{Week: fmt.Sprintf("%d-W%02d", y, w), GeneratedAt: now.UTC(), Outstanding: len(rows), Items: []PlanItem{}}
	ordered := append([]PriorityRow(nil), rows...)
	sort.SliceStable(ordered, func(i, j int) bool {
		ui, uj := kevUrgent(ordered[i], now), kevUrgent(ordered[j], now)
		if ui != uj {
			return ui
		}
		if ui && ordered[i].KEVDue != ordered[j].KEVDue {
			return ordered[i].KEVDue < ordered[j].KEVDue
		}
		return false // keep the score order
	})
	for i, r := range ordered {
		if i >= PlanSize {
			break
		}
		item := PlanItem{Rank: i + 1, Row: r}
		switch {
		case r.KEV && r.Exposure.InternetFacing > 0:
			item.Approach = "Emergency: the internet-facing devices first, then the rest through the rings."
		case patch.HighDeploymentRisk(r.Context):
			item.Approach = fmt.Sprintf("Start with the pilot ring: %.0f%% of recent installs from %s failed here.", r.Context.FailureRate*100, r.Vendor)
		case kevUrgent(r, now):
			item.Approach = "Known exploited with a CISA due date of " + r.KEVDue + ": the standard rings, at fast speed."
		default:
			item.Approach = "The standard rings."
		}
		for j, c := range r.Contributors {
			if j >= 3 || c.Value <= 0 {
				break
			}
			item.Why = append(item.Why, fmt.Sprintf("%s (+%.1f): %s", c.Name, c.Value, c.Detail))
		}
		plan.Items = append(plan.Items, item)
	}
	return plan
}
