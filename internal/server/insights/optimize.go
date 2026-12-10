package insights

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Fleet optimisation (PRD Part H, P3 item 6): recommendations an operator
// can act on, each with the figures behind it and, where there is one, a
// one-click draft -- a remediation proposal that goes through the approval
// engine like any other (Draft), never a change made here.
//
// The thresholds are the product's own budgets where it has them (an agent
// is held to under 15% of a core while scanning and 200 MB resident, PRD
// Part L) and plain round numbers where it does not; each is in the
// finding's explanation.
const (
	// slaQuietDays: a device with an overdue patch and no successful install
	// in this long is "never patched within SLA".
	slaQuietDays = 90
	// chronicDeferrals: a device that has put off a restart this many times.
	chronicDeferrals = 3
	// chronicShare: the share of a group's devices that must be chronic.
	chronicShare = 0.3
	// relayMinSite: a site this large with no relay pulls every byte over
	// its uplink, once per device.
	relayMinSite = 10
	// relayMaxLoad: devices per relay above which a relay is overloaded.
	relayMaxLoad = 250
	// agentCPUBudget and agentRSSBudget are the agent's budgets (Part L).
	agentCPUBudget = 15.0
	agentRSSBudget = 200 << 20
)

// Optimisation kinds.
const (
	KindSLANeverMet      = "sla_never_met"
	KindRebootDeferrals  = "chronic_reboot_deferrals"
	KindSiteNoRelay      = "site_without_relay"
	KindRelayOverloaded  = "relay_overloaded"
	KindAgentHighUsage   = "agent_high_resource_use"
	recommendationSubjGr = "group"
)

// OptimizeInput is what the recommendations read.
type OptimizeInput struct {
	Patch        patch.PatchState
	LastInstall  map[string]time.Time // patch endpoint id -> last good install
	Relays       []store.RelaySite
	Devices      []store.InsightDevice
	Now          time.Time
	HasPatchData bool
}

// Recommend builds the fleet optimisation recommendations.
func Recommend(in OptimizeInput) []Finding {
	now := in.Now.UTC()
	var out []Finding

	if in.HasPatchData {
		deadline := map[string]time.Time{}
		titles := map[string]string{}
		for _, u := range in.Patch.Updates {
			titles[u.PackageID] = u.Title
			if t, err := time.Parse("2006-01-02", u.Deadline); err == nil {
				deadline[u.PackageID] = t
			} else if t, err := time.Parse(time.RFC3339, u.Deadline); err == nil {
				deadline[u.PackageID] = t
			}
		}
		type groupAgg struct {
			overdue, chronic, total int
			hosts                   []string
			deferHosts              []string
		}
		groups := map[string]*groupAgg{}
		for _, d := range in.Patch.Devices {
			g := "(no group)"
			if len(d.Groups) > 0 {
				g = d.Groups[0]
			}
			a := groups[g]
			if a == nil {
				a = &groupAgg{}
				groups[g] = a
			}
			a.total++
			overdue := 0
			for _, p := range d.Missing {
				if t, ok := deadline[p]; ok && t.Before(now) {
					overdue++
				}
			}
			last, ok := in.LastInstall[d.EndpointID]
			if overdue > 0 && (!ok || now.Sub(last) > slaQuietDays*24*time.Hour) {
				a.overdue++
				a.hosts = append(a.hosts, d.Hostname)
			}
			if d.RebootDeferrals >= chronicDeferrals {
				a.chronic++
				a.deferHosts = append(a.deferHosts, d.Hostname)
			}
		}
		for _, g := range sortedKeys(groups) {
			a := groups[g]
			if a.overdue > 0 {
				sort.Strings(a.hosts)
				sev := "low"
				if a.overdue >= 10 || float64(a.overdue) >= 0.25*float64(a.total) {
					sev = "medium"
				}
				out = append(out, Finding{
					Area: AreaOptimization, Kind: KindSLANeverMet, SubjectKind: recommendationSubjGr, SubjectID: g, SubjectLabel: g,
					Severity: sev, Score: float64(a.overdue),
					Title: fmt.Sprintf("%d device(s) in %s are not being patched within SLA", a.overdue, g),
					Summary: fmt.Sprintf("These devices miss at least one approved patch past its deadline and have had no "+
						"successful install in %d days: %s. Check that they are online in a maintenance window, that the "+
						"agent can download, and that a deployment targets them.", slaQuietDays, listSome(a.hosts, 10)),
					Contributors: []Contributor{
						{Name: "devices with an overdue patch and no install in 90 days", Value: float64(a.overdue)},
						{Name: "devices in the group", Value: float64(a.total)},
					},
					Key: KindSLANeverMet + "|" + g,
				})
			}
			if a.chronic >= 3 && float64(a.chronic) >= chronicShare*float64(a.total) {
				sort.Strings(a.deferHosts)
				out = append(out, Finding{
					Area: AreaOptimization, Kind: KindRebootDeferrals, SubjectKind: recommendationSubjGr, SubjectID: g, SubjectLabel: g,
					Severity: "low", Score: float64(a.chronic),
					Title: fmt.Sprintf("%s keeps putting off restarts", g),
					Summary: fmt.Sprintf("%d of %d devices in %s have deferred a restart %d or more times, so installed "+
						"patches are not in effect: %s. A maintenance window for the group, or a deadline on restarts in "+
						"its reboot policy, would close this.", a.chronic, a.total, g, chronicDeferrals, listSome(a.deferHosts, 10)),
					Contributors: []Contributor{
						{Name: "devices with 3 or more deferrals", Value: float64(a.chronic)},
						{Name: "share of the group", Value: Round2(float64(a.chronic) / float64(a.total)), Detail: "a recommendation from 0.3"},
					},
					Key: KindRebootDeferrals + "|" + g,
					Draft: &Draft{Action: "patch.maintenance_window", RiskLevel: "R2", Title: "Set a maintenance window for " + g,
						TargetKind: recommendationSubjGr, TargetID: g,
						Recovery: "Remove or widen the window from Patches, Maintenance windows."},
				})
			}
		}
	}

	for _, s := range in.Relays {
		if s.Site == "" {
			continue
		}
		switch {
		case s.Relays == 0 && s.Devices >= relayMinSite:
			out = append(out, Finding{
				Area: AreaOptimization, Kind: KindSiteNoRelay, SubjectKind: "site", SubjectID: s.Site, SubjectLabel: s.Site,
				Severity: "low", Score: float64(s.Devices),
				Title:   fmt.Sprintf("%s has %d devices and no patch relay", s.Site, s.Devices),
				Summary: "Every device at this site downloads each package over the site's uplink. Choosing one always-on device there as a relay means each package crosses the uplink once.",
				Contributors: []Contributor{
					{Name: "devices at the site", Value: float64(s.Devices), Detail: fmt.Sprintf("a recommendation from %d", relayMinSite)},
					{Name: "relays at the site", Value: 0},
				},
				Key: KindSiteNoRelay + "|" + s.Site,
				Draft: &Draft{Action: "patch.relay_assign", RiskLevel: "R3", Title: "Choose a patch relay at " + s.Site,
					TargetKind: "site", TargetID: s.Site,
					Recovery: "Remove the relay from Patches, Distribution; devices fall back to the site mirror and the server."},
			})
		case s.Relays > 0 && float64(s.Devices)/float64(s.Relays) > relayMaxLoad:
			out = append(out, Finding{
				Area: AreaOptimization, Kind: KindRelayOverloaded, SubjectKind: "site", SubjectID: s.Site, SubjectLabel: s.Site,
				Severity: "low", Score: Round1(float64(s.Devices) / float64(s.Relays)),
				Title: fmt.Sprintf("Relays at %s serve %.0f devices each", s.Site, float64(s.Devices)/float64(s.Relays)),
				Summary: fmt.Sprintf("%d devices share %d relay(s). Above %d devices a relay becomes the bottleneck on "+
					"patch day; another relay at the site spreads the load.", s.Devices, s.Relays, relayMaxLoad),
				Contributors: []Contributor{
					{Name: "devices", Value: float64(s.Devices)},
					{Name: "relays", Value: float64(s.Relays)},
					{Name: "devices per relay", Value: Round1(float64(s.Devices) / float64(s.Relays)), Detail: fmt.Sprintf("a recommendation above %d", relayMaxLoad)},
				},
				Key: KindRelayOverloaded + "|" + s.Site,
				Draft: &Draft{Action: "patch.relay_assign", RiskLevel: "R3", Title: "Add a patch relay at " + s.Site,
					TargetKind: "site", TargetID: s.Site,
					Recovery: "Remove the relay from Patches, Distribution."},
			})
		}
	}

	for _, d := range in.Devices {
		if d.LastSeen == nil || now.Sub(*d.LastSeen) > 24*time.Hour {
			continue // a stale health figure says nothing about today
		}
		var why []string
		if d.CPUPercent > agentCPUBudget {
			why = append(why, fmt.Sprintf("CPU %.1f%% of a core (budget %.0f%%)", d.CPUPercent, agentCPUBudget))
		}
		if d.RSSBytes > agentRSSBudget {
			why = append(why, fmt.Sprintf("memory %s (budget 200 MB)", humanBytes(float64(d.RSSBytes))))
		}
		if len(why) == 0 {
			continue
		}
		out = append(out, Finding{
			Area: AreaOptimization, Kind: KindAgentHighUsage, SubjectKind: "device", SubjectID: d.ID.String(), SubjectLabel: d.Hostname,
			Severity: "low", Score: Round1(d.CPUPercent),
			Title:   fmt.Sprintf("The agent on %s is over its resource budget", d.Hostname),
			Summary: "Last reported " + strings.Join(why, "; ") + ". A long discovery scan, a very large policy, or an outdated agent are the usual causes; the device's page shows its scan and agent version (" + d.AgentVersion + ").",
			Contributors: []Contributor{
				{Name: "CPU percent of a core", Value: Round1(d.CPUPercent), Detail: "budget 15"},
				{Name: "resident memory (bytes)", Value: float64(d.RSSBytes), Detail: "budget 200 MB"},
			},
			Key: KindAgentHighUsage + "|" + d.ID.String(),
		})
	}
	return out
}

func listSome(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" and %d more", len(xs)-n)
}
