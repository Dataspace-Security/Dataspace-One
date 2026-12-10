package compliance

import (
	"sort"
	"strings"
)

// Control -> report links (PRD Part H, P3 item 7).
//
// A probe says whether a control held; the reports (internal/server/reports)
// show the live figures behind it -- which devices stopped reporting, which
// incidents breached their SLA. Each control's links are the union of its
// probes' links, so an auditor reading a pack can open the same evidence in
// the console, run for the pack's period.
//
// The report ids are the reports catalogue's; this package cannot import it
// (reports imports compliance), so the titles are repeated here and a test in
// internal/server/reports holds the two in step.

// EvidenceLink is one place a control's evidence can be read. Report is a
// built-in report id (run it from Reports); Path is a console page for
// evidence that is not a report (the audit log, data at rest).
type EvidenceLink struct {
	Report string `json:"report,omitempty"`
	Path   string `json:"path,omitempty"`
	Title  string `json:"title"`
}

var (
	linkAgentHealth   = EvidenceLink{Report: "agent_health", Title: "Agent health"}
	linkInventory     = EvidenceLink{Report: "inventory", Title: "Device inventory"}
	linkPatch         = EvidenceLink{Report: "patch_compliance", Title: "Patch compliance"}
	linkMissing       = EvidenceLink{Report: "missing_updates", Title: "Missing updates"}
	linkVulns         = EvidenceLink{Report: "vulnerability_exposure", Title: "Vulnerability exposure"}
	linkViolations    = EvidenceLink{Report: "dlp_violations", Title: "DLP violations"}
	linkPosture       = EvidenceLink{Report: "posture", Title: "Security posture"}
	linkOpenIncidents = EvidenceLink{Report: "open_incidents", Title: "Open incidents"}
	linkSLA           = EvidenceLink{Report: "sla_breaches", Title: "SLA breaches"}
	linkRemediation   = EvidenceLink{Report: "remediation_performance", Title: "Remediation performance"}
	linkApprovals     = EvidenceLink{Report: "approval_backlog", Title: "Approval backlog"}
	linkAudit         = EvidenceLink{Path: "/audit", Title: "Audit log"}
	linkDataAtRest    = EvidenceLink{Path: "/inventory", Title: "Data at rest"}
	linkMembers       = EvidenceLink{Path: "/members", Title: "Members"}
	linkRetention     = EvidenceLink{Path: "/settings/retention", Title: "Retention"}
)

// probeLinks is each probe's evidence links, most direct first.
var probeLinks = map[string][]EvidenceLink{
	"fleet_reporting":           {linkAgentHealth, linkInventory, linkPatch, linkMissing, linkVulns},
	"fleet_delivery":            {linkAgentHealth, linkInventory},
	"agent_versions_current":    {linkAgentHealth},
	"clock_sanity":              {linkAgentHealth},
	"transport_verified":        {linkAgentHealth},
	"detection_content_current": {linkAgentHealth},
	"incident_response_active":  {linkOpenIncidents, linkSLA, linkRemediation},
	"policies_enforcing":        {linkViolations, linkPosture},
	"channel_coverage":          {linkViolations, linkPosture},
	"enforcement_active":        {linkPosture},
	"removable_media_policy":    {linkViolations},
	"card_data_at_rest":         {linkDataAtRest},
	"admin_population_bounded":  {linkMembers, linkApprovals},
	"evidence_access_gated":     {linkAudit},
	"audit_chain_intact":        {linkAudit},
	"siem_forwarding":           {linkAudit},
	"retention_bounded":         {linkRetention},
	"secrets_sealed":            {linkAudit},
	"deployment_key_intact":     {linkAudit},
	"secrets_openable":          {linkAudit},
	"enforcement_capable":       {linkPosture, linkAgentHealth},
	"data_inventory_current":    {linkDataAtRest, linkInventory},
	"discovery_running":         {linkDataAtRest, linkAgentHealth},
	"exact_matching_configured": {linkDataAtRest},
}

// ProbeLinks returns a probe's evidence links (nil for none).
func ProbeLinks(probe string) []EvidenceLink { return probeLinks[probe] }

// AllEvidenceLinks is every link any probe names, for the test that holds
// them to the reports catalogue.
func AllEvidenceLinks() []EvidenceLink {
	seen := map[EvidenceLink]bool{}
	var out []EvidenceLink
	for _, ls := range probeLinks {
		for _, l := range ls {
			if !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Title < out[j].Title })
	return out
}

// ControlLinks is a control's evidence links: its probes' links, each once,
// in probe order.
func ControlLinks(c Control) []EvidenceLink {
	seen := map[EvidenceLink]bool{}
	out := []EvidenceLink{}
	for _, p := range c.Probes {
		for _, l := range probeLinks[p] {
			if !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	return out
}

// ControlLinksByRef is ControlLinks for every control of a framework, keyed
// by ref; nil for an unknown framework.
func ControlLinksByRef(frameworkID string) map[string][]EvidenceLink {
	for _, fw := range catalogue {
		if fw.ID != frameworkID {
			continue
		}
		out := map[string][]EvidenceLink{}
		for _, c := range fw.Controls {
			out[c.Ref] = ControlLinks(c)
		}
		return out
	}
	return nil
}

// linkLine names a control's evidence links for a pack: reports by title
// under Reports, pages by their console path.
func linkLine(ls []EvidenceLink) string {
	parts := make([]string, 0, len(ls))
	for _, l := range ls {
		if l.Report != "" {
			parts = append(parts, l.Title+" (Reports)")
		} else {
			parts = append(parts, l.Title+" ("+l.Path+")")
		}
	}
	return strings.Join(parts, ", ")
}
