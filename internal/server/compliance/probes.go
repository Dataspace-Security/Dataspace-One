package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Thresholds the probes measure against.
//
// Named and gathered here rather than buried in each probe, because a customer
// will eventually argue with one of them and the argument should be about a
// number somebody can point at.
const (
	// FleetReportingWindow is how recently a device must have checked in to
	// count as covered. Longer than a working day plus a weekend, so a laptop
	// left in a drawer on Friday is not a Monday-morning gap.
	FleetReportingWindow = 3 * 24 * time.Hour
	// FleetReportingTarget is the share of devices that must be reporting.
	// Not 100%: a fleet of any size always has a machine being rebuilt.
	FleetReportingTarget = 0.90

	// InventoryFreshness is how recently discovery must have found something
	// before "we know where our data is" stops being true.
	InventoryFreshness = 30 * 24 * time.Hour

	// IncidentBacklogWindow is how long an incident may sit untouched before it
	// counts against incident response actually operating.
	IncidentBacklogWindow = 14 * 24 * time.Hour

	// AdminShare is the largest fraction of console users that may hold admin
	// before least-privilege stops meaning anything.
	AdminShare = 0.34

	// SIEMBacklogLimit is how far behind a forwarding destination may fall
	// before the feed stops being monitoring and starts being history.
	//
	// The forwarder runs every ten seconds and deliberately reads only up to
	// now()-30s, so a healthy destination sits under a minute behind. Fifteen
	// gives room for a burst, a restart, and a slow receiver, and is still well
	// inside any reasonable reading of "reviewed" in a logging control.
	//
	// Deliberately not derived from siem.Lag: that constant is the forwarder's
	// correctness margin and coupling a health threshold to it would make one
	// number mean two things.
	SIEMBacklogLimit = 15 * time.Minute
)

// StoreProbes are the probes backed by the control plane's own database.
// sealer may be nil: a deployment with no DLP_CA_KEK seals nothing, and the probes
// that need one report that rather than pretending.
func StoreProbes(db *store.DB, now func() time.Time, sealer pki.Sealer, contentVersion func() int) []Probe {
	if now == nil {
		now = time.Now
	}
	return []Probe{
		&auditChainIntact{db},
		&enforcementActive{db},
		&policiesEnforcing{db},
		&channelCoverage{db},
		&removableMediaPolicy{db},
		&fleetReporting{db, now},
		&fleetDelivery{db},
		&transportVerified{db},
		&agentVersionsCurrent{db},
		&clockSanity{db, now},
		&incidentResponseActive{db, now},
		&dataInventoryCurrent{db, now},
		&discoveryRunning{db, now},
		&exactMatchingConfigured{db},
		&cardDataAtRest{db},
		&siemForwarding{db},
		&evidenceAccessGated{db},
		&adminPopulationBounded{db},
		&secretsSealed{db},
		&secretsOpenable{db, sealer},
		&deploymentKeyIntact{db},
		&retentionBounded{db},
		&detectionContentCurrent{db, contentVersion},
		&enforcementCapable{db},
	}
}

// finding is the shared constructor, so every probe stamps the same clock and
// nobody forgets MeasuredAt.
func finding(id string, status Status, summary string, detail map[string]any) Finding {
	return Finding{
		ProbeID: id, Status: status, Summary: summary,
		Detail: detail, MeasuredAt: time.Now().UTC(),
	}
}

// --- Audit --------------------------------------------------------------

type auditChainIntact struct{ db *store.DB }

func (p *auditChainIntact) ID() string { return "audit_chain_intact" }
func (p *auditChainIntact) Question() string {
	return "Is the audit log complete and unaltered?"
}

// Run re-derives the hash chain rather than trusting a flag.
//
// This is the probe the whole page rests on: every other control that cites
// "we have records" is worth exactly as much as the records being tamper-evident.
// Verifying it on demand is why the chain was built.
func (p *auditChainIntact) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	rows, err := p.db.VerifyAuditChain(ctx, tenantID)
	if err != nil {
		return finding(p.ID(), StatusGap,
			"the audit log failed verification: "+err.Error(),
			map[string]any{"error": err.Error()}), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d audit %s verified against the hash chain",
			rows, plural(rows, "entry", "entries")),
		map[string]any{"entries": rows}), nil
}

// --- Enforcement ---------------------------------------------------------

type enforcementActive struct{ db *store.DB }

func (p *enforcementActive) ID() string { return "enforcement_active" }
func (p *enforcementActive) Question() string {
	return "Is enforcement switched on for this tenant?"
}

func (p *enforcementActive) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	state, err := p.db.Enforcement(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	if state.Disabled {
		// The kill switch is a legitimate operational action, so this is a gap
		// rather than an alarm -- but a tenant that threw it during an incident
		// and never threw it back is exactly what this page should surface.
		return finding(p.ID(), StatusGap,
			"enforcement is switched off for the whole workspace, so no endpoint is applying any verdict",
			map[string]any{"disabled": true, "reason": state.Reason,
				"since": state.DisabledAt}), nil
	}
	// "Enabled", not "working". This probe knows one thing -- whether the kill
	// switch is thrown -- and it used to claim the other: "agents in enforce mode
	// apply verdicts", on a page a compliance officer signs off. Whether any
	// endpoint can apply anything is enforcement_capable, which reads the shim
	// health the agent has always reported and nothing ever stored.
	return finding(p.ID(), StatusSatisfied,
		"enforcement is switched on for the workspace; whether endpoints can actually "+
			"apply a verdict is its own check, Enforcement capable",
		map[string]any{"disabled": false}), nil
}

type policiesEnforcing struct{ db *store.DB }

func (p *policiesEnforcing) ID() string { return "policies_enforcing" }
func (p *policiesEnforcing) Question() string {
	return "Is at least one policy enabled that actually stops something?"
}

// Run distinguishes a policy that blocks from one that merely logs.
//
// A tenant with forty log-only policies has a monitoring deployment, not a
// preventive control, and a framework asking for prevention should not be
// satisfied by it. That distinction is the difference between this page being
// useful and being decorative.
func (p *policiesEnforcing) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	enabled, err := p.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}

	var stopping, total int
	for _, pol := range enabled {
		total++
		doc, err := decodeDocument(pol.Document)
		if err != nil {
			continue
		}
		if doc.Action.Verdict.Blocks() || doc.Action.Verdict.RequiresJustification() {
			stopping++
		}
	}

	detail := map[string]any{"enabled": total, "stopping": stopping}
	switch {
	case total == 0:
		return finding(p.ID(), StatusGap,
			"no policies are enabled, so nothing is being evaluated", detail), nil
	case stopping == 0:
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d policies are enabled but none of them stops an operation; "+
				"all are log-only", total), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d of %d enabled policies stop or challenge an operation", stopping, total),
		detail), nil
}

type channelCoverage struct{ db *store.DB }

func (p *channelCoverage) ID() string { return "channel_coverage" }
func (p *channelCoverage) Question() string {
	return "Which data-movement channels does policy actually cover?"
}

// Run reports which channels have a policy naming them.
//
// A policy set that covers USB and nothing else leaves the browser, email and
// print wide open, and an auditor reading "data leakage prevention: satisfied"
// deserves to know that.
func (p *channelCoverage) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	enabled, err := p.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}

	covered := map[string]bool{}
	for _, pol := range enabled {
		doc, err := decodeDocument(pol.Document)
		if err != nil {
			continue
		}
		for _, c := range channelsOf(doc.Match) {
			covered[string(c)] = true
		}
	}

	// The channels this product can see today. Deliberately not every channel
	// in the policy model: listing one the agent cannot observe would make the
	// denominator a lie.
	wanted := []string{"usb", "browser_upload", "print", "clipboard", "cloud_sync", "network_share"}
	var have, missing []string
	for _, c := range wanted {
		if covered[c] {
			have = append(have, c)
		} else {
			missing = append(missing, c)
		}
	}

	detail := map[string]any{"covered": have, "uncovered": missing}
	if len(missing) > 0 {
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d observable channels have no enabled policy: %s",
				len(missing), len(wanted), strings.Join(missing, ", ")), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		"every observable channel has at least one enabled policy", detail), nil
}

type removableMediaPolicy struct{ db *store.DB }

func (p *removableMediaPolicy) ID() string { return "removable_media_policy" }
func (p *removableMediaPolicy) Question() string {
	return "Is there an enabled policy covering removable media?"
}

func (p *removableMediaPolicy) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	enabled, err := p.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	for _, pol := range enabled {
		doc, err := decodeDocument(pol.Document)
		if err != nil {
			continue
		}
		for _, c := range channelsOf(doc.Match) {
			if c == policy.USB {
				return finding(p.ID(), StatusSatisfied,
					"removable media is covered by "+pol.Name,
					map[string]any{"policy": pol.Name}), nil
			}
		}
	}
	return finding(p.ID(), StatusGap,
		"no enabled policy covers removable media", nil), nil
}

// --- Fleet ----------------------------------------------------------------

type fleetReporting struct {
	db  *store.DB
	now func() time.Time
}

func (p *fleetReporting) ID() string { return "fleet_reporting" }
func (p *fleetReporting) Question() string {
	// "Checking in", not "reporting", and the distinction is the whole reason
	// fleet_delivery exists beside this.
	//
	// This probe reads last_seen_at and nothing else. A device whose spool has
	// overflowed is heartbeating every thirty seconds and discarding the events
	// it recorded, and this answered "actually reporting: satisfied" for it --
	// which then satisfied ISO 27001 A.8.16, a monitoring control, for a fleet
	// that was losing its record. The claim was wider than the evidence.
	return "Are the endpoints checking in?"
}

// Run measures coverage, which is the number every other endpoint control
// silently depends on. A perfect policy on a fleet that stopped checking in
// protects nothing.
//
// Coverage only. Whether what those endpoints recorded arrived is fleetDelivery.
func (p *fleetReporting) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	devices, err := activeDevices(ctx, p.db, tenantID)
	if err != nil {
		return Finding{}, err
	}
	if len(devices) == 0 {
		return finding(p.ID(), StatusGap,
			"no devices are enrolled, so no endpoint is protected", nil), nil
	}

	cutoff := p.now().Add(-FleetReportingWindow)
	var reporting int
	var silent []string
	for _, d := range devices {
		if d.LastSeenAt != nil && d.LastSeenAt.After(cutoff) {
			reporting++
		} else {
			silent = append(silent, d.Hostname)
		}
	}

	share := float64(reporting) / float64(len(devices))
	detail := map[string]any{
		"devices": len(devices), "reporting": reporting,
		"share": share, "window_hours": int(FleetReportingWindow.Hours()),
	}
	if len(silent) <= 10 {
		detail["silent"] = silent
	}

	if share < FleetReportingTarget {
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d devices have not checked in for %d days",
				len(devices)-reporting, len(devices), int(FleetReportingWindow.Hours()/24)),
			detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d of %d devices checked in within %d days; whether their events arrived is its own check, Fleet delivery",
			reporting, len(devices), int(FleetReportingWindow.Hours()/24)), detail), nil
}

type fleetDelivery struct{ db *store.DB }

func (p *fleetDelivery) ID() string { return "fleet_delivery" }
func (p *fleetDelivery) Question() string {
	return "Is what the endpoints recorded actually reaching us?"
}

// Run reports events the fleet has already thrown away.
//
// The companion to fleetReporting, and the reason that probe's question had to
// be narrowed. Checking in and delivering are different facts: an agent
// heartbeats over a connection that works while its event upload fails, or it
// spends a fortnight offline, and its spool discards the oldest telemetry to
// make room. The device is green, last_seen_at is a minute old, and a fortnight
// of "who copied what" is gone.
//
// Always a gap when anything was lost, with no tolerance band. Every other
// fleet probe has one -- a fleet of any size has a machine being rebuilt -- but
// a threshold here would be a statement about how much of a bank's record it is
// acceptable to destroy, and there is no number to put in that sentence. The
// count is cumulative and never falls, so a tenant that fixes the cause sees a
// gap that stops growing rather than one that clears. That is the honest
// reading: the events are still missing.
func (p *fleetDelivery) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	health, err := p.db.DeliveryState(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	if health.Devices == 0 {
		return finding(p.ID(), StatusGap,
			"no devices are enrolled, so nothing is being recorded", nil), nil
	}

	detail := map[string]any{
		"devices": health.Devices, "losing": health.Losing,
		"dropped": health.Dropped, "queued": health.Queued,
	}

	if health.Losing > 0 {
		losing, err := p.db.DevicesLosingEvents(ctx, tenantID, 10)
		if err != nil {
			return Finding{}, err
		}
		names := make([]string, 0, len(losing))
		for _, d := range losing {
			names = append(names, d.Hostname)
		}
		detail["losing_names"] = names

		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d devices have discarded events because their spool "+
				"filled; %d events are gone and cannot be recovered",
				health.Losing, health.Devices, health.Dropped), detail), nil
	}

	// Queued is worth saying out loud without failing on it: those events still
	// exist and drain when the uplink returns. It is the leading indicator of
	// the condition above.
	if health.Queued > 0 {
		return finding(p.ID(), StatusSatisfied,
			fmt.Sprintf("no events have been discarded; %d are queued on endpoints "+
				"awaiting delivery", health.Queued), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("no events have been discarded across %d devices", health.Devices),
		detail), nil
}

type agentVersionsCurrent struct{ db *store.DB }

func (p *agentVersionsCurrent) ID() string { return "agent_versions_current" }
func (p *agentVersionsCurrent) Question() string {
	return "Is the fleet running one agent version?"
}

// Run reports version spread rather than comparing against a known-good
// release, because the control plane has no idea what the newest build is --
// that is a release fact, not a database one. A fleet on four versions is
// still worth surfacing: it means an update is stuck somewhere.
func (p *agentVersionsCurrent) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	devices, err := activeDevices(ctx, p.db, tenantID)
	if err != nil {
		return Finding{}, err
	}
	if len(devices) == 0 {
		return finding(p.ID(), StatusGap, "no devices are enrolled", nil), nil
	}

	counts := map[string]int{}
	for _, d := range devices {
		v := d.AgentVersion
		if v == "" {
			v = "unknown"
		}
		counts[v]++
	}

	detail := map[string]any{"versions": counts}
	if len(counts) > 1 {
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("the fleet is running %d different agent versions", len(counts)),
			detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		"every device is on the same agent version", detail), nil
}

type clockSanity struct {
	db  *store.DB
	now func() time.Time
}

func (p *clockSanity) ID() string { return "clock_sanity" }
func (p *clockSanity) Question() string {
	return "Do endpoint clocks agree with the control plane?"
}

// Run looks for devices whose last check-in is in the future.
//
// A timestamp ahead of the server is the only clock disagreement visible from
// here, and it is the one that matters: an endpoint whose clock runs fast
// backdates nothing but forward-dates everything, which quietly reorders an
// incident timeline an investigator is reading.
func (p *clockSanity) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	devices, err := activeDevices(ctx, p.db, tenantID)
	if err != nil {
		return Finding{}, err
	}

	const tolerance = 5 * time.Minute
	horizon := p.now().Add(tolerance)

	var skewed []string
	for _, d := range devices {
		if d.LastSeenAt != nil && d.LastSeenAt.After(horizon) {
			skewed = append(skewed, d.Hostname)
		}
	}

	detail := map[string]any{"devices": len(devices), "skewed": len(skewed),
		"tolerance_minutes": int(tolerance.Minutes())}
	if len(skewed) > 0 {
		detail["hostnames"] = skewed
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d device(s) report a clock ahead of the control plane", len(skewed)),
			detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		"no device clock disagrees with the control plane", detail), nil
}

// --- Incidents -------------------------------------------------------------

type incidentResponseActive struct {
	db  *store.DB
	now func() time.Time
}

func (p *incidentResponseActive) ID() string { return "incident_response_active" }
func (p *incidentResponseActive) Question() string {
	return "Are incidents being worked rather than accumulating?"
}

// Run measures the backlog, not the plan.
//
// Every framework asks for an incident response capability and most compliance
// pages answer with a link to a PDF. What can actually be evidenced is whether
// incidents get touched: a queue of untriaged incidents older than a fortnight
// is a process that exists on paper.
func (p *incidentResponseActive) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	open, err := p.db.ListIncidents(ctx, tenantID, "new", 500)
	if err != nil {
		return Finding{}, err
	}

	cutoff := p.now().Add(-IncidentBacklogWindow)
	var stale int
	for _, inc := range open {
		if inc.FirstSeen.Before(cutoff) {
			stale++
		}
	}

	detail := map[string]any{
		"untriaged": len(open), "stale": stale,
		"window_days": int(IncidentBacklogWindow.Hours() / 24),
	}
	if stale > 0 {
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d incident(s) have sat untriaged for more than %d days",
				stale, int(IncidentBacklogWindow.Hours()/24)), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("no incident has sat untriaged for more than %d days",
			int(IncidentBacklogWindow.Hours()/24)), detail), nil
}

// --- Knowing where the data is ---------------------------------------------

type dataInventoryCurrent struct {
	db  *store.DB
	now func() time.Time
}

func (p *dataInventoryCurrent) ID() string { return "data_inventory_current" }
func (p *dataInventoryCurrent) Question() string {
	return "Is there a current inventory of sensitive data at rest?"
}

// Run checks that the inventory exists and that it is current.
//
// The second half is new, and the word it implements had been in the question
// since the probe was written. It counted files and answered satisfied for any
// number above zero, so an inventory assembled once during a pilot and never
// refreshed since evidenced "we know where our data is" indefinitely -- while
// the files it names had been moved, deleted or multiplied for a year.
//
// InventoryFreshness was declared for exactly this, with a comment saying so,
// and was referenced by nothing but its own declaration.
//
// Measured from the newest completed scan rather than from a finding's
// timestamp: a scan that ran and found nothing new is still evidence the
// inventory is current, and dating this from findings would call a clean estate
// stale.
func (p *dataInventoryCurrent) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	rows, err := p.db.Inventory(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}

	var files, exact int
	for _, r := range rows {
		files += r.Files
		exact += r.ExactMatches
	}
	detail := map[string]any{
		"labels": len(rows), "files": files, "exact_matches": exact,
		"freshness_days": int(InventoryFreshness.Hours() / 24),
	}

	if files == 0 {
		return finding(p.ID(), StatusGap,
			"discovery has not reported any files, so there is no inventory of data at rest",
			detail), nil
	}

	cutoff := p.now().Add(-InventoryFreshness)
	coverage, err := p.db.ScanCoverageSince(ctx, tenantID, cutoff)
	if err != nil {
		return Finding{}, err
	}
	if coverage.Newest != nil {
		detail["newest_scan"] = *coverage.Newest
	}

	switch {
	case coverage.Newest == nil:
		// Findings exist but no device records a completed scan. Possible after
		// a restore, or if every scanning device has since been retired.
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d files are inventoried but no device has a completed scan on "+
				"record, so the inventory cannot be dated", files), detail), nil
	case coverage.Newest.Before(cutoff):
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("the inventory of %d files was last refreshed %d days ago; "+
				"an inventory older than %d days describes an estate that has moved",
				files, int(p.now().Sub(*coverage.Newest).Hours()/24),
				int(InventoryFreshness.Hours()/24)), detail), nil
	}

	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d files across %d classifications are inventoried, %d of them containing "+
			"the organisation's own records; last refreshed %d days ago",
			files, len(rows), exact,
			int(p.now().Sub(*coverage.Newest).Hours()/24)), detail), nil
}

type discoveryRunning struct {
	db  *store.DB
	now func() time.Time
}

func (p *discoveryRunning) ID() string { return "discovery_running" }
func (p *discoveryRunning) Question() string {
	return "Are the endpoints still scanning for data at rest?"
}

// Run reports machines that scanned once and stopped.
//
// The companion to data_inventory_current, and the one that catches the partial
// failure. A fleet where discovery died on forty of fifty endpoints still has a
// current inventory -- of the ten that kept working -- and the totals look
// healthy the whole time.
//
// Only devices that have scanned before count against this. Discovery is a
// per-tenant agent setting the control plane cannot see (config.ScanDisabled),
// so a machine that has never scanned may be one deliberately configured not to,
// and reporting that as a gap would be an alarm the tenant cannot clear. A
// machine that was scanning and stopped is unambiguous, and it is reported.
func (p *discoveryRunning) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	cutoff := p.now().Add(-InventoryFreshness)
	coverage, err := p.db.ScanCoverageSince(ctx, tenantID, cutoff)
	if err != nil {
		return Finding{}, err
	}
	if coverage.Devices == 0 {
		return finding(p.ID(), StatusGap,
			"no devices are enrolled, so nothing is scanning", nil), nil
	}

	detail := map[string]any{
		"devices": coverage.Devices, "scanning": coverage.Scanning,
		"stale": coverage.Stale, "never_scanned": coverage.Never,
		"freshness_days": int(InventoryFreshness.Hours() / 24),
	}

	if coverage.Stale > 0 {
		devices, err := p.db.DevicesNotScanning(ctx, tenantID, cutoff, 10)
		if err != nil {
			return Finding{}, err
		}
		names := make([]string, 0, len(devices))
		for _, d := range devices {
			names = append(names, d.Hostname)
		}
		detail["stale_names"] = names

		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d devices were scanning for data at rest and have not "+
				"completed one in %d days; whatever they hold is no longer inventoried",
				coverage.Stale, coverage.Devices, int(InventoryFreshness.Hours()/24)),
			detail), nil
	}

	if coverage.Scanning == 0 {
		// Nothing stale and nothing scanning means nothing has ever scanned.
		// That is either discovery switched off for this tenant or never
		// deployed, and this probe cannot tell those apart -- so it says so
		// rather than guessing at a verdict.
		return finding(p.ID(), StatusManual,
			fmt.Sprintf("no device has completed a scan. Discovery may be switched off "+
				"for this tenant, which is a setting on the endpoint that this control "+
				"plane cannot see; confirm it is intended for all %d devices",
				coverage.Devices), detail), nil
	}

	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d of %d devices have completed a scan within %d days",
			coverage.Scanning, coverage.Devices, int(InventoryFreshness.Hours()/24)),
		detail), nil
}

type exactMatchingConfigured struct{ db *store.DB }

func (p *exactMatchingConfigured) ID() string { return "exact_matching_configured" }
func (p *exactMatchingConfigured) Question() string {
	return "Can the system recognise the organisation's own records, not just their shape?"
}

// Run checks for an indexed dataset.
//
// The distinction this evidences is the one a privacy regulator cares about:
// "eleven digits that pass a checksum" and "eleven digits belonging to a named
// customer of this bank" are different findings, and only the second one
// answers "was personal data involved".
func (p *exactMatchingConfigured) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	sets, err := p.db.ListDatasets(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	var records int
	names := make([]string, 0, len(sets))
	for _, d := range sets {
		records += d.Records
		names = append(names, d.Name)
	}
	detail := map[string]any{"datasets": len(sets), "records": records, "names": names}

	if len(sets) == 0 {
		return finding(p.ID(), StatusGap,
			"no exact-match dataset is indexed, so detection is by pattern only", detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d dataset(s) indexed covering %d records", len(sets), records), detail), nil
}

type cardDataAtRest struct{ db *store.DB }

func (p *cardDataAtRest) ID() string { return "card_data_at_rest" }
func (p *cardDataAtRest) Question() string {
	return "Is cardholder data sitting on endpoints?"
}

// Run is the one probe whose satisfied state is an absence.
//
// PCI DSS 3.2.1 asks that account data not be retained beyond need, so finding
// nothing is the pass. Finding something is not a failure of this product -- it
// is this product doing its job -- and the summary says where.
func (p *cardDataAtRest) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	findings, err := p.db.ListFindings(ctx, tenantID, store.FindingFilter{Limit: 500})
	if err != nil {
		return Finding{}, err
	}

	hosts := map[string]int{}
	var files int
	for _, f := range findings {
		var counts map[string]int
		if err := json.Unmarshal(f.Matches, &counts); err != nil {
			continue
		}
		if counts["payment_card"] > 0 {
			files++
			hosts[f.Hostname]++
		}
	}

	detail := map[string]any{"files": files, "devices": len(hosts)}
	if files > 0 {
		detail["hosts"] = hosts
		return finding(p.ID(), StatusGap,
			// A place is an endpoint, or a cloud or database connector
			// (whose findings carry the connector's name as the host).
			fmt.Sprintf("%d file(s) containing card numbers are held in %d place(s) (endpoints or connected cloud and database sources)",
				files, len(hosts)), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		"discovery has found no cardholder data at rest on endpoints or connected cloud and database sources", detail), nil
}

// --- Recording and access --------------------------------------------------

type siemForwarding struct{ db *store.DB }

func (p *siemForwarding) ID() string { return "siem_forwarding" }
func (p *siemForwarding) Question() string {
	return "Are events reaching the organisation's own monitoring?"
}

// Run treats a configured-but-failing destination as worse than none.
//
// A destination that has stopped delivering is a SOC that believes it has
// coverage, which is the failure the SIEM package's health reporting exists to
// make visible. Silence is the dangerous state, so it is called out separately
// from having no destination at all.
func (p *siemForwarding) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	dests, err := p.db.ListSIEMDestinations(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}

	var enabled, failing int
	var broken []string
	for _, d := range dests {
		if !d.Enabled {
			continue
		}
		enabled++
		if d.LastError != "" {
			failing++
			broken = append(broken, d.Name)
		}
	}

	detail := map[string]any{"destinations": len(dests), "enabled": enabled, "failing": failing}
	switch {
	case enabled == 0:
		return finding(p.ID(), StatusGap,
			"no SIEM destination is configured, so events stay in this console only",
			detail), nil
	case failing > 0:
		detail["failing_names"] = broken
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d SIEM destinations are failing to deliver: %s",
				failing, enabled, strings.Join(broken, ", ")), detail), nil
	}

	// A destination with no error may still not be keeping up.
	//
	// Erroring feeds were the only failure this probe knew about, and they are
	// the loud ones -- last_error is set and the console shows it. The quiet
	// failure is a feed that delivers every pass successfully and more slowly
	// than events arrive, falling further behind for weeks. Nothing errors,
	// nothing looks wrong, and the SOC is investigating last month.
	backlogs, err := p.db.SIEMBacklogs(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	var behind []string
	worst := time.Duration(0)
	for _, b := range backlogs {
		if b.Behind > SIEMBacklogLimit {
			behind = append(behind, fmt.Sprintf("%s (%s)", b.Name, b.Behind.Round(time.Minute)))
		}
		if b.Behind > worst {
			worst = b.Behind
		}
	}
	detail["behind_seconds"] = int(worst / time.Second)

	if len(behind) > 0 {
		detail["behind_names"] = behind
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d SIEM destinations are delivering without error but "+
				"have fallen behind: %s", len(behind), enabled, strings.Join(behind, ", ")),
			detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d SIEM destination(s) are delivering, the furthest behind by %s",
			enabled, worst.Round(time.Second)), detail), nil
}

type evidenceAccessGated struct{ db *store.DB }

func (p *evidenceAccessGated) ID() string { return "evidence_access_gated" }
func (p *evidenceAccessGated) Question() string {
	return "Who can read match evidence?"
}

// Run reports the size of the evidence grant.
//
// Match evidence is the most sensitive thing the product holds -- masked
// fragments of regulated identifiers -- and the grant is deliberately separate
// from the analyst role. A tenant that gave it to everybody has turned a
// two-key control into a one-key one, and that is exactly what an access-control
// question is asking.
func (p *evidenceAccessGated) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	users, err := p.db.ListUsers(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	if len(users) == 0 {
		return finding(p.ID(), StatusUnknown, "no console users exist yet", nil), nil
	}

	var granted int
	for _, u := range users {
		if u.MayViewEvidence {
			granted++
		}
	}

	detail := map[string]any{"users": len(users), "may_view_evidence": granted}
	if granted == len(users) {
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("all %d console users can read match evidence, so the grant "+
				"distinguishes nobody", len(users)), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d of %d console users can read match evidence, and every read is audited",
			granted, len(users)), detail), nil
}

type adminPopulationBounded struct{ db *store.DB }

func (p *adminPopulationBounded) ID() string { return "admin_population_bounded" }
func (p *adminPopulationBounded) Question() string {
	return "Is administrative access limited to a few people?"
}

func (p *adminPopulationBounded) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	users, err := p.db.ListUsers(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	if len(users) == 0 {
		return finding(p.ID(), StatusUnknown, "no console users exist yet", nil), nil
	}

	var admins int
	for _, u := range users {
		if u.Role == "admin" || u.Role == "owner" {
			admins++
		}
	}

	share := float64(admins) / float64(len(users))
	detail := map[string]any{"users": len(users), "admins": admins, "share": share}

	// A tenant with one or two people is all admins by necessity, and calling
	// that a least-privilege failure would be noise.
	if len(users) >= 4 && share > AdminShare {
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d console users hold admin", admins, len(users)), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("%d of %d console users hold admin", admins, len(users)), detail), nil
}

// --- Keys and retention -----------------------------------------------------

type secretsSealed struct{ db *store.DB }

func (p *secretsSealed) ID() string { return "secrets_sealed" }
func (p *secretsSealed) Question() string {
	return "Are signing keys and secrets encrypted at rest?"
}

// Run checks that the tenant's issuing CA private key is actually ciphertext.
//
// Reads the sealed bytes and confirms they do not parse as a PEM private key.
// A weaker check -- "is the column non-empty" -- would pass just as happily
// against a key stored in the clear, which is the failure worth catching.
func (p *secretsSealed) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	ca, err := p.db.ActiveCA(ctx, tenantID)
	if err != nil {
		// No CA yet means nothing has been enrolled. Not a gap: there is no key
		// to protect.
		return finding(p.ID(), StatusManual,
			"no issuing CA exists yet, so there is no key to seal", nil), nil
	}

	sealed := !strings.Contains(string(ca.PrivateKey), "PRIVATE KEY")
	detail := map[string]any{"sealed_bytes": len(ca.PrivateKey)}
	if !sealed {
		return finding(p.ID(), StatusGap,
			"the tenant issuing CA private key is stored unencrypted", detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		"the tenant issuing CA private key is sealed under the deployment key", detail), nil
}

type retentionBounded struct{ db *store.DB }

func (p *retentionBounded) ID() string { return "retention_bounded" }
func (p *retentionBounded) Question() string {
	return "Is the oldest data we hold within the retention policy?"
}

// secretsOpenable checks that this tenant's sealed values can still be
// decrypted.
//
// secretsSealed above asks whether the CA key is ciphertext. This asks the
// harder question: is it ciphertext *we can still read*. They fail in opposite
// directions, and a deployment can pass the first while failing the second --
// which is the state where enrolment and bundle publishing return "internal
// error" and nothing says why.
//
// It is not the same as the startup deployment-key check either. That opens a
// canary written when the key was first recorded; a key replaced under
// -accept-kek-change gets a fresh canary that opens perfectly beside a CA from
// last year that does not. This was found on a real database whose canary
// verified while bundle publishing had been broken for days.
type secretsOpenable struct {
	db     *store.DB
	sealer pki.Sealer
}

func (p *secretsOpenable) ID() string { return "secrets_openable" }
func (p *secretsOpenable) Question() string {
	return "Can the keys and secrets encrypted at rest still be decrypted?"
}

func (p *secretsOpenable) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	if p.sealer == nil {
		// No key configured, so nothing is sealed. Manual rather than satisfied:
		// this probe has nothing to look at, and saying "satisfied" would let a
		// deployment with encryption switched off read as one with it working.
		return finding(p.ID(), StatusManual,
			"no key encryption key is configured, so nothing is sealed at rest", nil), nil
	}

	values, err := p.db.SealedValuesFor(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	if len(values) == 0 {
		return finding(p.ID(), StatusManual,
			"this tenant holds nothing sealed at rest yet", nil), nil
	}

	var failed []string
	retired := 0
	for _, v := range values {
		if _, err := p.sealer.Open(ctx, v.Sealed); err != nil {
			// Retired keys are history: nothing loads them again. See
			// store.SealedValue.Retired.
			if v.Retired {
				retired++
				continue
			}
			// The kind and label, never the ciphertext and never the reason:
			// pki.Open is opaque on purpose and this page is read by people who
			// are not administrators.
			failed = append(failed, v.Kind+" ("+v.Label+")")
		}
	}

	detail := map[string]any{"sealed_values": len(values), "unopenable": len(failed),
		"retired_unopenable": retired}
	if len(failed) > 0 {
		detail["affected"] = failed
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d secrets cannot be decrypted with the current key: %s",
				len(failed), len(values), strings.Join(failed, ", ")), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("all %d secrets held for this tenant open under the current key", len(values)),
		detail), nil
}

type deploymentKeyIntact struct{ db *store.DB }

func (p *deploymentKeyIntact) ID() string { return "deployment_key_intact" }
func (p *deploymentKeyIntact) Question() string {
	return "Has the key protecting secrets at rest ever been lost or replaced?"
}

// Run reports whether the deployment key has been replaced.
//
// Not "is the key correct" -- the control plane refuses to start under a key
// that cannot open what sealed the database, so a running system has already
// answered that and a probe asserting it would only ever be green. What this
// asks is the question a running system cannot answer for itself: was the
// original key ever lost and the check overridden. That is a real event with
// consequences an auditor should see -- tenant CAs re-minted, datasets
// re-uploaded, SIEM secrets re-entered -- and it is otherwise recorded only in a
// log line from whenever it happened.
//
// Deployment-wide rather than per tenant, which is why every tenant sees the
// same answer. It is still worth showing per tenant: the tenant whose CA was
// re-minted is the one being asked about it.
func (p *deploymentKeyIntact) Run(ctx context.Context, _ uuid.UUID) (Finding, error) {
	record, err := p.db.DeploymentKeyRecord(ctx)
	if errors.Is(err, store.ErrNoDeploymentKey) {
		// No key configured, so nothing is sealed and there is nothing to lose.
		// Manual rather than satisfied: "we hold no secrets at rest" is a
		// deployment fact this probe cannot verify on its own.
		return finding(p.ID(), StatusManual,
			"no key encryption key is configured, so nothing is sealed at rest", nil), nil
	}
	if err != nil {
		return Finding{}, err
	}

	detail := map[string]any{"established": record.EstablishedAt.UTC().Format(time.RFC3339)}
	if record.ReplacedAt != nil {
		detail["replaced"] = record.ReplacedAt.UTC().Format(time.RFC3339)
		return finding(p.ID(), StatusGap,
			fmt.Sprintf("the deployment key was replaced on %s; anything sealed before "+
				"that date cannot be decrypted",
				record.ReplacedAt.UTC().Format(time.DateOnly)), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		"the deployment key is the one this database was sealed under, and has never "+
			"been replaced", detail), nil
}

// RetentionGrace is how far past a ceiling the oldest row may be before this
// probe calls it a gap.
//
// The sweep runs every six hours and deletes in capped batches, so a tenant that
// has just shortened its window is legitimately over the line for a while and a
// zero-tolerance probe would sit amber through every normal drain. A week is
// twenty-eight missed passes: past that, the sweep is not running late, it is
// not running.
const RetentionGrace = 7 * 24 * time.Hour

// Run measures the oldest row of each class against that class's window.
//
// This probe stays a measurement even though internal/server/retention now
// enforces the windows, and that is the point of it: the sweep and the probe
// read different things. The sweep believes it deleted; the probe looks at what
// is actually still on disk. A sweep that silently failed -- a permission
// changed, a batch erroring on every pass, a worker never started because a
// deployment dropped the goroutine -- shows up here as data past its ceiling,
// which is not something an "is the sweep configured" check would ever catch.
func (p *retentionBounded) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	settings, err := p.db.RetentionSettingsFor(ctx, tenantID)
	if errors.Is(err, store.ErrNoRetentionSettings) {
		settings = retention.Defaults
	} else if err != nil {
		return Finding{}, err
	}

	events, err := p.db.OldestEventAge(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	evidence, err := p.db.OldestEvidenceAge(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	incidents, err := p.db.OldestIncidentAge(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}

	type class struct {
		name    string
		oldest  time.Duration
		ceiling time.Duration
	}
	classes := []class{
		{"events", events, window(settings.EventDays)},
		{"match evidence", evidence, window(settings.EvidenceDays)},
		{"incidents", incidents, window(settings.IncidentDays)},
	}

	detail := map[string]any{
		"defaults":         settings.Default,
		"grace_days":       int(RetentionGrace.Hours() / 24),
		"event_days":       settings.EventDays,
		"evidence_days":    settings.EvidenceDays,
		"incident_days":    settings.IncidentDays,
		"oldest_event":     inDays(events),
		"oldest_evidence":  inDays(evidence),
		"oldest_incident":  inDays(incidents),
		"audit_log_note":   "not swept: append-only by grant, retained indefinitely",
		"quarantine_files": "no server-side store exists to sweep",
	}

	// Only classes actually held are described. Reporting "evidence 0/90 days"
	// for a tenant that stores no evidence reads as "we hold some and it is
	// fresh", which on a page an auditor is reading is the wrong sentence
	// entirely -- "we hold none" is the stronger answer and it should not be
	// disguised as a small number.
	var over, within []string
	for _, c := range classes {
		if c.oldest == 0 {
			continue
		}
		if c.oldest > c.ceiling+RetentionGrace {
			over = append(over, fmt.Sprintf("%s at %d days against a %d-day window",
				c.name, inDays(c.oldest), inDays(c.ceiling)))
			continue
		}
		within = append(within, fmt.Sprintf("%s %d/%d days",
			c.name, inDays(c.oldest), inDays(c.ceiling)))
	}

	if len(over) == 0 && len(within) == 0 {
		return finding(p.ID(), StatusSatisfied, "nothing subject to retention is stored yet", detail), nil
	}
	if len(over) > 0 {
		return finding(p.ID(), StatusGap,
			"data is being held past its retention window: "+strings.Join(over, "; "), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		"the oldest of everything held is within its window: "+strings.Join(within, ", "), detail), nil
}

func window(d int) time.Duration { return time.Duration(d) * 24 * time.Hour }

func inDays(d time.Duration) int { return int(d.Hours() / 24) }

// --- Helpers ----------------------------------------------------------------

func decodeDocument(raw []byte) (policy.PolicyDocument, error) {
	var doc policy.PolicyDocument
	err := json.Unmarshal(raw, &doc)
	return doc, err
}

// channelsOf walks a condition tree and collects every channel named in it.
//
// Recursive because a channel can sit under any number of all/any/not nodes,
// and a probe that only looked at the top level would report "no policy covers
// USB" for the canonical policy, which is written as an `all` of channel and
// data conditions.
func channelsOf(c policy.Condition) []policy.Channel {
	var out []policy.Channel
	out = append(out, c.Channel...)
	for _, sub := range c.All {
		out = append(out, channelsOf(sub)...)
	}
	for _, sub := range c.Any {
		out = append(out, channelsOf(sub)...)
	}
	if c.Not != nil {
		// Deliberately included. A policy written as "not clipboard" is still a
		// policy that reasons about the clipboard, and treating it as coverage
		// is the generous reading -- but the alternative, silently ignoring the
		// subtree, would under-report in a way nobody could see.
		out = append(out, channelsOf(*c.Not)...)
	}
	return out
}

// detectionContentCurrent asks whether the fleet is running the detection
// content this deployment is distributing.
//
// A control framework asks whether detection capability is kept up to date --
// ISO 27001 A.8.7 and the RBI framework both say so in their own words -- and
// until content packs existed the only honest answer was "when we upgrade the
// binary". Now there is a pack version, and the question becomes answerable
// per endpoint rather than per release.
//
// Two different findings come out of it, and they are deliberately not the same
// severity. Devices *behind* is ordinary operations: a laptop in a drawer. A
// device that *rejected* a pack is not: on one machine it is a file that copied
// badly, and across several it is a distribution path somebody has interfered
// with, which on this page should outrank a fleet that is merely lagging.
type detectionContentCurrent struct {
	db *store.DB
	// distributing is the pack version the control plane is handing out, 0 when
	// it has none. Read from the loaded pack at startup rather than from the
	// database, because the file on disk is the source of truth for what this
	// process is actually sending.
	distributing func() int
}

func (p *detectionContentCurrent) ID() string { return "detection_content_current" }
func (p *detectionContentCurrent) Question() string {
	return "Are endpoints running the detection content this deployment distributes?"
}

func (p *detectionContentCurrent) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	want := 0
	if p.distributing != nil {
		want = p.distributing()
	}

	fleet, err := p.db.ContentStatus(ctx, tenantID, want)
	if err != nil {
		return Finding{}, err
	}

	detail := map[string]any{
		"distributing": want, "reporting": fleet.Reporting,
		"on_version": fleet.OnVersion, "behind": fleet.Behind, "rejected": fleet.Rejected,
	}

	// A rejection outranks everything else here, including "no pack configured":
	// an endpoint reporting that it refused a pack when we are not sending one
	// is the most interesting sentence on the page.
	if fleet.Rejected > 0 {
		return finding(p.ID(), StatusGap, fmt.Sprintf(
			"%d device(s) refused the detection content they were sent and are running the "+
				"built-in detectors; investigate the distribution path before assuming a bad file",
			fleet.Rejected), detail), nil
	}

	if want == 0 {
		// No pack. Manual rather than satisfied: the built-in detector set is
		// complete and current as of this build, which is a real answer, but it
		// is an answer about a release date and not something this probe can
		// verify. Claiming "satisfied" would let a deployment that has never
		// applied an update read as one that is up to date.
		return finding(p.ID(), StatusManual,
			"no detection content pack is installed; endpoints run the detector set built "+
				"into their agent, which is current as of the release they are running", detail), nil
	}

	if fleet.Reporting == 0 {
		return finding(p.ID(), StatusManual,
			"no devices have reported their detection content yet", detail), nil
	}

	// A gap rather than a softer word, following agent_versions_current: a fleet
	// split across two detector sets means two different answers to "would we
	// have caught this", and the honest framing of that is that the control does
	// not hold yet. The vocabulary here is deliberately four values wide, and
	// adding a fifth to make a number look better is how these pages start
	// lying.
	if fleet.Behind > 0 {
		return finding(p.ID(), StatusGap, fmt.Sprintf(
			"%d of %d reporting devices are on detection content %d; %d are on an older pack",
			fleet.OnVersion, fleet.Reporting, want, fleet.Behind), detail), nil
	}

	return finding(p.ID(), StatusSatisfied, fmt.Sprintf(
		"all %d reporting devices are on detection content %d", fleet.Reporting, want), detail), nil
}

// enforcementCapable asks whether the endpoints configured to block can block.
//
// Enforcement runs through a kernel shim and the agent fails open when nothing
// is attached (ADR-0004). Fail-open is the right choice -- a DLP product that
// wedges a bank's endpoints is worse than one that misses a copy -- and its
// consequence is that a device in enforce mode with no shim is indistinguishable
// in the console from one that is enforcing. Same mode, same heartbeat, same
// green row, and it blocks nothing.
//
// This is the probe that makes enforcement_active's neighbouring claim
// checkable. Until the heartbeat's shim_healthy field was stored, the two
// together said "enforcement is enabled" and meant "the kill switch is off".
type enforcementCapable struct{ db *store.DB }

func (p *enforcementCapable) ID() string { return "enforcement_capable" }
func (p *enforcementCapable) Question() string {
	return "Can the endpoints set to block actually block?"
}

func (p *enforcementCapable) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	state, err := p.db.EnforcementState(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}

	detail := map[string]any{
		"in_enforce": state.InEnforce, "blocking": state.Blocking,
		"silent": state.Silent, "monitoring": state.Monitoring,
	}

	if state.InEnforce == 0 {
		// Monitor only. Manual rather than a gap: a fleet in monitor mode is not
		// failing to enforce, it was not asked to, and marking it as a gap would
		// train every M1 deployment to ignore this row. It is also not
		// satisfied, because nothing here was verified.
		return finding(p.ID(), StatusManual, fmt.Sprintf(
			"no devices are in enforce mode; %d are monitoring, which records verdicts "+
				"without applying them", state.Monitoring), detail), nil
	}

	if state.Silent > 0 {
		return finding(p.ID(), StatusGap, fmt.Sprintf(
			"%d of %d devices set to enforce report no kernel shim and are failing open: "+
				"the console shows them enforcing and they block nothing",
			state.Silent, state.InEnforce), detail), nil
	}

	return finding(p.ID(), StatusSatisfied, fmt.Sprintf(
		"all %d devices in enforce mode report an attached shim", state.InEnforce), detail), nil
}

// plural picks a noun form. These summaries are read by a compliance officer
// signing an attestation, and "1 audit entries verified" is the sort of thing
// that makes a reader wonder what else was not looked at.
func plural[T int | int64](n T, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

type transportVerified struct{ db *store.DB }

func (p *transportVerified) ID() string { return "transport_verified" }
func (p *transportVerified) Question() string {
	return "Are the endpoints verifying this control plane's certificate?"
}

// Run reports endpoints running with certificate verification disabled.
//
// `-insecure` is a development flag, and enrollment persists it so that the
// service can start with no arguments -- which is what turns one hurried pilot
// into a permanent condition. A release build now refuses it outright and a
// development build warns on every start, but neither of those is visible from
// the control plane, and an operator should not have to read config.json on
// five hundred machines to find out.
//
// What an endpoint in that state exposes, stated precisely because "insecure"
// invites both panic and shrugging: its event uploads go to whoever answers,
// which is metadata about every sensitive file it saw; and the heartbeat
// response carries the enforcement kill switch, so whoever answers can turn its
// enforcement off while the console shows it enforcing. Policy is unaffected --
// bundles are verified against the key pinned at enrollment.
//
// No tolerance band, but unlike fleet_delivery this gap closes: re-enrol the
// machine and it clears on the next heartbeat. It is a condition to fix, not a
// loss to record.
//
// One limit worth stating on the page rather than only in the source: this
// arrives over the very connection it describes, so an attacker already in that
// position can strip it. It catches a forgotten flag, not an adversary.
func (p *transportVerified) Run(ctx context.Context, tenantID uuid.UUID) (Finding, error) {
	health, err := p.db.TransportState(ctx, tenantID)
	if err != nil {
		return Finding{}, err
	}
	if health.Devices == 0 {
		return finding(p.ID(), StatusGap,
			"no devices are enrolled, so nothing is reporting over any transport", nil), nil
	}

	detail := map[string]any{"devices": health.Devices, "insecure": health.Insecure}

	if health.Insecure > 0 {
		devices, err := p.db.DevicesNotVerifying(ctx, tenantID, 10)
		if err != nil {
			return Finding{}, err
		}
		names := make([]string, 0, len(devices))
		for _, d := range devices {
			names = append(names, d.Hostname)
		}
		detail["insecure_names"] = names

		return finding(p.ID(), StatusGap,
			fmt.Sprintf("%d of %d devices are not verifying this control plane's "+
				"certificate; their event metadata goes to whatever answers, and "+
				"whatever answers can disable enforcement on them",
				health.Insecure, health.Devices), detail), nil
	}
	return finding(p.ID(), StatusSatisfied,
		fmt.Sprintf("all %d devices verify this control plane's certificate",
			health.Devices), detail), nil
}

// activeDevices is the fleet a control is about: every enrolled device that
// has not been retired. A retired laptop never checks in again and keeps the
// last version and clock it reported -- by design -- so counting it held
// controls open for a machine the tenant had already dealt with, with nothing
// on the page that could close them. fleetDelivery filters the same way in
// its query.
func activeDevices(ctx context.Context, db *store.DB, tenantID uuid.UUID) ([]store.Device, error) {
	all, err := db.ListDevices(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	active := all[:0]
	for _, d := range all {
		if d.RetiredAt == nil {
			active = append(active, d)
		}
	}
	return active, nil
}
