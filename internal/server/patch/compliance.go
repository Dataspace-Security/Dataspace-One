package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/intel"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Patch compliance: one computation, every reader.
//
// The Patches page header, the Home posture card and the device page all read
// the number this file computes, from the same per-device state, so they can
// never disagree. The rules (docs/PATCH_MANAGEMENT_SPEC.md §9.3, cut to what
// the data supports today):
//
//   - The fleet is every live device: endpoints that report patch state, and
//     enrolled devices that have never reported it at all.
//   - A device is compliant when its inventory is fresh (reported within
//     FreshnessWindow) and it is missing no approved patch that applies to it.
//     A patch an active compensating control stands in for does not count as
//     missing; one whose control is overdue for review does.
//   - Silence is never compliance: a device with no inventory, or an inventory
//     older than the window, or no patch state at all, is "unknown" and counts
//     against the percentage, never for it.
//   - "Installed" is what the inventory shows, never the agent's word alone.
//
// Percent is compliant devices out of the fleet, rounded half up, and absent
// when the fleet is empty.

// FreshnessWindow is how old an inventory may be and still count.
const FreshnessWindow = 3 * 24 * time.Hour

// Device states (11 per PATCH-MANAGEMENT-README.md G-15).
const (
	DeviceCompliant           = "compliant"
	DeviceMissing             = "missing"
	DeviceUpdatesAvailable    = "updates_available"
	DeviceOutOfSupport        = "out_of_support"
	DeviceRestartNeeded       = "restart_needed"
	DeviceFailed              = "failed"
	DeviceNotCompliant        = "not_compliant"
	DeviceOffline             = "offline"
	DeviceInventoryStale      = "inventory_stale"
	DeviceLostAfterInstall    = "lost_after_install"
	DeviceDrifted             = "drifted"
	DeviceWaitingFirstCheckin = "waiting_first_checkin"
	DeviceRetired             = "retired"
)

// Update statuses on the Patches page.
const (
	StatusNeeded        = "needed"
	StatusApproved      = "approved"
	StatusDeploying     = "deploying"
	StatusInstalled     = "installed"
	StatusFailed        = "failed"
	StatusDeferred      = "deferred"
	StatusNotApplicable = "not_applicable"
)

// Compliance is the fleet's patch compliance.
type Compliance struct {
	// Percent is Compliant of Total, rounded; nil when Total is 0.
	Percent   *int `json:"percent"`
	Compliant int  `json:"compliant"`
	Total     int  `json:"total"`
	// Missing is devices with a fresh inventory missing an approved patch.
	Missing int `json:"missing"`
	// Unknown is devices whose state cannot be confirmed: never reported an
	// inventory, reported one too long ago, or never reported patch state
	// (NotReporting, a subset).
	Unknown      int `json:"unknown"`
	NotReporting int `json:"not_reporting"`
	// Excepted is compliant devices that are compliant only because a
	// compensating control stands in for a patch they miss.
	Excepted         int `json:"excepted"`
	ApprovedPackages int `json:"approved_packages"`
	// KEVOutstanding is patches fixing a known-exploited CVE that some device
	// still misses.
	KEVOutstanding int `json:"kev_outstanding"`
	RebootPending  int `json:"reboot_pending"`
	FreshnessHours int `json:"freshness_hours"`
	// Group is the device group the figures are for ("" = the whole fleet).
	Group      string    `json:"group,omitempty"`
	ComputedAt time.Time `json:"computed_at"`
}

// DeviceState is one device's patch state.
type DeviceState struct {
	EndpointID string   `json:"endpoint_id"`
	Hostname   string   `json:"hostname"`
	Groups     []string `json:"groups"`
	OS         string   `json:"os,omitempty"`
	FleetRing  int      `json:"fleet_ring"`
	State      string   `json:"state"`
	Reason     string   `json:"reason"`
	// Missing and Excepted are approved packages this device misses, and
	// misses with a compensating control standing in.
	Missing            []string `json:"missing"`
	Excepted           []string `json:"excepted"`
	PolicyExcepted     []string `json:"policy_excepted,omitempty"`
	InventoryAt        string   `json:"inventory_at,omitempty"`
	LastSeen           string   `json:"last_seen,omitempty"`
	RebootPending      bool     `json:"reboot_pending"`
	RebootPendingSince string   `json:"reboot_pending_since,omitempty"`
	RebootDeferrals    int      `json:"reboot_deferrals"`
	RebootForcedAt     string   `json:"reboot_forced_at,omitempty"`
	// AwaitingRestart is approved packages that are installed here and
	// always need a restart (signed reboot requirement "always") while a
	// restart is pending: installed, but not yet in effect.
	AwaitingRestart []string `json:"awaiting_restart,omitempty"`
	// Livepatched is approved packages this device misses whose CVEs a
	// kernel live patch applied to the running kernel fixes (among Excepted).
	Livepatched []string `json:"livepatched,omitempty"`
	// Livepatch is the device's live patching state ("canonical-livepatch:
	// applied", "kpatch: none"), empty when it reports none.
	Livepatch string `json:"livepatch,omitempty"`
	// ManagedBy is "configmgr" when a ConfigMgr client manages updates on
	// this Windows device; DSS One does not install what ConfigMgr deploys.
	ManagedBy string `json:"managed_by,omitempty"`
}

// DeploymentRef is the deployment an update row points at.
type DeploymentRef struct {
	DeploymentID string         `json:"deployment_id"`
	Name         string         `json:"name"`
	State        string         `json:"state"`
	StateReason  string         `json:"state_reason"`
	CurrentRing  int            `json:"current_ring"`
	Rings        int            `json:"rings"`
	RingName     string         `json:"ring_name"`
	RingMode     string         `json:"ring_mode"`
	Speed        string         `json:"speed"`
	Source       string         `json:"source"`
	Counts       map[string]int `json:"counts"`
	Promotion    *Promotion     `json:"promotion,omitempty"`
}

// UpdateRow is one patch on the Patches page.
type UpdateRow struct {
	PackageID         string     `json:"package_id"`
	Title             string     `json:"title"`
	Vendor            string     `json:"vendor"`
	Kind              string     `json:"kind"`
	Version           string     `json:"version"`
	KB                string     `json:"kb"`
	Severity          string     `json:"severity"`
	Classification    string     `json:"classification"`
	PackageState      string     `json:"package_state"`
	Approvals         int        `json:"approvals"`
	ApprovedBy        []string   `json:"approved_by"`
	ApprovalsRequired int        `json:"approvals_required"`
	ReleaseDate       string     `json:"release_date"`
	CreatedAt         string     `json:"created_at"`
	CVEs              []string   `json:"cves"`
	KEV               []KEVEntry `json:"kev"`
	// KEVDue is the earliest CISA due date among its KEV CVEs.
	KEVDue string `json:"kev_due,omitempty"`
	// Deadline is the required install date from severity SLA (7/30/60/90d) or KEV due date.
	Deadline string `json:"deadline,omitempty"`
	Status   string `json:"status"`
	// OS is the operating system the package applies to, from its signed
	// manifest's applicability: windows, macos or linux; empty when the
	// manifest names none (gaps-p7).
	OS string `json:"os,omitempty"`
	// Methods is how this row is found, installed, checked and recovered.
	// Verify is empty when this agent cannot read the result back.
	Methods *CatalogueMethods `json:"methods,omitempty"`
	// Device counts: the patch applies to Applicable devices; Missing of them
	// have an inventory without it, Unconfirmed have no inventory yet,
	// Installed show it, Excepted miss it under a compensating control.
	Applicable  int            `json:"applicable"`
	Missing     int            `json:"missing"`
	Unconfirmed int            `json:"unconfirmed"`
	Installed   int            `json:"installed"`
	Excepted    int            `json:"excepted"`
	Groups      []string       `json:"groups"`
	Deployment  *DeploymentRef `json:"deployment,omitempty"`
	DeferredTo  *time.Time     `json:"deferred_until,omitempty"`
	DeferReason string         `json:"defer_reason,omitempty"`
	Controls    int            `json:"controls"`
	// CVSS and EPSS come from an imported score file, for the one CVE on this
	// package with the highest CVSS (or the highest EPSS when none has a
	// CVSS). Absent means that CVE has no imported score. The server does
	// not call NVD or FIRST.
	CVSS           *float64 `json:"cvss,omitempty"`
	CVSSVersion    string   `json:"cvss_version,omitempty"`
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
	// Priority is the documented 0-100 priority score (priority.go) and
	// PriorityFactors the points each part contributed.
	Priority        int             `json:"priority"`
	PriorityFactors PriorityFactors `json:"priority_factors"`
}

// PatchState is everything the Patches page shows, from one read.
type PatchState struct {
	Compliance Compliance    `json:"compliance"`
	Updates    []UpdateRow   `json:"updates"`
	Devices    []DeviceState `json:"-"`
	// Groups is every device group in the fleet, for the filter.
	Groups []string `json:"groups"`
	// Classifications present among the updates, for the filter.
	Classifications []string `json:"classifications"`
	// OSes present among the updates, for the OS filter (gaps-p7).
	OSes []string `json:"oses"`
}

// notReporting is a live device with no patch state.
type notReporting struct {
	ID, Hostname, Group string
}

// stateInput is what computeState reads; loaded by loadState.
type stateInput struct {
	endpoints     []Endpoint
	notReporting  []notReporting
	packages      []Package // quarantined and approved
	cves          map[string][]string
	kev           map[string]KEVEntry
	scores        map[string]CVEScore
	controls      []CompensatingControl
	deferrals     map[string]Deferral
	deployments   map[string]Deployment // per package: the active one, else the latest
	group         string
	now           time.Time
	failedTargets map[string]bool // endpoints with a failed install
	lostTargets   map[string]bool // endpoints silent after install
	driftTargets  map[string]bool // verified install no longer in inventory
	// present is the optional detection hook (hooks.go).
	present func(e Endpoint, p Package) bool
	// exceptions maps package_id ("" for all) -> endpoint_id -> exception.
	exceptions map[string]map[string]PatchException
	// groupExceptions maps package_id ("" for all) -> group_id -> exception.
	groupExceptions map[string]map[string]PatchException
	// endpointGroupIDs maps endpoint_id -> device_group_id (for group exceptions).
	endpointGroupIDs map[string]string
	// policy is the effective tenant policy (approval rules + severity deadlines).
	policy Policy
	// intel is the latest update intelligence index for out_of_support detection.
	intel *intel.Index
}

func inGroup(groups []string, g string) bool {
	if g == "" {
		return true
	}
	for _, x := range groups {
		if x == g {
			return true
		}
	}
	return false
}

// percent is n of d rounded half up, nil for an empty fleet.
func percent(n, d int) *int {
	if d <= 0 {
		return nil
	}
	p := (n*200 + d) / (2 * d)
	return &p
}

// computeState is the computation. Pure: no clock, no database.
func computeState(in stateInput) PatchState {
	out := PatchState{Updates: []UpdateRow{}, Groups: []string{}, Classifications: []string{}, OSes: []string{}}
	groupSet := map[string]bool{}
	for _, e := range in.endpoints {
		if e.RetiredAt == "" {
			for _, g := range e.Groups {
				groupSet[g] = true
			}
		}
	}
	for _, d := range in.notReporting {
		if d.Group != "" {
			groupSet[d.Group] = true
		}
	}

	byUpper := buildSupersessionMap(in.packages)
	rows := make([]UpdateRow, len(in.packages))
	rowGroups := make([]map[string]bool, len(in.packages))
	// rowAsset is the criticality rank of the most critical device missing
	// each row, for the priority score (0: none missing).
	rowAsset := make([]int, len(in.packages))
	approved := 0
	for i, p := range in.packages {
		if p.State == "approved" {
			approved++
		}
		cves := in.cves[p.PackageID]
		r := UpdateRow{
			PackageID: p.PackageID, Title: p.Title, Vendor: p.Vendor, Kind: p.Kind, Version: p.Version, KB: p.KB,
			Severity: p.Severity, Classification: p.Classification, PackageState: p.State,
			Approvals: len(p.Approvals), ApprovalsRequired: p.ApprovalsRequired, ReleaseDate: p.ReleaseDate,
			ApprovedBy: approverNames(p.Approvals),
			CreatedAt:  p.CreatedAt, CVEs: nonNil(cves), KEV: []KEVEntry{}, Groups: []string{},
			OS: PackageOS(p.Applicability.OS),
		}
		if m, ok := catalogueMethods(p); ok {
			r.Methods = &m
		}
		for _, c := range cves {
			if k, ok := in.kev[c]; ok {
				r.KEV = append(r.KEV, k)
				if k.DueDate != "" && (r.KEVDue == "" || k.DueDate < r.KEVDue) {
					r.KEVDue = k.DueDate
				}
			}
		}
		if d := packageDeadline(p, r.KEVDue, in.policy); !d.IsZero() {
			r.Deadline = d.UTC().Format("2006-01-02")
		}
		if sc, ok := bestScore(cves, in.scores); ok {
			if sc.HasCVSS {
				v := sc.CVSS
				r.CVSS = &v
				r.CVSSVersion = sc.CVSSVersion
			}
			if sc.HasEPSS {
				v := sc.EPSS
				r.EPSS = &v
			}
			if sc.HasPercentile {
				v := sc.EPSSPercentile
				r.EPSSPercentile = &v
			}
		}
		for _, c := range in.controls {
			if c.Status == "active" && (c.PackageID == p.PackageID || (c.CVE != "" && contains(cves, c.CVE))) {
				r.Controls++
			}
		}
		rows[i] = r
		rowGroups[i] = map[string]bool{}
	}

	c := Compliance{ApprovedPackages: approved, FreshnessHours: int(FreshnessWindow / time.Hour), Group: in.group, ComputedAt: in.now.UTC()}
	for _, e := range in.endpoints {
		if e.RetiredAt != "" || !inGroup(e.Groups, in.group) {
			continue
		}
		ds := DeviceState{EndpointID: e.EndpointID, Hostname: e.Hostname, Groups: nonNil(e.Groups), OS: e.OS,
			FleetRing: e.FleetRing, Missing: []string{}, Excepted: []string{}, InventoryAt: e.InventoryAt,
			LastSeen: e.LastSeen, RebootPending: e.RebootPending, RebootPendingSince: e.RebootPendingSince,
			RebootDeferrals: e.RebootDeferrals, RebootForcedAt: e.RebootForcedAt}
		ds.Livepatch = livepatchState(e)
		if configMgrClient(e) {
			ds.ManagedBy = "configmgr"
		}
		invAt, hasInv := parseStamp(e.InventoryAt)
		fresh := hasInv && in.now.Sub(invAt) <= FreshnessWindow
		osF := osFacts(e.OSVersion, e.Build)
		osF.Arch = e.Arch
		hasQuarantinedMissing := false
		hasOverdueApproved := false
		epGroupID := in.endpointGroupIDs[e.EndpointID]
		for i, p := range in.packages {
			if ok, _ := applicable(p, e); !ok {
				continue
			}
			r := &rows[i]
			r.Applicable++
			if !hasInv {
				r.Unconfirmed++
				continue
			}
			present, _, _ := presentOn(e.Inventory, osF, p, nil)
			if !present && p.KB != "" && hasSuperseder(e.Inventory, strings.ToUpper(p.KB), byUpper) {
				present = true
			}
			if !present && in.present != nil && in.present(e, p) {
				present = true
			}
			if present {
				r.Installed++
				// Installed, but a package that always needs a restart does
				// not protect the device until the pending restart happens.
				if e.RebootPending && p.Reboot == manifest.RebootAlways && p.State == "approved" {
					ds.AwaitingRestart = append(ds.AwaitingRestart, p.PackageID)
				}
				continue
			}
			covered := false
			for _, ctl := range in.controls {
				if ctl.covers(p, in.cves[p.PackageID], e.EndpointID) {
					covered = true
					break
				}
			}
			if covered {
				r.Excepted++
				if p.State == "approved" {
					ds.Excepted = append(ds.Excepted, p.PackageID)
				}
				continue
			}
			// A kernel live patch that fixes every CVE of the package on the
			// running kernel stands in for it until the next reboot into a
			// patched kernel (livepatch.go): the device is protected, and
			// the row still shows the package as not installed.
			if livepatchCovers(e, in.cves[p.PackageID]) {
				r.Excepted++
				if p.State == "approved" {
					ds.Excepted = append(ds.Excepted, p.PackageID)
					ds.Livepatched = append(ds.Livepatched, p.PackageID)
				}
				continue
			}
			// Check active policy exceptions (endpoint or group scope, specific
			// package or wildcard ""). Excepted devices do not count as missing,
			// but NEVER count as compliant (G-53, G-54).
			if hasActiveException(in.exceptions, in.groupExceptions, p.PackageID, e.EndpointID, epGroupID) {
				r.Excepted++
				if p.State == "approved" {
					ds.PolicyExcepted = append(ds.PolicyExcepted, p.PackageID)
				}
				continue
			}
			r.Missing++
			if cr := criticalityRank(e.Criticality); cr > rowAsset[i] {
				rowAsset[i] = cr
			}
			for _, g := range e.Groups {
				rowGroups[i][g] = true
			}
			if p.State == "approved" {
				ds.Missing = append(ds.Missing, p.PackageID)
				if dl := packageDeadline(p, r.KEVDue, in.policy); !dl.IsZero() && in.now.After(dl) {
					hasOverdueApproved = true
				}
			} else if p.State == "quarantined" {
				hasQuarantinedMissing = true
			}
		}
		switch {
		case !hasInv:
			ds.State, ds.Reason = DeviceWaitingFirstCheckin, "no software inventory reported yet"
		case !fresh:
			lastSeen, hasSeen := parseStamp(e.LastSeen)
			offlineCutoff := in.now.Add(-72 * time.Hour)
			if hasSeen && lastSeen.Before(offlineCutoff) {
				ds.State, ds.Reason = DeviceOffline, "device has not reported in over 72 hours"
			} else {
				ds.State, ds.Reason = DeviceInventoryStale, "the last software inventory is more than 3 days old"
			}
		case len(ds.Missing) > 0:
			if hasOverdueApproved {
				ds.State, ds.Reason = DeviceNotCompliant, "missing approved patches past required deadline"
			} else {
				ds.State, ds.Reason = DeviceMissing, "missing approved patches"
			}
		case len(ds.PolicyExcepted) > 0:
			ds.State, ds.Reason = DeviceNotCompliant, "has active patch exceptions (exceptions never count as compliant)"
		default:
			ds.State, ds.Reason = DeviceCompliant, "every approved patch that applies is installed"
			if len(ds.Excepted) > 0 {
				ds.Reason = "compliant with compensating controls standing in for some patches"
			}
			if hasQuarantinedMissing {
				ds.State, ds.Reason = DeviceUpdatesAvailable, "approved patches installed; unapproved updates are available in the catalogue"
			}
		}
		// Lost-after-install is a target fact, not an inventory fact. It wins over
		// "compliant" and over "offline": the sweep already decided the device
		// went silent after an install, and that is the status the page shows
		// until the device checks in. A failed install still yields to offline
		// and stale inventory, because the device simply has not reported.
		if in.lostTargets[ds.EndpointID] {
			ds.State, ds.Reason = DeviceLostAfterInstall, "device went silent after an install was reported"
		} else if in.driftTargets[ds.EndpointID] {
			ds.State, ds.Reason = DeviceDrifted, "a verified install is no longer in inventory"
		} else if in.failedTargets[ds.EndpointID] &&
			ds.State != DeviceWaitingFirstCheckin && ds.State != DeviceOffline && ds.State != DeviceInventoryStale {
			ds.State, ds.Reason = DeviceFailed, "a patch install failed on this device"
		}
		if ds.RebootPending && (ds.State == DeviceCompliant || ds.State == DeviceUpdatesAvailable) {
			ds.State, ds.Reason = DeviceRestartNeeded, "a restart is pending after an update"
			if n := len(ds.AwaitingRestart); n > 0 {
				ds.Reason = fmt.Sprintf("a restart is pending; %d installed patch(es) that always need a restart take effect only after it", n)
			}
		}
		if fresh && ds.RebootPending {
			c.RebootPending++
		}
		if in.intel != nil && (ds.State == DeviceCompliant || ds.State == DeviceUpdatesAvailable) {
			if sup, lastUpd := in.intel.OSSupport(intel.Endpoint{OS: e.OS, OSVersion: e.OSVersion, Build: e.Build, Arch: e.Arch}); sup == "out_of_support" {
				ds.State = DeviceOutOfSupport
				ds.Reason = "OS build is out of vendor support (last cumulative update " + lastUpd + ")"
			}
		}
		c.Total++
		switch ds.State {
		case DeviceCompliant, DeviceUpdatesAvailable:
			c.Compliant++
			if len(ds.Excepted) > 0 {
				c.Excepted++
			}
		case DeviceMissing, DeviceNotCompliant, DeviceOutOfSupport, DeviceDrifted:
			c.Missing++
		default:
			c.Unknown++
		}
		out.Devices = append(out.Devices, ds)
	}
	for _, d := range in.notReporting {
		if in.group != "" && d.Group != in.group {
			continue
		}
		c.Total++
		c.Unknown++
		c.NotReporting++
		groups := []string{}
		if d.Group != "" {
			groups = append(groups, d.Group)
		}
		out.Devices = append(out.Devices, DeviceState{EndpointID: d.ID, Hostname: d.Hostname, Groups: groups,
			FleetRing: -1, State: DeviceWaitingFirstCheckin, Reason: "has never reported patch state", Missing: []string{}, Excepted: []string{}})
	}
	c.Percent = percent(c.Compliant, c.Total)

	classSet := map[string]bool{}
	for i := range rows {
		r := &rows[i]
		for g := range rowGroups[i] {
			r.Groups = append(r.Groups, g)
		}
		sort.Strings(r.Groups)
		if d, ok := in.deferrals[r.PackageID]; ok {
			until := d.Until
			r.DeferredTo, r.DeferReason = &until, d.Reason
		}
		if d, ok := in.deployments[r.PackageID]; ok {
			ref := &DeploymentRef{DeploymentID: d.DeploymentID, Name: d.Name, State: d.State, StateReason: d.StateReason,
				CurrentRing: d.CurrentRing, Rings: len(d.Rings), RingMode: d.RingMode, Speed: d.Speed, Source: d.Source,
				Counts: d.Counts, Promotion: d.Promotion}
			if d.CurrentRing >= 0 && d.CurrentRing < len(d.Rings) {
				ref.RingName = d.Rings[d.CurrentRing].Name
			}
			r.Deployment = ref
		}
		r.Status = updateStatus(*r)
		r.Priority, r.PriorityFactors = priorityScore(*r, rowAsset[i])
		if len(r.KEV) > 0 && r.Missing > 0 {
			c.KEVOutstanding++
		}
		if r.Status != StatusNotApplicable {
			classSet[r.Classification] = true
		}
	}
	out.Compliance = c

	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if ka, kb := len(a.KEV) > 0, len(b.KEV) > 0; ka != kb {
			return ka // known exploited first
		}
		if a.KEVDue != b.KEVDue && a.KEVDue != "" && b.KEVDue != "" {
			return a.KEVDue < b.KEVDue
		}
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra < rb
		}
		if a.Missing != b.Missing {
			return a.Missing > b.Missing
		}
		return a.Title < b.Title
	})
	out.Updates = rows
	for g := range groupSet {
		out.Groups = append(out.Groups, g)
	}
	sort.Strings(out.Groups)
	for k := range classSet {
		out.Classifications = append(out.Classifications, k)
	}
	sort.Strings(out.Classifications)
	osSet := map[string]bool{}
	for _, r := range out.Updates {
		if r.OS != "" && !osSet[r.OS] {
			osSet[r.OS] = true
			out.OSes = append(out.OSes, r.OS)
		}
	}
	sort.Strings(out.OSes)
	return out
}

// PackageOS normalises a manifest's applicability OS to windows, macos or
// linux; anything else is returned lower-cased, and empty stays empty.
func PackageOS(os string) string {
	o := strings.ToLower(strings.TrimSpace(os))
	switch {
	case o == "":
		return ""
	case strings.HasPrefix(o, "win"):
		return "windows"
	case o == "darwin" || strings.HasPrefix(o, "mac") || o == "osx":
		return "macos"
	case o == "linux" || o == "debian" || o == "ubuntu" || o == "rhel" || o == "fedora":
		return "linux"
	}
	return o
}

func approverNames(as []Approval) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.By)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// activeDeploymentState is a deployment still in flight.
func activeDeploymentState(s string) bool {
	return s == "pending_approval" || s == "active" || s == "paused"
}

// updateStatus places a patch on the Patches page.
func updateStatus(r UpdateRow) string {
	d := r.Deployment
	switch {
	case r.Applicable == 0:
		return StatusNotApplicable
	case r.Missing == 0 && r.Unconfirmed == 0:
		return StatusInstalled
	case d != nil && activeDeploymentState(d.State):
		if d.State == "paused" && strings.HasPrefix(d.StateReason, "auto-pause") {
			return StatusFailed
		}
		return StatusDeploying
	case d != nil && d.Counts["failed"] > 0 && r.Missing > 0:
		return StatusFailed
	case r.DeferredTo != nil:
		return StatusDeferred
	case r.PackageState == "approved":
		return StatusApproved
	}
	return StatusNeeded
}

// loadState reads what computeState needs, inside the caller's transaction.
func (s *Service) loadState(ctx context.Context, tx pgx.Tx, group string) (stateInput, error) {
	in := stateInput{group: group, now: s.now()}
	var err error
	if in.endpoints, err = listEndpoints(ctx, tx); err != nil {
		return in, err
	}
	// A device retired on the Devices page is out of the fleet even if its
	// patch endpoint row has not caught up.
	retired := map[string]bool{}
	rrows, err := tx.Query(ctx, `select id::text from devices where retired_at is not null`)
	if err != nil {
		return in, err
	}
	for rrows.Next() {
		var id string
		if err := rrows.Scan(&id); err != nil {
			rrows.Close()
			return in, err
		}
		retired[id] = true
	}
	rrows.Close()
	if err := rrows.Err(); err != nil {
		return in, err
	}
	for i := range in.endpoints {
		if in.endpoints[i].RetiredAt == "" && retired[in.endpoints[i].EndpointID] {
			in.endpoints[i].RetiredAt = "device retired"
		}
	}
	rows, err := tx.Query(ctx, `
		select d.id::text, d.hostname, coalesce(g.name, '')
		from devices d
		  left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id
		where d.retired_at is null
		  and not exists (select 1 from patch_endpoints e where e.endpoint_id = d.id::text)`)
	if err != nil {
		return in, err
	}
	for rows.Next() {
		var n notReporting
		if err := rows.Scan(&n.ID, &n.Hostname, &n.Group); err != nil {
			rows.Close()
			return in, err
		}
		in.notReporting = append(in.notReporting, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return in, err
	}

	prows, err := tx.Query(ctx, `select `+packageCols+` from patch_packages where state in ('quarantined','approved') order by package_id`)
	if err != nil {
		return in, err
	}
	for prows.Next() {
		p, err := scanPackage(prows)
		if err != nil {
			prows.Close()
			return in, err
		}
		in.packages = append(in.packages, p)
	}
	prows.Close()
	if err := prows.Err(); err != nil {
		return in, err
	}
	ap, err := loadApprovals(ctx, tx, "")
	if err != nil {
		return in, err
	}
	for i := range in.packages {
		in.packages[i].Approvals = ap[in.packages[i].PackageID]
		in.packages[i].ApprovalsRequired = s.policy.required(in.packages[i].Severity)
	}
	if effPol, err := s.effectivePolicyTx(ctx, tx); err == nil {
		in.policy = effPol
		for i := range in.packages {
			in.packages[i].ApprovalsRequired = effPol.required(in.packages[i].Severity)
		}
	}
	if in.cves, err = packageCVEs(ctx, tx, in.packages); err != nil {
		return in, err
	}
	var all []string
	for _, cs := range in.cves {
		all = append(all, cs...)
	}
	if in.kev, err = kevFor(ctx, tx, all); err != nil {
		return in, err
	}
	if in.scores, err = cveScores(ctx, tx, all); err != nil {
		return in, err
	}
	if in.controls, err = s.listControls(ctx, tx, false); err != nil {
		return in, err
	}
	if in.deferrals, err = activeDeferrals(ctx, tx, in.now); err != nil {
		return in, err
	}
	// Per package: the deployment still in flight, else the latest.
	drows, err := tx.Query(ctx, `
		select distinct on (package_id) `+depCols+` from patch_deployments
		where operation = 'install'
		order by package_id, (state in ('pending_approval','active','paused')) desc, created_at desc`)
	if err != nil {
		return in, err
	}
	var deps []Deployment
	for drows.Next() {
		d, err := scanDeployment(drows)
		if err != nil {
			drows.Close()
			return in, err
		}
		deps = append(deps, d)
	}
	drows.Close()
	if err := drows.Err(); err != nil {
		return in, err
	}
	in.deployments = map[string]Deployment{}
	for i := range deps {
		if err := s.fillCounts(ctx, tx, &deps[i]); err != nil {
			return in, err
		}
		in.deployments[deps[i].PackageID] = deps[i]
	}
	tenantID, _ := ctx.Value(tenantKey{}).(uuid.UUID)
	if s.detect != nil {
		in.present = func(e Endpoint, p Package) bool { return s.detect.Present(ctx, tenantID, e.EndpointID, p) }
	}
	// Load active exceptions (endpoint + group scope) and device group IDs.
	in.exceptions, in.groupExceptions, err = loadActiveExceptions(ctx, tx, tenantID, in.now)
	if err != nil {
		return in, err
	}
	in.endpointGroupIDs = map[string]string{}
	grows, err := tx.Query(ctx, `select id::text, device_group_id::text from devices where device_group_id is not null`)
	if err == nil {
		defer grows.Close()
		for grows.Next() {
			var did, gid string
			if err := grows.Scan(&did, &gid); err == nil {
				in.endpointGroupIDs[did] = gid
			}
		}
	}
	// Target facts the device page reads. The sweep writes lost_after_install
	// and a report writes failed; without this query both maps stay empty and
	// those two statuses never appear.
	in.lostTargets = map[string]bool{}
	in.failedTargets = map[string]bool{}
	in.driftTargets = map[string]bool{}
	trows, err := tx.Query(ctx, `
		select endpoint_id, state from patch_targets
		where state in ('lost_after_install', 'failed', 'drifted')`)
	if err != nil {
		return in, err
	}
	for trows.Next() {
		var ep, st string
		if err := trows.Scan(&ep, &st); err != nil {
			trows.Close()
			return in, err
		}
		switch st {
		case StateLostAfterInstall:
			in.lostTargets[ep] = true
		case StateFailed:
			in.failedTargets[ep] = true
		case StateDrifted:
			in.driftTargets[ep] = true
		}
	}
	trows.Close()
	if err := trows.Err(); err != nil {
		return in, err
	}
	// Load latest intel snapshot for out_of_support detection (G-15).
	var winJSON, appsJSON []byte
	var genAt string
	if err := tx.QueryRow(ctx, `
		select generated_at, windows, apps from patch_intel_snapshots
		order by imported_at desc limit 1`).Scan(&genAt, &winJSON, &appsJSON); err == nil {
		var doc intel.Doc
		doc.GeneratedAt = genAt
		_ = json.Unmarshal(winJSON, &doc.Windows)
		_ = json.Unmarshal(appsJSON, &doc.Apps)
		in.intel = intel.NewIndex(doc)
	}
	return in, nil
}

func packageDeadline(p Package, kevDue string, pol Policy) time.Time {
	var best time.Time
	if kevDue != "" {
		if t, err := time.Parse("2006-01-02", kevDue); err == nil {
			best = t.Add(24 * time.Hour)
		}
	}
	if sla := pol.DeadlineFor(p.Severity); sla > 0 {
		if base, ok := parseStamp(p.ReleaseDate); ok {
			d := base.Add(sla)
			if best.IsZero() || d.Before(best) {
				best = d
			}
		} else if len(p.ReleaseDate) >= 10 {
			if base, err := time.Parse("2006-01-02", p.ReleaseDate[:10]); err == nil {
				d := base.Add(sla)
				if best.IsZero() || d.Before(best) {
					best = d
				}
			}
		}
	}
	return best
}

func hasActiveException(epMap, grpMap map[string]map[string]PatchException, packageID, endpointID, groupID string) bool {
	for _, pkgKey := range []string{packageID, "", "*"} {
		if endpointID != "" {
			if m, ok := epMap[pkgKey]; ok {
				if _, hit := m[endpointID]; hit {
					return true
				}
			}
		}
		if groupID != "" {
			if m, ok := grpMap[pkgKey]; ok {
				if _, hit := m[groupID]; hit {
					return true
				}
			}
		}
	}
	return false
}

// loadActiveExceptions loads exceptions that have not expired, split by endpoint and group scope.
func loadActiveExceptions(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, now time.Time) (map[string]map[string]PatchException, map[string]map[string]PatchException, error) {
	rows, err := tx.Query(ctx, `
		select package_id, endpoint_id, id, scope, group_id, owner, reason, expires_at,
		       reinstall_on_expiry, alerted_at, created_by, created_at
		from patch_exceptions
		where tenant_id = $1 and expires_at > $2`, tenantID, now)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	epOut := map[string]map[string]PatchException{}
	grpOut := map[string]map[string]PatchException{}
	for rows.Next() {
		var e PatchException
		var gid *uuid.UUID
		var epID *string
		err := rows.Scan(&e.PackageID, &epID, &e.ID, &e.Scope, &gid, &e.Owner, &e.Reason, &e.ExpiresAt,
			&e.ReinstallOnExpiry, &e.AlertedAt, &e.CreatedBy, &e.CreatedAt)
		if err != nil {
			return nil, nil, err
		}
		if gid != nil {
			e.GroupID = gid.String()
		}
		if epID != nil {
			e.EndpointID = *epID
		}
		e.TenantID = tenantID
		if e.EndpointID != "" {
			if epOut[e.PackageID] == nil {
				epOut[e.PackageID] = map[string]PatchException{}
			}
			epOut[e.PackageID][e.EndpointID] = e
		}
		if e.Scope == string(ExceptionGroup) && e.GroupID != "" {
			if grpOut[e.PackageID] == nil {
				grpOut[e.PackageID] = map[string]PatchException{}
			}
			grpOut[e.PackageID][e.GroupID] = e
		}
	}
	return epOut, grpOut, rows.Err()
}

// PatchState computes the Patches page for a tenant, optionally for one
// device group.
func (s *Service) PatchState(ctx context.Context, tenantID uuid.UUID, group string) (PatchState, error) {
	var out PatchState
	ctx = context.WithValue(ctx, tenantKey{}, tenantID)
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		in, err := s.loadState(ctx, tx, strings.TrimSpace(group))
		if err != nil {
			return err
		}
		out = computeState(in)
		return nil
	})
	return out, err
}

// tenantKey carries the tenant into loadState for the detection hook.
type tenantKey struct{}

// Compliance is the tenant's patch compliance: the figure the Home card, the
// Patches page header and the needed report all show.
func (s *Service) Compliance(ctx context.Context, tenantID uuid.UUID, group string) (Compliance, error) {
	st, err := s.PatchState(ctx, tenantID, group)
	return st.Compliance, err
}

// NextWindow is the maintenance window that governs a device, written on
// that window's calendar.
type NextWindow struct {
	Name     string `json:"name,omitempty"`
	Timezone string `json:"timezone"`
	Open     bool   `json:"open"`
	At       string `json:"at"`
	Label    string `json:"label"`
}

// DevicePatchStatus is one device's patch state for the device page, with
// the patches it misses spelled out.
type DevicePatchStatus struct {
	DeviceState
	MissingPatches  []UpdateRow `json:"missing_patches"`
	ExceptedPatches []UpdateRow `json:"excepted_patches"`
	NextWindow      *NextWindow `json:"next_window,omitempty"`
	// Prestage are this device's pre-downloads of deployments still waiting
	// for approval ("Downloaded, waiting for approval"; prestage.go).
	Prestage []Prestage `json:"prestage"`
}

// DeviceStatus returns one device's patch state; ErrNotFound when the device
// is not in the tenant's fleet.
func (s *Service) DeviceStatus(ctx context.Context, tenantID uuid.UUID, endpointID string) (DevicePatchStatus, error) {
	st, err := s.PatchState(ctx, tenantID, "")
	if err != nil {
		return DevicePatchStatus{}, err
	}
	for _, d := range st.Devices {
		if d.EndpointID != endpointID {
			continue
		}
		out := DevicePatchStatus{DeviceState: d, MissingPatches: []UpdateRow{}, ExceptedPatches: []UpdateRow{}}
		for _, r := range st.Updates {
			if contains(d.Missing, r.PackageID) {
				out.MissingPatches = append(out.MissingPatches, r)
			}
			if contains(d.Excepted, r.PackageID) {
				out.ExceptedPatches = append(out.ExceptedPatches, r)
			}
		}
		if nw, nwErr := s.nextWindowFor(ctx, tenantID, endpointID); nwErr == nil && nw != nil {
			out.NextWindow = nw
		}
		out.Prestage, err = s.DevicePrestage(ctx, tenantID, endpointID)
		if err != nil {
			return DevicePatchStatus{}, err
		}
		return out, nil
	}
	// If the endpoint exists but is retired, surface DeviceRetired instead of 404 (G-15).
	var retiredEP DevicePatchStatus
	var foundRetired bool
	_ = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var host, osName, invAt, lastSeen, retReason string
		err := tx.QueryRow(ctx, `
			select hostname, os, inventory_at, last_seen, retired_reason
			from patch_endpoints where endpoint_id = $1 and retired_at <> ''`, endpointID).
			Scan(&host, &osName, &invAt, &lastSeen, &retReason)
		if err == nil {
			foundRetired = true
			reason := "device is retired"
			if retReason != "" {
				reason = "device retired: " + retReason
			}
			retiredEP = DevicePatchStatus{
				DeviceState: DeviceState{
					EndpointID: endpointID, Hostname: host, OS: osName,
					Groups: []string{}, Missing: []string{}, Excepted: []string{},
					InventoryAt: invAt, LastSeen: lastSeen,
					State: DeviceRetired, Reason: reason,
				},
				MissingPatches:  []UpdateRow{},
				ExceptedPatches: []UpdateRow{},
				Prestage:        []Prestage{},
			}
		}
		return nil
	})
	if foundRetired {
		return retiredEP, nil
	}
	return DevicePatchStatus{}, errf(ErrNotFound, "device %s", endpointID)
}
