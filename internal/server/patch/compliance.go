package patch

import (
	"context"
	"sort"
	"strings"
	"time"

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

// Device states.
const (
	DeviceCompliant = "compliant"
	DeviceMissing   = "missing"
	DeviceUnknown   = "unknown"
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
	InventoryAt        string   `json:"inventory_at,omitempty"`
	LastSeen           string   `json:"last_seen,omitempty"`
	RebootPending      bool     `json:"reboot_pending"`
	RebootPendingSince string   `json:"reboot_pending_since,omitempty"`
	RebootDeferrals    int      `json:"reboot_deferrals"`
	RebootForcedAt     string   `json:"reboot_forced_at,omitempty"`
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
	Status string `json:"status"`
	// OS is the operating system the package applies to, from its signed
	// manifest's applicability: windows, macos or linux; empty when the
	// manifest names none (gaps-p7).
	OS string `json:"os,omitempty"`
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
	endpoints    []Endpoint
	notReporting []notReporting
	packages     []Package // quarantined and approved
	cves         map[string][]string
	kev          map[string]KEVEntry
	controls     []CompensatingControl
	deferrals    map[string]Deferral
	deployments  map[string]Deployment // per package: the active one, else the latest
	group        string
	now          time.Time
	// present is the optional detection hook (hooks.go).
	present func(e Endpoint, p Package) bool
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
		for _, c := range cves {
			if k, ok := in.kev[c]; ok {
				r.KEV = append(r.KEV, k)
				if k.DueDate != "" && (r.KEVDue == "" || k.DueDate < r.KEVDue) {
					r.KEVDue = k.DueDate
				}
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
		invAt, hasInv := parseStamp(e.InventoryAt)
		fresh := hasInv && in.now.Sub(invAt) <= FreshnessWindow
		osF := osFacts(e.OSVersion, e.Build)
		osF.Arch = e.Arch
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
			r.Missing++
			for _, g := range e.Groups {
				rowGroups[i][g] = true
			}
			if p.State == "approved" {
				ds.Missing = append(ds.Missing, p.PackageID)
			}
		}
		switch {
		case !hasInv:
			ds.State, ds.Reason = DeviceUnknown, "no software inventory reported yet"
		case !fresh:
			ds.State, ds.Reason = DeviceUnknown, "the last software inventory is more than 3 days old"
		case len(ds.Missing) > 0:
			ds.State, ds.Reason = DeviceMissing, "missing approved patches"
		default:
			ds.State, ds.Reason = DeviceCompliant, "every approved patch that applies is installed"
			if len(ds.Excepted) > 0 {
				ds.Reason = "compliant with compensating controls standing in for some patches"
			}
		}
		c.Total++
		switch ds.State {
		case DeviceCompliant:
			c.Compliant++
			if len(ds.Excepted) > 0 {
				c.Excepted++
			}
		case DeviceMissing:
			c.Missing++
		default:
			c.Unknown++
		}
		if fresh && ds.RebootPending {
			c.RebootPending++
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
			FleetRing: -1, State: DeviceUnknown, Reason: "has never reported patch state", Missing: []string{}, Excepted: []string{}})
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
	if s.detect != nil {
		tenantID, _ := ctx.Value(tenantKey{}).(uuid.UUID)
		in.present = func(e Endpoint, p Package) bool { return s.detect.Present(ctx, tenantID, e.EndpointID, p) }
	}
	return in, nil
}

// tenantKey carries the tenant into loadState for the detection hook.
type tenantKey struct{}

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

// Compliance is the tenant's patch compliance: the figure the Home card, the
// Patches page header and the needed report all show.
func (s *Service) Compliance(ctx context.Context, tenantID uuid.UUID, group string) (Compliance, error) {
	st, err := s.PatchState(ctx, tenantID, group)
	return st.Compliance, err
}

// DevicePatchStatus is one device's patch state for the device page, with
// the patches it misses spelled out.
type DevicePatchStatus struct {
	DeviceState
	MissingPatches  []UpdateRow `json:"missing_patches"`
	ExceptedPatches []UpdateRow `json:"excepted_patches"`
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
		return out, nil
	}
	return DevicePatchStatus{}, errf(ErrNotFound, "device %s", endpointID)
}
