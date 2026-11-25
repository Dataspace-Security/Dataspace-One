package api

import (
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/home"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// handleHome is the one place "how protected is this tenant, and why not"
// is answered for the Home and Devices screens. It gathers each fact from
// the store -- heartbeats, the published bundles, the emergency stop, the
// summary counts -- and hands them to home.Compute, so the word "Protected"
// means the same thing on every screen instead of being approximated in
// the browser over whatever page of rows it happens to hold.
//
// Not admin-gated: a read of the fleet's posture, served to whoever is
// signed in, exactly like the coverage gaps.
func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	ctx := r.Context()
	now := time.Now()

	devices, err := s.db.DeviceCoverageStates(ctx, tenantID, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	stop, err := s.db.Enforcement(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	summary, err := s.db.GetSummary(ctx, tenantID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	heads, err := s.db.LatestBundlePerScope(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// A scope is "live" when its newest bundle carries at least one enabled
	// policy. The compile only ships enabled policies, so the recorded
	// PolicyCount is the whole fact -- no manifest read. A device in a group
	// is reached by the tenant-wide bundle and by that group's bundle.
	tenantLive := false
	groupLive := map[string]bool{}
	for _, b := range heads {
		if b.DeviceGroupID == nil {
			tenantLive = tenantLive || b.PolicyCount > 0
		} else {
			groupLive[b.DeviceGroupID.String()] = b.PolicyCount > 0
		}
	}
	hasPolicy := func(d store.DeviceCoverage) bool {
		if d.DeviceGroupID != nil {
			return groupLive[d.DeviceGroupID.String()] || tenantLive
		}
		return tenantLive
	}

	in := home.Input{
		Devices:               make([]home.Device, 0, len(devices)),
		EmergencyStop:         stop.Disabled,
		Now:                   now,
		EventsEnforcedDay:     summary.EventsEnforcedDay,
		IncidentsOpen:         summary.IncidentsOpen,
		IncidentsOverdue:      summary.IncidentsOverdue,
		IncidentsResolvedWeek: summary.IncidentsResolvedWeek,
		PoliciesEnabled:       summary.PoliciesEnabled,
		BundleVersion:         summary.BundleVersion,
	}
	for _, d := range devices {
		in.Devices = append(in.Devices, home.Device{
			ID: d.ID, Hostname: d.Hostname, OS: d.OS, Mode: d.Mode,
			LastSeenAt: d.LastSeenAt, EnrolledAt: d.EnrolledAt, HasPolicy: hasPolicy(d),
			Uninstalled: d.Uninstalled, Quarantined: d.Quarantined,
		})
	}
	writeJSON(w, r, http.StatusOK, home.Compute(in))
}
