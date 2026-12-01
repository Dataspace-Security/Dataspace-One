package api

import (
	"context"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/home"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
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
	now := time.Now()
	h, err := s.computeHome(r.Context(), tenantID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pipe, err := s.db.PipelineFacts(r.Context(), tenantID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	h.Pipeline = &home.Pipeline{
		DatasetDropped:   pipe.DatasetDropped,
		VerdictTimeouts:  pipe.VerdictTimeouts,
		VerdictOverloads: pipe.VerdictOverloads,
		SpoolDepth:       pipe.SpoolDepth,
		SpoolingDevices:  pipe.SpoolingDevices,
		IngestSaturated:  pipe.IngestSaturated,
	}
	writeJSON(w, r, http.StatusOK, h)
}

// computeHome gathers the facts and runs home.Compute. Shared with the
// posture score (overview_p1.go), whose "Devices protected" part must be the
// very figure Home shows.
func (s *Server) computeHome(ctx context.Context, tenantID uuid.UUID, now time.Time) (home.Home, error) {
	devices, err := s.db.DeviceCoverageStates(ctx, tenantID, nil)
	if err != nil {
		return home.Home{}, err
	}
	stop, err := s.db.Enforcement(ctx, tenantID)
	if err != nil {
		return home.Home{}, err
	}
	summary, err := s.db.GetSummary(ctx, tenantID, now)
	if err != nil {
		return home.Home{}, err
	}
	heads, err := s.db.LatestBundlePerScope(ctx, tenantID)
	if err != nil {
		return home.Home{}, err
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
	return home.Compute(in), nil
}
