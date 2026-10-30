package api

import (
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// ContentInfo describes the detector content pack this deployment distributes.
// Zero means none, which is the built-in detector set.
type ContentInfo struct {
	Version  int       `json:"version"`
	Released time.Time `json:"released,omitzero"`
	Notes    string    `json:"notes,omitempty"`
	// Detectors is every detector id the agents will run: the built-in set, or
	// the pack's when one is loaded. A policy naming any other id is refused,
	// and the console offers exactly these.
	Detectors []string `json:"detectors,omitempty"`
	// ConfidenceCeilings is the most confidence each detector can report. A
	// policy minimum above it can never be met, so one is refused, and the
	// policy editor says why before saving.
	ConfidenceCeilings map[string]float64 `json:"confidence_ceilings,omitempty"`
}

// handleGetContent reports the detection content this deployment distributes and
// what the fleet is actually running.
//
// The two halves are the point. "We shipped pack 12" is a fact about a file on
// the control plane; "the fleet is on pack 12" is a fact about several thousand
// laptops, and only the second one answers the question anybody is asking after
// applying an update. Until these were counted, the control plane knew what it
// was sending and had no idea what anything was using.
//
// Readable by every authenticated role. It is a fleet health number, and the
// person who notices that forty devices refused a content pack should not have
// to be an administrator.
func (s *Server) handleGetContent(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	fleet, err := s.db.ContentStatus(r.Context(), tenantID, s.content.Version)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	body := map[string]any{
		"distributing": s.content,
		"fleet": map[string]any{
			"reporting":  fleet.Reporting,
			"on_version": fleet.OnVersion,
			"behind":     fleet.Behind,
			"rejected":   fleet.Rejected,
		},
	}

	// The devices themselves, but only when there are rejections and only a
	// capped list. A count tells an operator something is wrong; the hostnames
	// tell them whether it is one bad copy or a pattern, which is the whole
	// difference between a shrug and an incident.
	if fleet.Rejected > 0 {
		devices, err := s.db.DevicesRejectingContent(r.Context(), tenantID, 50)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		names := make([]string, 0, len(devices))
		for _, d := range devices {
			names = append(names, d.Hostname)
		}
		body["rejecting"] = names
	}

	writeJSON(w, r, http.StatusOK, body)
}

// handleEnforcementCapability reports whether the fleet can actually block.
//
// Separate from the kill switch, which says whether the deployment is *willing*
// to enforce. This says whether the endpoints are *able* to, and the two have
// been reported as one thing for as long as the product has existed: the agent
// has always sent shim health on the heartbeat and the handler always dropped
// it.
//
// Readable by every authenticated role. A fleet that has stopped blocking is not
// an administrative detail.
func (s *Server) handleEnforcementCapability(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	state, err := s.db.EnforcementState(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	body := map[string]any{
		"in_enforce": state.InEnforce,
		"blocking":   state.Blocking,
		"silent":     state.Silent,
		"monitoring": state.Monitoring,
	}
	if state.Silent > 0 {
		devices, err := s.db.DevicesNotEnforcing(r.Context(), tenantID, 50)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		names := make([]string, 0, len(devices))
		for _, d := range devices {
			names = append(names, d.Hostname)
		}
		body["not_blocking"] = names
	}
	writeJSON(w, r, http.StatusOK, body)
}
