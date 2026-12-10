package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// India readiness (PRD 49): the CERT-In incident report export and the
// product-side checks the India evidence pack (docs/compliance/
// INDIA_READINESS.md) points at.

// logRetentionDays is the shortest window of the logs CERT-In can ask for:
// device events and the log lake (the audit log is never purged).
func (s *Server) logRetentionDays(r *http.Request, tenantID uuid.UUID) (int, error) {
	rs, err := s.db.RetentionSettingsFor(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoRetentionSettings) {
		rs = retention.Defaults
	} else if err != nil {
		return 0, err
	}
	return min(rs.EventDays, rs.LakeDays), nil
}

// handleCERTInReport drafts the CERT-In report for one incident:
// ?format=json (default) or text.
func (s *Server) handleCERTInReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	incidentID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return
	}
	inc, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	events, err := s.db.ListEvents(r.Context(), p.TenantID, store.EventFilter{IncidentID: &incidentID, Limit: 500})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var hostname, osName string
	if inc.DeviceID != nil {
		hostname = s.db.DeviceHostname(r.Context(), p.TenantID, *inc.DeviceID)
		if d, err := s.db.DeviceByID(r.Context(), p.TenantID, *inc.DeviceID); err == nil {
			osName = strings.TrimSpace(d.OS + " " + d.OSVersion)
		}
	}
	var actions []string
	if hist, err := s.db.IncidentStatusHistory(r.Context(), p.TenantID, incidentID); err == nil {
		for _, h := range hist {
			a := fmt.Sprintf("%s: status %s -> %s by %s", h.CreatedAt.UTC().Format(time.RFC3339), h.FromStatus, h.ToStatus, h.Actor)
			if h.Reason != "" {
				a += " (" + h.Reason + ")"
			}
			actions = append(actions, a)
		}
	}
	days, err := s.logRetentionDays(r, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rep := compliance.BuildCERTInReport(tenant, inc, hostname, osName, events, actions, days, time.Now())
	s.auditOn(r, p, "incident.cert_in_report", "incident", incidentID.String(), nil)
	if r.URL.Query().Get("format") == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cert-in-report-%s.txt"`, incidentID))
		if err := compliance.WriteCERTInText(w, rep); err != nil {
			s.log.Error("CERT-In report failed mid-write", "err", err)
		}
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cert-in-report-%s.json"`, incidentID))
	writeJSON(w, r, http.StatusOK, rep)
}

// indianRegion reports whether a region label is in India: AWS ap-south-1
// (Mumbai) and ap-south-2 (Hyderabad), GCP asia-south1/2, Azure's India
// regions, or a deployment's own label naming India.
func indianRegion(r string) bool {
	r = strings.ToLower(r)
	switch r {
	case "ap-south-1", "ap-south-2", "asia-south1", "asia-south2", "centralindia", "southindia", "westindia", "jioindiawest", "jioindiacentral":
		return true
	}
	return strings.Contains(r, "india") || strings.HasPrefix(r, "in-")
}

type readinessCheck struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// handleIndiaReadiness runs the product-side checks of the India evidence
// pack for this workspace.
func (s *Server) handleIndiaReadiness(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	tenantID := p.TenantID
	pin, err := s.db.DataResidency(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	days, err := s.logRetentionDays(r, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	regions, err := s.db.ListDistributionRegions(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	regionsOK, regionDetail := true, "no distribution regions are configured; packages come from the site or the server"
	for _, rg := range regions {
		regionDetail = "every distribution region is in India"
		if !indianRegion(rg.Region) {
			regionsOK, regionDetail = false, "distribution region "+rg.Region+" is outside India"
			break
		}
	}
	checks := []readinessCheck{
		{"data_localisation", "Workspace data is pinned to an Indian region", indianRegion(pin),
			map[bool]string{true: "data residency pin: " + pin, false: "data residency pin is " + map[bool]string{true: "not set", false: pin}[pin == ""] + "; ask the platform operator to pin an Indian region"}[indianRegion(pin)]},
		{"log_retention_180", "Logs are kept for at least 180 days (CERT-In directions, 2022)", days >= 180,
			fmt.Sprintf("device events and the log lake are kept for %d days; the audit log is never purged", days)},
		{"distribution_in_india", "Package distribution stays in India", regionsOK, regionDetail},
		{"cert_in_export", "Incidents export in the CERT-In reporting format", true,
			"Incidents > an incident > CERT-In report; the six-hour reporting deadline is shown on it"},
	}
	ready := true
	for _, c := range checks {
		ready = ready && c.Passed
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"checks": checks, "ready": ready,
		"evidence_pack": "docs/compliance/INDIA_READINESS.md"})
}
