package agentapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// vulnCataloguePath is the signed catalogue. The agent verifies it with the
// policy signing key and keeps the last copy that verified.
const vulnCataloguePath = "/api/agent/v1/vuln-catalogue"

// vulnFindingsPath replaces this device's findings. The device id comes from
// the certificate.
const vulnFindingsPath = "/api/agent/v1/vuln-findings"

func (s *Server) handleVulnCatalogue(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	_, payload, sig, err := s.db.VulnCatalogue(r.Context(), device.TenantID)
	if errors.Is(err, store.ErrNoVulnCatalogue) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		s.log.Error("read vulnerability catalogue", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, protocol.SignVulnCatalogue(payload, sig))
}

func (s *Server) handleVulnFindings(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	var report protocol.VulnFindingReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(report.Findings) > 2000 {
		writeError(w, http.StatusRequestEntityTooLarge, "too many findings")
		return
	}
	items := make([]store.IncomingVulnFinding, 0, len(report.Findings))
	for _, f := range report.Findings {
		items = append(items, store.IncomingVulnFinding{
			Product: strings.TrimSpace(f.Product),
			Version: strings.TrimSpace(f.Version),
			CVE:     strings.TrimSpace(f.CVE),
			Title:   strings.TrimSpace(f.Title),
		})
	}
	if err := s.db.ReplaceVulnFindings(r.Context(), device.TenantID, device.DeviceID, time.Now().UTC(), items); err != nil {
		s.log.Error("store vulnerability findings", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"accepted": len(items)})
}
