package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/coverage"
	"github.com/dataspace-security/dssone/internal/server/discovery"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// PRD 33: unmanaged device discovery and coverage.
//
//	GET  /api/v1/discovery/estate              coverage of everything known
//	GET  /api/v1/discovery/assets              discovered machines (?unmanaged=1&source=&state=)
//	GET  /api/v1/discovery/unmanaged.csv       machines with no agent, for SCCM/GPO/Intune targeting
//	POST /api/v1/discovery/import              a CSV inventory export (?replace=1)
//	POST /api/v1/discovery/assets/{id}/state   deploy requested, dismissed, or back to new

// recordDiscovered stores a source's machines and tells the workspace about
// new ones with no agent (discovery.Record), logging a failure: a read that
// produced the machines has already done its own work.
func (s *Server) recordDiscovered(r *http.Request, tenantID uuid.UUID, source string, found []discovery.Asset, replace bool) ([]store.DiscoveredAsset, error) {
	added, err := discovery.Record(r.Context(), s.db, s.notify, tenantID, source, found, replace, time.Now().UTC())
	if err != nil {
		s.log.Warn("discovery: could not store a source's machines", "source", source, "err", err)
	}
	return added, err
}

// handleDiscoveryEstate is the coverage headline: known, protected, no agent,
// unhealthy, and the percentages, overall and by OS, department and location.
func (s *Server) handleDiscoveryEstate(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	estate, err := s.db.Estate(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	settings, err := s.db.CoverageSettings(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	devices, err := s.db.DeviceCoverageStates(r.Context(), tenantID, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now, opt := time.Now(), coverage.OptionsFor(settings)
	unhealthy := make(map[uuid.UUID]bool)
	for _, d := range devices {
		if len(coverage.Actionable(coverage.Derive(d, now, opt))) > 0 {
			unhealthy[d.ID] = true
		}
	}
	writeJSON(w, r, http.StatusOK, discovery.Summarize(estate, unhealthy))
}

func (s *Server) handleListDiscovered(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	q := r.URL.Query()
	rows, err := s.db.ListDiscovered(r.Context(), tenantID, store.DiscoveredFilter{
		Unmanaged: q.Get("unmanaged") == "1" || q.Get("unmanaged") == "true",
		Source:    q.Get("source"), State: q.Get("state"),
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.DiscoveredAsset{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"assets": rows})
}

// handleExportUnmanaged is the machines with no agent as CSV, one per host:
// the list an administrator hands to SCCM, a GPO or Intune to deploy to.
func (s *Server) handleExportUnmanaged(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	rows, err := s.db.ListDiscovered(r.Context(), p.TenantID, store.DiscoveredFilter{Unmanaged: true})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="machines-without-agent.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"hostname", "os", "ip_address", "mac_address", "department", "location", "source", "state", "first_seen"})
	seen := map[string]bool{}
	for _, a := range rows {
		key := a.HostKey
		if key == "" {
			key = "mac:" + a.MACAddress
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		_ = cw.Write([]string{csvSafe(a.Hostname), csvSafe(a.OS), a.IPAddress, a.MACAddress, csvSafe(a.Department),
			csvSafe(a.Location), a.Source, a.State, a.FirstSeenAt.Format(time.RFC3339)})
	}
	cw.Flush()
	s.auditOn(r, p, "discovery.export", "discovery", p.TenantID.String(), map[string]any{"count": len(seen)})
}

// handleImportDiscovery stores a CSV inventory export: Get-ADComputer, an
// SCCM collection, DHCP leases, a CMDB. ?replace=1 makes the import the
// whole list (machines from earlier imports it does not name are removed).
func (s *Server) handleImportDiscovery(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	body := http.MaxBytesReader(w, r.Body, 64<<20)
	assets, skipped, err := discovery.ParseCSV(body)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	replace := r.URL.Query().Get("replace") == "1" || r.URL.Query().Get("replace") == "true"
	added, err := s.recordDiscovered(r, p.TenantID, store.SourceCSV, assets, replace)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "discovery.import", "discovery", p.TenantID.String(), map[string]any{
		"machines": len(assets), "skipped": skipped, "new_without_agent": len(added), "replace": replace,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"imported": len(assets), "skipped": skipped, "new_without_agent": len(added),
	})
}

// handleImportDHCP stores a DHCP server's leases as the source "dhcp": an ISC
// dhcpd.leases file, a Windows Export-DhcpServer -Leases XML, or a
// Get-DhcpServerv4Lease CSV (discovery.ParseDHCP tells which). ?replace=1
// makes the file the DHCP source's whole list.
func (s *Server) handleImportDHCP(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	body := http.MaxBytesReader(w, r.Body, discovery.MaxDHCPBytes)
	assets, skipped, format, err := discovery.ParseDHCP(body)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	replace := r.URL.Query().Get("replace") == "1" || r.URL.Query().Get("replace") == "true"
	added, err := s.recordDiscovered(r, p.TenantID, store.SourceDHCP, assets, replace)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "discovery.import_dhcp", "discovery", p.TenantID.String(), map[string]any{
		"machines": len(assets), "skipped": skipped, "new_without_agent": len(added), "replace": replace, "format": format,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"imported": len(assets), "skipped": skipped, "new_without_agent": len(added), "format": format,
	})
}

func (s *Server) handleSetDiscoveredState(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed asset id")
		return
	}
	var req struct {
		State  string `json:"state"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	by := p.UserID
	n, err := s.db.SetDiscoveredState(r.Context(), p.TenantID, id, req.State, req.Reason, &by, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrAssetNotFound):
		writeError(w, r, http.StatusNotFound, "no such machine")
		return
	case err != nil && strings.HasPrefix(err.Error(), "store: "):
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "store: "))
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "discovery.state", "discovered_asset", id.String(), map[string]any{
		"state": req.State, "reason": req.Reason, "rows": n,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"updated": n})
}
