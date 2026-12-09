package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// PUT /api/v1/devices/{id}/network-scanner {"on": true|false}: designate a
// device to actively scan the subnets it is on (PRD 33, 0480). Needs
// network_scan.manage, the owner's alone by default; the device scans only
// while the workspace's network_scan capability is on as well, and learns
// both from its signed ops document.
func (s *Server) handleSetNetworkScanner(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.NetworkScanManage)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	var in struct {
		On bool `json:"on"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := s.db.SetNetworkScanner(r.Context(), p.TenantID, deviceID, in.On); errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "device.network_scanner", "device", deviceID.String(), map[string]any{"on": in.On})
	writeJSON(w, r, http.StatusOK, map[string]any{"network_scanner": in.On})
}

// GET /api/v1/discovery/network-scanners (admin): the designated scanners,
// each with its last run, whether the workspace switch is on, and whether
// the caller may designate.
func (s *Server) handleListNetworkScanners(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	out, err := s.db.ListNetworkScanners(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.db.GetTenantCapability(r.Context(), p.TenantID, protocol.CapabilityNetworkScan)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	opts := itops.NetworkScanOptionsOf(c.Options)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"enabled": c.Enabled, "interval_hours": opts.IntervalHours, "rate_per_second": opts.RatePerSecond,
		"ports": protocol.NetworkScanPorts, "max_prefix": protocol.NetworkScanMaxPrefix,
		"can_designate": set.Has(rbac.NetworkScanManage),
		"scanners":      out,
	})
}
