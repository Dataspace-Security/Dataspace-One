package agentapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/discovery"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// neighborsPath is a network observer's neighbour report (PRD 33, 0418).
const neighborsPath = "/api/agent/v1/neighbors"

// maxNeighbors bounds one report: a /22 of hosts.
const maxNeighbors = 1024

// networkStaleAfter is how long a neighbour nobody has reported again stays
// in the estate.
const networkStaleAfter = 30 * 24 * time.Hour

// handleNeighbors stores what a network observer's operating system knows of
// its local network. Only a device an administrator designated may report;
// neighbours that are enrolled devices (by their reported address or name)
// are left out, as are broadcast, multicast and empty entries. The rest join
// the estate as machines from the source "network".
func (s *Server) handleNeighbors(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	on, err := s.db.IsNetworkObserver(r.Context(), device.TenantID, device.DeviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !on {
		writeError(w, http.StatusForbidden, "this device is not a network observer")
		return
	}
	var report protocol.NeighborReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(report.Neighbors) > maxNeighbors {
		report.Neighbors = report.Neighbors[:maxNeighbors]
	}
	ips, names, err := s.db.EnrolledAddresses(r.Context(), device.TenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	var found []discovery.Asset
	for _, n := range report.Neighbors {
		ip := net.ParseIP(strings.TrimSpace(n.IP))
		mac := discovery.NormalizeMAC(n.MAC)
		if ip == nil || mac == "" || !usefulNeighbor(ip, mac) {
			continue
		}
		if ips[ip.String()] || (n.Hostname != "" && names[discovery.HostKey(n.Hostname)]) {
			continue // an enrolled device
		}
		found = append(found, discovery.Asset{SourceRef: mac, Hostname: n.Hostname, IPAddress: ip.String(), MACAddress: mac})
	}
	now := time.Now().UTC()
	added, err := discovery.Record(r.Context(), s.db, s.notifier, device.TenantID, store.SourceNetwork, found, false, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	_ = s.db.PurgeStaleDiscovered(context.WithoutCancel(r.Context()), device.TenantID, store.SourceNetwork, now.Add(-networkStaleAfter))
	writeJSON(w, http.StatusOK, map[string]any{"stored": len(found), "new_without_agent": len(added)})
}

// usefulNeighbor drops what is not a machine: broadcast and multicast
// addresses and MACs, the unspecified address, and loopback.
func usefulNeighbor(ip net.IP, mac string) bool {
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return false
	}
	switch {
	case mac == "ff:ff:ff:ff:ff:ff", mac == "00:00:00:00:00:00",
		strings.HasPrefix(mac, "01:00:5e:"), strings.HasPrefix(mac, "33:33:"):
		return false
	}
	return true
}
