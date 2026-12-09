package agentapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/discovery"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// networkScanStaleAfter is how long a machine no scan has found again stays
// in the estate.
const networkScanStaleAfter = 30 * 24 * time.Hour

// handleNetworkScan stores one run of a designated scanner (PRD 33, 0480).
//
// Accepted only from a device that is a designated scanner while the
// workspace's network_scan switch is on: a device that was never designated
// cannot fill the estate with invented machines, any more than it could
// scan. The report is held to the limits the agent enforces -- private /22s
// at most, NetworkScanMaxAddresses in all -- and every host must lie inside
// a subnet the report claims to have scanned; anything else is dropped, not
// stored. Machines that are enrolled devices (by reported address or name)
// are left out; the rest join the estate as source "network_scan".
func (s *Server) handleNetworkScan(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	ctx := r.Context()
	scanner, err := s.db.IsNetworkScanner(ctx, device.TenantID, device.DeviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	capOn, err := s.db.GetTenantCapability(ctx, device.TenantID, protocol.CapabilityNetworkScan)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !scanner || !capOn.Enabled {
		writeError(w, http.StatusForbidden, "this device is not a network scanner")
		return
	}
	var rep protocol.NetworkScanReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	subnets, ok := checkScanSubnets(rep.Subnets)
	if !ok {
		writeError(w, http.StatusBadRequest, "the report names a subnet outside the scan limits")
		return
	}
	ips, names, err := s.db.EnrolledAddresses(ctx, device.TenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	found := scannedAssets(rep.Hosts, subnets, ips, names)
	now := time.Now().UTC()
	added, err := discovery.Record(ctx, s.db, s.notifier, device.TenantID, store.SourceNetworkScan, found, false, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	_ = s.db.PurgeStaleDiscovered(context.WithoutCancel(ctx), device.TenantID, store.SourceNetworkScan, now.Add(-networkScanStaleAfter))
	started, finished := clampTime(rep.StartedAt, now), clampTime(rep.FinishedAt, now)
	if finished.Before(started) {
		finished = started
	}
	probed := rep.Probed
	if probed < 0 || probed > protocol.NetworkScanMaxAddresses {
		probed = protocol.NetworkScanMaxAddresses
	}
	scanned := make([]string, len(subnets))
	for i, p := range subnets {
		scanned[i] = p.String()
	}
	if err := s.db.RecordNetworkScan(ctx, device.TenantID, store.NetworkScan{
		DeviceID: device.DeviceID, StartedAt: started, FinishedAt: finished, ReceivedAt: now,
		Subnets: scanned, Probed: probed, Found: len(found), NewWithoutAgent: len(added),
		ICMP: rep.ICMP, Error: clipString(rep.Error, 500),
	}); err != nil {
		s.log.Warn("network scan: could not record the run", "err", err, "device_id", device.DeviceID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"stored": len(found), "new_without_agent": len(added)})
}

// checkScanSubnets parses a report's subnets and holds them to the scan
// limits: each private IPv4 and no wider than a /22, at most
// NetworkScanMaxAddresses together, no duplicates.
func checkScanSubnets(in []string) ([]netip.Prefix, bool) {
	var out []netip.Prefix
	total := 0
	for _, s := range in {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || p != p.Masked() || !protocol.ScanAllowedPrefix(p) || slices.Contains(out, p) {
			return nil, false
		}
		total += protocol.PrefixSize(p)
		if total > protocol.NetworkScanMaxAddresses {
			return nil, false
		}
		out = append(out, p)
	}
	return out, true
}

// scannedAssets turns a run's hosts into discovered machines: inside a
// scanned subnet, not an enrolled device, at most one per address, with an OS
// guessed from the open ports.
func scannedAssets(hosts []protocol.ScannedHost, subnets []netip.Prefix, ips, names map[string]bool) []discovery.Asset {
	var out []discovery.Asset
	seen := map[netip.Addr]bool{}
	for _, h := range hosts {
		if len(out) >= protocol.NetworkScanMaxAddresses {
			break
		}
		a, err := netip.ParseAddr(strings.TrimSpace(h.IP))
		if err != nil || seen[a] {
			continue
		}
		in := false
		for _, p := range subnets {
			if p.Contains(a) {
				in = true
				break
			}
		}
		if !in {
			continue
		}
		seen[a] = true
		mac := discovery.NormalizeMAC(h.MAC)
		if mac != "" && !usefulNeighbor(net.IP(a.AsSlice()), mac) {
			continue
		}
		if ips[a.String()] || (h.Hostname != "" && names[discovery.HostKey(h.Hostname)]) {
			continue // an enrolled device
		}
		// A machine is kept by its MAC (stable across DHCP renewals) or its
		// name. On the scanner's own segment the sweep ARP-resolves whatever
		// answered, so one with neither is an oddity the estate could not
		// group or match anyway, and is left out.
		if mac == "" && discovery.HostKey(h.Hostname) == "" {
			continue
		}
		ref := mac
		if ref == "" {
			ref = discovery.HostKey(h.Hostname)
		}
		out = append(out, discovery.Asset{SourceRef: ref, Hostname: h.Hostname, IPAddress: a.String(),
			MACAddress: mac, OS: GuessOS(h.OpenPorts)})
	}
	return out
}

// GuessOS reads an OS family off the management ports that answered. A hint
// for the coverage breakdown, not a fingerprint: RPC or WinRM or RDP is
// Windows, AFP is a Mac, SSH alone is most likely Linux (or a network device).
func GuessOS(ports []int) string {
	has := func(p int) bool { return slices.Contains(ports, p) }
	switch {
	case has(135) || has(5985) || has(3389):
		return "Windows"
	case has(548):
		return "macOS"
	case has(445) && !has(22):
		return "Windows"
	case has(22):
		return "Linux"
	}
	return ""
}

// clampTime keeps an agent-reported time within the last day of now: a
// wrong device clock must not show a scan from 1970 or next year.
func clampTime(t, now time.Time) time.Time {
	if t.IsZero() || t.After(now) || now.Sub(t) > 24*time.Hour {
		return now
	}
	return t.UTC()
}
