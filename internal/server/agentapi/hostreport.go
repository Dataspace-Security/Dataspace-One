package agentapi

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// maxHostReportBytes bounds one host report: a thousand launches with long
// paths, two thousand connections.
const maxHostReportBytes = 2 << 20

// handleHostReport takes a device's periodic host report (0570): its local
// administrators, launches, app-control enforcement status and, on a
// server, listening ports and connections. Each part is taken only while
// the server still asks for it -- app control on for the first three, the
// device tagged server for the network -- so a device that has not yet
// fetched a newer ops document cannot keep sending what was switched off.
func (s *Server) handleHostReport(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	var rep protocol.HostReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHostReportBytes)).Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(rep.Admins) > protocol.HostReportMaxAdmins || len(rep.Launches) > protocol.HostReportMaxLaunches ||
		len(rep.Listeners) > protocol.HostReportMaxListeners || len(rep.Connections) > protocol.HostReportMaxConnections {
		writeError(w, http.StatusRequestEntityTooLarge, "too many items in one report")
		return
	}
	ctx := r.Context()
	c, err := s.db.GetTenantCapability(ctx, device.TenantID, protocol.CapabilityAppControl)
	if err != nil {
		s.log.Error("host report capability", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	tag, err := s.db.RemoteTagFor(ctx, device.TenantID, device.DeviceID)
	if err != nil {
		s.log.Error("host report tag", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !c.Enabled {
		rep.Admins, rep.AdminsKnown, rep.Launches, rep.Enforcement = nil, false, nil, nil
	}
	if tag != "server" {
		rep.Listeners, rep.Connections, rep.NetworkKnown = nil, nil, false
	}
	if why := cleanHostReport(&rep); why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	res, err := s.db.RecordHostReport(ctx, device.TenantID, device.DeviceID, rep, time.Now().UTC())
	if err != nil {
		s.log.Error("host report", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if len(res.AdminsAdded) > 0 || len(res.AdminsRemoved) > 0 {
		s.log.Info("local administrators changed", "device_id", device.DeviceID,
			"added", len(res.AdminsAdded), "removed", len(res.AdminsRemoved))
	}
	w.WriteHeader(http.StatusNoContent)
}

// cleanHostReport checks every field the database stores, so a bad value is
// a 400 naming it rather than a constraint error.
func cleanHostReport(rep *protocol.HostReport) string {
	text := func(v string, max int) bool {
		return utf8.ValidString(v) && len(v) <= max && !strings.ContainsRune(v, 0)
	}
	for _, a := range rep.Admins {
		if a.Account == "" || !text(a.Account, 300) || !text(a.Group, 100) {
			return "an administrator account is empty or too long"
		}
	}
	kinds := map[string]bool{protocol.LaunchLearned: true, protocol.LaunchPrivileged: true, protocol.LaunchPortable: true}
	for i := range rep.Launches {
		l := &rep.Launches[i]
		l.SHA256 = strings.ToLower(l.SHA256)
		switch {
		case !kinds[l.Kind]:
			return "unknown launch kind"
		case l.Path == "" || !text(l.Path, 1024) || !text(l.Parent, 1024):
			return "a launch path is empty or too long"
		case l.SHA256 != "" && !isHex64(l.SHA256):
			return "a launch hash is not a SHA-256"
		case !text(l.Publisher, 300) || !text(l.TeamID, 40) || !text(l.Package, 200) || !text(l.User, 300):
			return "a launch field is too long"
		case l.Count < 1 || l.Count > 1_000_000:
			return "a launch count is out of range"
		case l.FirstSeen.IsZero() || l.LastSeen.Before(l.FirstSeen):
			return "a launch has no time"
		}
	}
	for _, l := range rep.Listeners {
		if l.Port < 1 || l.Port > 65535 || (l.Address != "" && net.ParseIP(l.Address) == nil) {
			return "a listener is malformed"
		}
	}
	for _, c := range rep.Connections {
		if c.RemotePort < 1 || c.RemotePort > 65535 || net.ParseIP(c.RemoteIP) == nil {
			return "a connection is malformed"
		}
	}
	if e := rep.Enforcement; e != nil {
		switch e.Method {
		case protocol.EnforceExecGate, protocol.EnforceTerminate, protocol.EnforceNone:
		default:
			return "unknown enforcement method"
		}
		if len(e.Detail) > 2000 {
			e.Detail = e.Detail[:2000]
		}
		if n := e.Native; n != nil {
			if len(n.Detail) > 1000 {
				n.Detail = n.Detail[:1000]
			}
			if len(n.NotExpressed) > 100 {
				n.NotExpressed = n.NotExpressed[:100]
			}
		}
	}
	return ""
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
