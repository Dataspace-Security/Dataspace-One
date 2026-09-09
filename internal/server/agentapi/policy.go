package agentapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dlp/internal/server/bundle"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
	"github.com/google/uuid"
)

// longPollTimeout bounds how long a policy request is held open.
//
// Five minutes, per docs/AGENT_PROTOCOL.md §2. Long-polling rather than
// websockets because it survives every corporate proxy and needs no sticky
// sessions, and five minutes of worst-case latency sits well inside the
// fifteen-minute fleet distribution target.
const longPollTimeout = 5 * time.Minute

// SetPollTimeout overrides how long a policy request is held open.
//
// Deployments behind a load balancer that caps idle connections need this below
// that cap, or every long-poll ends as a connection reset in the agent's logs
// instead of a clean 204.
func (s *Server) SetPollTimeout(d time.Duration) {
	if d > 0 {
		s.pollTimeout = d
	}
}

func (s *Server) pollFor() time.Duration {
	if s.pollTimeout > 0 {
		return s.pollTimeout
	}
	return longPollTimeout
}

// handlePolicy returns the newest bundle for the calling device, holding the
// connection open until one exists that is newer than the version it holds.
func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.bundles == nil {
		writeError(w, http.StatusServiceUnavailable, "policy distribution is not configured")
		return
	}

	// The version the agent holds. Not trusted for anything but comparison: the
	// bundle it receives is signed, and the agent re-checks monotonicity itself
	// before installing it.
	since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if err != nil || since < 0 {
		since = 0
	}

	groupID, err := s.db.DeviceGroupOf(r.Context(), device.TenantID, device.DeviceID)
	if err != nil {
		s.log.Error("resolve device group", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	if sent := s.tryServeBundle(w, r, device, groupID, since); sent {
		return
	}

	// Nothing newer yet: hold the connection. The notifier is woken by one
	// poller per replica, so a fleet of held connections costs one query per
	// interval rather than one per connection.
	if woke := s.bundles.Notifier().Wait(r.Context(), device.TenantID, groupID, since, s.pollFor()); woke {
		if sent := s.tryServeBundle(w, r, device, groupID, since); sent {
			return
		}
	}

	// 204: no new policy. The agent keeps enforcing what it already has.
	w.WriteHeader(http.StatusNoContent)
}

// tryServeBundle writes the bundle if one newer than `since` exists, and
// reports whether it did.
func (s *Server) tryServeBundle(w http.ResponseWriter, r *http.Request,
	device tenancy.Device, groupID *uuid.UUID, since int64) bool {

	signed, err := s.bundles.Latest(r.Context(), device.TenantID, groupID)
	if err != nil {
		if errors.Is(err, bundle.ErrNoBundle) {
			return false
		}
		s.log.Error("read bundle", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return true
	}
	if signed.Version <= since {
		return false
	}

	writeJSON(w, http.StatusOK, signed)
	return true
}
