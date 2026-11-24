package agentapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// longPollTimeout bounds how long a policy request is held open.
//
// Five minutes, per docs/AGENT_PROTOCOL.md §2. Long-polling rather than
// websockets because it survives every corporate proxy and needs no sticky
// sessions, and five minutes of worst-case latency sits well inside the
// fifteen-minute fleet distribution target.
const longPollTimeout = 5 * time.Minute

// policyRecheck is how often a held policy request looks again without being
// woken. A promotion made on another replica is not seen by this one's
// notifier, so without this a device could sit out the whole long poll.
const policyRecheck = 30 * time.Second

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

	// The listener's WriteTimeout (60 s, cmd/dssone-server) is far shorter
	// than the hold. Over HTTP/1.1, which the agent speaks, a response written
	// after it -- the 204 at the end of the hold, or a bundle promoted while the
	// poll was held -- is lost on the wire and the agent sees a broken
	// connection instead. So this request gets a deadline that covers its own
	// hold, and every other route keeps the listener's.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.pollFor() + time.Minute)); err != nil {
		s.log.Warn("could not extend the write deadline for a policy poll", "err", err)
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

	// The ring is what stages delivery: a device only sees a bundle once its
	// rollout has reached that ring. A device whose ring cannot be read falls
	// back to the general ring, which is the last to receive anything -- so a
	// lookup failure delays a bundle rather than pushing it early.
	//
	// Read on every look, not once per poll: an administrator pinning a laptop
	// to the pilot ring and publishing expects it on that laptop now, and the
	// laptop is already holding a poll open from before the pin.
	//
	// A device holding no policy at all is the one exception to staging.
	// Rings exist to protect a fleet from a *change*: a machine already running
	// bundle N is, by definition, working, and the risk is that N+1 is worse.
	// A machine holding nothing has no such position to protect -- it is
	// allowing and logging everything -- so making it wait out four soaks for
	// its first bundle trades a real gap in coverage for protection against a
	// regression it cannot suffer. It gets the newest bundle that has reached
	// any ring, and it stages normally from then on.
	ringNow := func() int16 {
		if since == 0 {
			return store.RingInternal
		}
		ring, err := s.db.DeviceRing(r.Context(), device.TenantID, device.DeviceID)
		if err != nil {
			s.log.Warn("resolve device ring", "err", err, "device_id", device.DeviceID)
			return store.RingGeneral
		}
		return ring
	}

	// Serve a newer bundle now if one has reached this device's ring, else hold
	// the connection until one does. The notifier is woken by one poller per
	// replica and by every promotion, so a fleet of held connections costs one
	// query per wake-up rather than one per connection per interval.
	//
	// WaitUntil, not check-then-Wait: the waiter is in place before the first
	// look, so a promotion that lands between the look and the wait still
	// wakes it, and a wake-up for a ring this device is not in yet keeps it
	// waiting instead of ending the poll.
	serve := func() bool { return s.tryServeBundle(w, r, device, groupID, ringNow(), since) }
	if s.bundles.Notifier().WaitUntil(r.Context(), device.TenantID, groupID, s.pollFor(), policyRecheck, serve) {
		return
	}

	// 204: no new policy. The agent keeps enforcing what it already has.
	w.WriteHeader(http.StatusNoContent)
}

// tryServeBundle writes the bundle if one newer than `since` exists, and
// reports whether it did.
func (s *Server) tryServeBundle(w http.ResponseWriter, r *http.Request,
	device tenancy.Device, groupID *uuid.UUID, ring int16, since int64) bool {

	signed, err := s.bundles.LatestForRing(r.Context(), device.TenantID, groupID, ring)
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
