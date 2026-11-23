package agentapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/agentupdate"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// agentUpdateFilePath serves an agent release binary to an enrolled device,
// over the same mTLS listener and so through the same proxy as everything
// else the agent fetches. The bytes are public (the console origin serves the
// same files to the one-line installer); what makes them safe to install is
// the signed descriptor on the heartbeat, which carries their SHA-256.
const agentUpdateFilePath = "/api/agent/v1/update/{version}/{file}"

// agentUpdateStreamTimeout is how long one binary download may take: tens of
// megabytes over a branch office link behind a proxy.
const agentUpdateStreamTimeout = 30 * time.Minute

// SetAgentReleases wires the agent-dist directory the update binaries are
// served from. Unset, the route answers 404 and devices report the download
// failed; the offer itself still rides on the heartbeat.
func (s *Server) SetAgentReleases(c *agentupdate.Catalog) { s.releases.Store(c) }

func (s *Server) handleAgentUpdateFile(w http.ResponseWriter, r *http.Request) {
	if _, err := tenancy.DeviceFromContext(r.Context()); err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	releases := s.releases.Load()
	if releases == nil {
		writeError(w, http.StatusNotFound, "agent releases are not served here")
		return
	}
	f, err := releases.Open(r.PathValue("version"), r.PathValue("file"))
	if err != nil {
		if errors.Is(err, agentupdate.ErrUnknownRelease) {
			writeError(w, http.StatusNotFound, "no such agent release")
			return
		}
		s.log.Error("open agent release", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(agentUpdateStreamTimeout))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", info.ModTime(), f)
}

// agentUpdateFor records what the heartbeat said about the agent and returns
// the update this device's ring has been offered, if it is not already
// running it. A failure is logged and offers nothing: an update can wait a
// heartbeat, and the kill switch on the same response cannot.
func (s *Server) agentUpdateFor(ctx context.Context, device tenancy.Device, hb protocol.Heartbeat) *protocol.AgentUpdate {
	rep := store.AgentUpdateReport{Version: hb.AgentVersion}
	if hb.Update != nil {
		rep.State, rep.Target, rep.Detail = hb.Update.State, hb.Update.Target, hb.Update.Detail
		rep.At = hb.Update.At
		if rep.At.IsZero() {
			rep.At = time.Now()
		}
	}
	offer, ok, err := s.db.AgentUpdateCheckIn(ctx, device.TenantID, device.DeviceID, rep)
	if err != nil {
		s.log.Warn("could not record the agent update report", "err", err, "device_id", device.DeviceID)
		return nil
	}
	if !ok {
		return nil
	}
	return &protocol.AgentUpdate{
		Version: offer.Version, Rollback: offer.Rollback,
		Descriptor: offer.Descriptor, Signature: offer.Signature,
	}
}
