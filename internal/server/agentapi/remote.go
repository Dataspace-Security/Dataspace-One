package agentapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/remote"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Remote connect, the device's side (internal/server/remote).
//
// The session reaches the device as a command (protocol.CommandKindRemoteSession)
// carrying the signed grant. From then on the device reports what the person
// answered and what happened at RemoteStatePath, exchanges the WebRTC
// descriptions at RemoteSignalPath, and fetches its ICE servers at
// RemoteICEPath. The device is the one on the client certificate; a session
// that is not that device's answers 404, never distinguished from one that
// does not exist.
//
// Nothing here logs a body: an SDP carries ICE credentials and DTLS
// fingerprints, and the ICE answer a TURN credential.

// remoteSignalWait bounds a device's signal poll, inside the listener's
// write timeout.
const remoteSignalWait = 25 * time.Second

// SetRemote wires remote connect. Nil leaves the routes answering 503.
func (s *Server) SetRemote(r *remote.Service) { s.remote = r }

func (s *Server) remoteSession(w http.ResponseWriter, r *http.Request) (tenancy.Device, uuid.UUID, bool) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return tenancy.Device{}, uuid.Nil, false
	}
	if s.remote == nil {
		writeError(w, http.StatusServiceUnavailable, "remote connect is not configured")
		return tenancy.Device{}, uuid.Nil, false
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed session id")
		return tenancy.Device{}, uuid.Nil, false
	}
	// Remote connect off: nothing more is handed to the device -- no state
	// change, no signal, no TURN credential. The session is ended and the
	// device told where it now stands (409 with the state), which is what
	// makes it stop.
	sess, err := s.remote.DeviceGate(r.Context(), device.TenantID, device.DeviceID, id)
	switch {
	case err == nil:
	case errors.Is(err, remote.ErrDisabled):
		writeJSON(w, http.StatusConflict, protocol.RemoteStateAnswer{State: sess.State})
		return tenancy.Device{}, uuid.Nil, false
	default:
		s.remoteError(w, device, err)
		return tenancy.Device{}, uuid.Nil, false
	}
	return device, id, true
}

// withholdRemoteCommand reports whether a queued remote_session command must
// not be handed to the device: remote connect is off for its workspace (or
// not configured on this server), or the command does not name a session.
// A withheld command's session is ended by DeviceGate.
func (s *Server) withholdRemoteCommand(r *http.Request, device tenancy.Device, payload json.RawMessage) bool {
	if s.remote == nil {
		return true
	}
	id, err := remote.SessionOfCommand(payload)
	if err != nil {
		return true
	}
	_, err = s.remote.DeviceGate(r.Context(), device.TenantID, device.DeviceID, id)
	switch {
	case err == nil:
		return false
	case errors.Is(err, remote.ErrDisabled), errors.Is(err, remote.ErrSessionNotFound):
	default:
		s.log.Error("remote session gate", "err", err, "device_id", device.DeviceID)
	}
	return true
}

// deviceSession reads the session and checks it is this device's.
func (s *Server) deviceSession(w http.ResponseWriter, r *http.Request, device tenancy.Device, id uuid.UUID) (store.RemoteSession, bool) {
	sess, err := s.remote.Get(r.Context(), device.TenantID, id)
	if err != nil || sess.DeviceID != device.DeviceID {
		if err != nil && !errors.Is(err, remote.ErrSessionNotFound) {
			s.log.Error("read remote session", "err", err, "device_id", device.DeviceID)
			writeError(w, http.StatusInternalServerError, "internal error")
			return store.RemoteSession{}, false
		}
		writeError(w, http.StatusNotFound, "session not found")
		return store.RemoteSession{}, false
	}
	return sess, true
}

func (s *Server) remoteError(w http.ResponseWriter, device tenancy.Device, err error) {
	switch {
	case errors.Is(err, remote.ErrSessionNotFound):
		writeError(w, http.StatusNotFound, "session not found")
	case errors.Is(err, remote.ErrState):
		writeError(w, http.StatusConflict, "the session is not in a state that allows this")
	case errors.Is(err, remote.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		s.log.Error("remote session", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func (s *Server) handleRemoteState(w http.ResponseWriter, r *http.Request) {
	device, id, ok := s.remoteSession(w, r)
	if !ok {
		return
	}
	var rep protocol.RemoteStateReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	sess, err := s.remote.DeviceReport(r.Context(), device.TenantID, device.DeviceID, id, rep)
	if err != nil {
		if errors.Is(err, remote.ErrState) {
			// Tell the device where the session really is, so it can stop.
			if cur, gerr := s.remote.Get(r.Context(), device.TenantID, id); gerr == nil && cur.DeviceID == device.DeviceID {
				writeJSON(w, http.StatusConflict, protocol.RemoteStateAnswer{State: cur.State})
				return
			}
		}
		s.remoteError(w, device, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.RemoteStateAnswer{State: sess.State})
}

func (s *Server) handleRemoteSignalPoll(w http.ResponseWriter, r *http.Request) {
	device, id, ok := s.remoteSession(w, r)
	if !ok {
		return
	}
	if _, ok := s.deviceSession(w, r, device, id); !ok {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	batch, err := s.remote.PollSignals(r.Context(), device.TenantID, id, remote.SideDevice, after, remoteSignalWait)
	if err != nil {
		s.remoteError(w, device, err)
		return
	}
	writeJSON(w, http.StatusOK, batch)
}

func (s *Server) handleRemoteSignalPost(w http.ResponseWriter, r *http.Request) {
	device, id, ok := s.remoteSession(w, r)
	if !ok {
		return
	}
	sess, ok := s.deviceSession(w, r, device, id)
	if !ok {
		return
	}
	var sig protocol.RemoteSignal
	if err := json.NewDecoder(r.Body).Decode(&sig); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if err := s.remote.PostSignal(r.Context(), sess, remote.SideDevice, sig.Kind, sig.Body); err != nil {
		s.remoteError(w, device, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRemoteICE(w http.ResponseWriter, r *http.Request) {
	device, id, ok := s.remoteSession(w, r)
	if !ok {
		return
	}
	sess, ok := s.deviceSession(w, r, device, id)
	if !ok {
		return
	}
	cfg, err := s.remote.ICE(sess, remote.SideDevice)
	if err != nil {
		s.remoteError(w, device, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, cfg)
}
