package api

import (
	"encoding/json"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// gaps-p8, GB8: technician notes on a remote session. Ctrl+Alt+Del and
// clipboard paste travel browser-to-device over the session's own control
// channel; the device reports each one it applied and the remote service
// audits it (remote.actionsTx), so they need no route here.

func (s *Server) p8RemoteRoutes() {
	s.mux.Handle("GET /api/v1/remote/sessions/{id}/notes", s.authenticated(s.handleListRemoteNotes))
	s.mux.Handle("POST /api/v1/remote/sessions/{id}/notes", s.authenticated(s.handleAddRemoteNote))
}

// handleListRemoteNotes lists a session's notes to whoever may see the
// session: its technician, or an admin or auditor.
//
// GET /api/v1/remote/sessions/{id}/notes → {notes: [...]}
func (s *Server) handleListRemoteNotes(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.remote == nil {
		writeError(w, r, http.StatusServiceUnavailable, "remote connect is not available on this server")
		return
	}
	sess, ok := s.remoteSession(w, r, p)
	if !ok {
		return
	}
	notes, err := s.db.RemoteSessionNotes(r.Context(), p.TenantID, sess.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"notes": notes})
}

// handleAddRemoteNote saves a note to the session's log and the audit log.
// The technician and admins may write; an auditor reads only.
//
// POST /api/v1/remote/sessions/{id}/notes {"body": "…"} → the note
func (s *Server) handleAddRemoteNote(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.remote == nil {
		writeError(w, r, http.StatusServiceUnavailable, "remote connect is not available on this server")
		return
	}
	sess, ok := s.remoteSession(w, r, p)
	if !ok {
		return
	}
	if !technicianOf(sess, p) && !p.IsAdmin() {
		writeError(w, r, http.StatusForbidden, "only the session's technician or an admin can add notes")
		return
	}
	var in struct {
		Body string `json:"body"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "body must be JSON with a body field")
		return
	}
	note, err := s.remote.AddNote(r.Context(), p.TenantID, sess.ID, remoteActor(r, p), in.Body)
	if err != nil {
		s.remoteFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, note)
}
