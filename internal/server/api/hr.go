package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/hr"
	"github.com/dataspace-security/dssone/internal/server/store"
)

type hrPut struct {
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
}

func (s *Server) handleGetHR(w http.ResponseWriter, r *http.Request) {
	// N3: leaver emails and the HR connection URL are not for every signed-in
	// role; same admin gate as the write path.
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	conn, _, err := s.db.HRSource(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoHRSource) {
		writeJSON(w, r, http.StatusOK, map[string]any{"connected": false, "emails": []string{}})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	emails, err := s.db.HREmails(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if emails == nil {
		emails = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "connection": conn, "emails": emails})
}

func (s *Server) handlePutHR(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "hr.put", nil, nil, "connect a leaving-list read") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in hrPut
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Token = strings.TrimSpace(in.Token)
	if in.Token == "" || len(in.Token) > 4000 {
		writeError(w, r, http.StatusBadRequest, "a read token is required")
		return
	}
	readURL, err := hr.ReadURL(in.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := hr.Allow(readURL); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(in.Token))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if err := s.db.PutHRSource(r.Context(), p.TenantID, base, sealed, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "hr.connected", "hr", p.TenantID.String(), map[string]any{"base_url": base})
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true})
}

func (s *Server) handleDeleteHR(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "hr.delete", nil, nil, "disconnect the leaving-list read") {
		return
	}
	if err := s.db.DeleteHRSource(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "hr.disconnected", "hr", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": false})
}

func (s *Server) handleReadHR(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	conn, sealed, err := s.db.HRSource(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoHRSource) {
		writeError(w, r, http.StatusConflict, "no leaving list is connected")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	token, err := s.sealer.Open(r.Context(), sealed)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rawURL, err := hr.ReadURL(conn.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	// Every page, up to namepage.MaxNames entries; a failed page fails the
	// read and what was stored stays as it was.
	emails, err := (&hr.Client{Reach: s.siemReach}).ReadAll(r.Context(), rawURL, string(token))
	if err != nil {
		msg := readFailure(err)
		_ = s.db.NoteHRRead(r.Context(), p.TenantID, msg)
		writeError(w, r, http.StatusBadGateway, msg)
		return
	}
	if err := s.db.ReplaceHREmails(r.Context(), p.TenantID, conn.ConnectedAt, time.Now().UTC(), emails); errors.Is(err, store.ErrNamesConnectionChanged) {
		writeError(w, r, http.StatusConflict, "the HR connection changed during the read; try again")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "hr.read", "hr", p.TenantID.String(), map[string]any{"count": len(emails)})
	writeJSON(w, r, http.StatusOK, map[string]any{"read": len(emails)})
}
