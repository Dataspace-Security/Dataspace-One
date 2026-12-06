package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/vectors"
)

type vectorPut struct {
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
}

func (s *Server) handleGetVectors(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	conn, _, err := s.db.VectorSource(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoVectorSource) {
		writeJSON(w, r, http.StatusOK, map[string]any{"connected": false, "names": []string{}})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names, err := s.db.VectorNames(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "connection": conn, "names": names})
}

func (s *Server) handlePutVectors(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "vectors.put", nil, nil, "connect a vector-index read") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in vectorPut
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Token = strings.TrimSpace(in.Token)
	if in.Token == "" || len(in.Token) > 4000 {
		writeError(w, r, http.StatusBadRequest, "a read token is required")
		return
	}
	if _, err := vectors.ReadURL(in.BaseURL); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(in.Token))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if err := s.db.PutVectorSource(r.Context(), p.TenantID, base, sealed, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "vectors.connected", "vectors", p.TenantID.String(), map[string]any{"base_url": base})
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true})
}

func (s *Server) handleReadVectors(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	conn, sealed, err := s.db.VectorSource(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoVectorSource) {
		writeError(w, r, http.StatusConflict, "no vector-index read is connected")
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
	rawURL, err := vectors.ReadURL(conn.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	body, err := (&vectors.Client{Reach: s.siemReach}).Get(r.Context(), rawURL, string(token))
	if err != nil {
		_ = s.db.NoteVectorRead(r.Context(), p.TenantID, conn.ConnectedAt, "the read failed")
		writeError(w, r, http.StatusBadGateway, "the read failed")
		return
	}
	names, err := vectors.ParseNames(body)
	if err != nil {
		_ = s.db.NoteVectorRead(r.Context(), p.TenantID, conn.ConnectedAt, err.Error())
		writeError(w, r, http.StatusBadGateway, err.Error())
		return
	}
	if err := s.db.ReplaceVectorNames(r.Context(), p.TenantID, conn.ConnectedAt, time.Now().UTC(), names); errors.Is(err, store.ErrNamesConnectionChanged) {
		writeError(w, r, http.StatusConflict, "the vector-index connection changed during the read; try again")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "vectors.read", "vectors", p.TenantID.String(), map[string]any{"count": len(names)})
	writeJSON(w, r, http.StatusOK, map[string]any{"read": len(names)})
}

func (s *Server) handleDeleteVectors(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "vectors.delete", nil, nil, "disconnect the vector-index read") {
		return
	}
	if err := s.db.DeleteVectorSource(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "vectors.disconnected", "vectors", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": false})
}
