package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/indexed"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

type indexedPut struct {
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
}

func (s *Server) handleGetIndexed(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	conn, _, err := s.db.IndexedSource(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoIndexedSource) {
		writeJSON(w, r, http.StatusOK, map[string]any{"connected": false, "names": []string{}})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names, err := s.db.IndexedNames(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "connection": conn, "names": names})
}

func (s *Server) handlePutIndexed(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "indexed.put", nil, nil, "connect an indexed-repository read") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in indexedPut
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Token = strings.TrimSpace(in.Token)
	if in.Token == "" || len(in.Token) > 4000 {
		writeError(w, r, http.StatusBadRequest, "a read token is required")
		return
	}
	readURL, err := indexed.ReadURL(in.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := indexed.Allow(readURL); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(in.Token))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if err := s.db.PutIndexedSource(r.Context(), p.TenantID, base, sealed, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "indexed.connected", "indexed", p.TenantID.String(), map[string]any{"base_url": base})
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true})
}

func (s *Server) handleDeleteIndexed(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "indexed.delete", nil, nil, "disconnect the indexed-repository read") {
		return
	}
	if err := s.db.DeleteIndexedSource(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "indexed.disconnected", "indexed", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": false})
}

func (s *Server) handleReadIndexed(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	conn, sealed, err := s.db.IndexedSource(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoIndexedSource) {
		writeError(w, r, http.StatusConflict, "no indexed-repository read is connected")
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
	rawURL, err := indexed.ReadURL(conn.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	// Every page, up to namepage.MaxNames entries; a failed page fails the
	// read and what was stored stays as it was.
	names, err := (&indexed.Client{Reach: s.siemReach}).ReadAll(r.Context(), rawURL, string(token))
	if err != nil {
		msg := readFailure(err)
		_ = s.db.NoteIndexedRead(r.Context(), p.TenantID, msg)
		writeError(w, r, http.StatusBadGateway, msg)
		return
	}
	if err := s.db.ReplaceIndexedNames(r.Context(), p.TenantID, conn.ConnectedAt, time.Now().UTC(), names); errors.Is(err, store.ErrNamesConnectionChanged) {
		writeError(w, r, http.StatusConflict, "the indexed-repository connection changed during the read; try again")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "indexed.read", "indexed", p.TenantID.String(), map[string]any{"count": len(names)})
	writeJSON(w, r, http.StatusOK, map[string]any{"read": len(names)})
}
