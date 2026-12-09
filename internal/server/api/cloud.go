package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/cloud"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

type cloudPut struct {
	Kind    string `json:"kind"`
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
}

func (s *Server) handleGetCloud(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	conn, _, err := s.db.CloudSource(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoCloudSource) {
		writeJSON(w, r, http.StatusOK, map[string]any{"connected": false, "names": []string{}})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names, err := s.db.CloudNames(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "connection": conn, "names": names})
}

func (s *Server) handlePutCloud(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "cloud.put", nil, nil, "connect a cloud API for a read") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in cloudPut
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Kind = strings.TrimSpace(in.Kind)
	in.Token = strings.TrimSpace(in.Token)
	if in.Token == "" || len(in.Token) > 4000 {
		writeError(w, r, http.StatusBadRequest, "a read token is required")
		return
	}
	readURL, err := cloud.ReadURL(in.Kind, in.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := cloud.Allow(readURL); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(in.Token))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if err := s.db.PutCloudSource(r.Context(), p.TenantID, in.Kind, base, sealed, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "cloud.connected", "cloud", p.TenantID.String(), map[string]any{"kind": in.Kind, "base_url": base})
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "kind": in.Kind})
}

func (s *Server) handleDeleteCloud(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "cloud.delete", nil, nil, "disconnect the cloud API") {
		return
	}
	if err := s.db.DeleteCloudSource(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "cloud.disconnected", "cloud", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": false})
}

func (s *Server) handleReadCloud(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	conn, sealed, err := s.db.CloudSource(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoCloudSource) {
		writeError(w, r, http.StatusConflict, "no cloud API is connected")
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
	rawURL, err := cloud.ReadURL(conn.Kind, conn.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	// Every page, up to namepage.MaxNames entries; a failed page fails the
	// read and what was stored stays as it was.
	names, err := (&cloud.Client{Reach: s.siemReach}).ReadAll(r.Context(), rawURL, string(token))
	if err != nil {
		msg := readFailure(err)
		_ = s.db.NoteCloudRead(r.Context(), p.TenantID, msg)
		writeError(w, r, http.StatusBadGateway, msg)
		return
	}
	if err := s.db.ReplaceCloudNames(r.Context(), p.TenantID, conn.ConnectedAt, time.Now().UTC(), names); errors.Is(err, store.ErrNamesConnectionChanged) {
		writeError(w, r, http.StatusConflict, "the cloud connection changed during the read; try again")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "cloud.read", "cloud", p.TenantID.String(), map[string]any{"count": len(names)})
	writeJSON(w, r, http.StatusOK, map[string]any{"read": len(names)})
}
