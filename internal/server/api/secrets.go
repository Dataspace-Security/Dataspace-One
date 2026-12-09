package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/secretdet"
	"github.com/dataspace-security/dssone/internal/server/secrets"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

type secretPut struct {
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
}

func (s *Server) handleGetSecrets(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	conn, _, err := s.db.SecretSource(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoSecretSource) {
		writeJSON(w, r, http.StatusOK, map[string]any{"connected": false, "names": []string{}})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names, err := s.db.SecretNames(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "connection": conn, "names": names})
}

func (s *Server) handlePutSecrets(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "secrets.put", nil, nil, "connect a secret-name read") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in secretPut
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Token = strings.TrimSpace(in.Token)
	if in.Token == "" || len(in.Token) > 4000 {
		writeError(w, r, http.StatusBadRequest, "a read token is required")
		return
	}
	readURL, err := secrets.ReadURL(in.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := secrets.Allow(readURL); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(in.Token))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if err := s.db.PutSecretSource(r.Context(), p.TenantID, base, sealed, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "secrets.connected", "secrets", p.TenantID.String(), map[string]any{"base_url": base})
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true})
}

func (s *Server) handleDeleteSecrets(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "secrets.delete", nil, nil, "disconnect the secret-name read") {
		return
	}
	if err := s.db.DeleteSecretSource(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "secrets.disconnected", "secrets", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": false})
}

func (s *Server) handleReadSecrets(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	conn, sealed, err := s.db.SecretSource(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoSecretSource) {
		writeError(w, r, http.StatusConflict, "no secret-name read is connected")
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
	rawURL, err := secrets.ReadURL(conn.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	// Every page, up to namepage.MaxNames entries; a failed page fails the
	// read and what was stored stays as it was.
	names, err := (&secrets.Client{Reach: s.siemReach}).ReadAll(r.Context(), rawURL, string(token))
	if err != nil {
		msg := readFailure(err)
		_ = s.db.NoteSecretRead(r.Context(), p.TenantID, msg)
		writeError(w, r, http.StatusBadGateway, msg)
		return
	}
	if err := s.db.ReplaceSecretNames(r.Context(), p.TenantID, conn.ConnectedAt, time.Now().UTC(), names); errors.Is(err, store.ErrNamesConnectionChanged) {
		writeError(w, r, http.StatusConflict, "the secret-manager connection changed during the read; try again")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "secrets.read", "secrets", p.TenantID.String(), map[string]any{"count": len(names)})
	writeJSON(w, r, http.StatusOK, map[string]any{"read": len(names)})
}

func (s *Server) handleSecretFindings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rows, err := s.db.SecretFindings(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	found := secretdet.Keep(rows)
	if found == nil {
		found = []secretdet.Finding{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"liveness": secretdet.LivenessUnknown,
		"findings": found,
	})
}
