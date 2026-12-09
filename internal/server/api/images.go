package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/images"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

type imagePut struct {
	Kind    string `json:"kind"`
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
}

func (s *Server) handleGetImages(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	conn, _, err := s.db.ImageSource(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoImageSource) {
		writeJSON(w, r, http.StatusOK, map[string]any{"connected": false, "names": []string{}})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names, err := s.db.ImageNames(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "connection": conn, "names": names})
}

func (s *Server) handlePutImages(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "images.put", nil, nil, "connect a registry or a cluster API for a read") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in imagePut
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
	readURL, err := images.ReadURL(in.Kind, in.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := images.Allow(readURL); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(in.Token))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if err := s.db.PutImageSource(r.Context(), p.TenantID, in.Kind, base, sealed, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "images.connected", "images", p.TenantID.String(), map[string]any{"kind": in.Kind, "base_url": base})
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "kind": in.Kind})
}

func (s *Server) handleDeleteImages(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "images.delete", nil, nil, "disconnect the registry or cluster API") {
		return
	}
	if err := s.db.DeleteImageSource(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "images.disconnected", "images", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": false})
}

func (s *Server) handleReadImages(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	conn, sealed, err := s.db.ImageSource(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoImageSource) {
		writeError(w, r, http.StatusConflict, "no registry or cluster API is connected")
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
	rawURL, err := images.ReadURL(conn.Kind, conn.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	// Every page, up to namepage.MaxNames names; a failed page fails the
	// read and the stored names stay as they were.
	names, err := (&images.Client{Reach: s.siemReach}).ReadAll(r.Context(), conn.Kind, rawURL, string(token))
	if err != nil {
		msg := readFailure(err)
		_ = s.db.NoteImageRead(r.Context(), p.TenantID, msg)
		writeError(w, r, http.StatusBadGateway, msg)
		return
	}
	if err := s.db.ReplaceImageNames(r.Context(), p.TenantID, conn.ConnectedAt, time.Now().UTC(), names); errors.Is(err, store.ErrNamesConnectionChanged) {
		writeError(w, r, http.StatusConflict, "the registry or cluster connection changed during the read; try again")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "images.read", "images", p.TenantID.String(), map[string]any{"count": len(names)})
	writeJSON(w, r, http.StatusOK, map[string]any{"read": len(names)})
}
