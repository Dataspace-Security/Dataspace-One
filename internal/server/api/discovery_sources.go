package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/discovery/cloud"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// PRD 33 directory and cloud sources:
//
//	GET    /api/v1/discovery/sources              connected sources (no credentials)
//	PUT    /api/v1/discovery/sources/{kind}       connect entra | azure | aws | gcp | ldap | sccm
//	POST   /api/v1/discovery/sources/{kind}/read  read now
//	DELETE /api/v1/discovery/sources/{kind}       disconnect, and drop what only it named

func sourceKind(r *http.Request) (string, bool) {
	switch k := r.PathValue("kind"); k {
	case cloud.KindEntra, cloud.KindAzure, cloud.KindAWS, cloud.KindGCP, cloud.KindLDAP, cloud.KindSCCM:
		return k, true
	}
	return "", false
}

func (s *Server) handleListDiscoverySources(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	out, err := s.db.DiscoverySources(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if out == nil {
		out = []store.DiscoverySource{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"sources": out})
}

func (s *Server) handlePutDiscoverySource(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	kind, ok := sourceKind(r)
	if !ok {
		writeError(w, r, http.StatusNotFound, "unknown discovery source")
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "discovery.source.put", nil, nil,
		"connect "+kind+" for device discovery") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in struct {
		Config cloud.Config `json:"config"`
		// Secret is the client secret (Entra, Azure), the secret access key
		// (AWS) or the service account JSON key (GCP).
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := in.Config.Validate(kind); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.Secret == "" || len(in.Secret) > 16<<10 {
		writeError(w, r, http.StatusBadRequest, "a credential is required")
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(in.Secret))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cfg, _ := json.Marshal(in.Config)
	by := p.UserID
	if err := s.db.PutDiscoverySource(r.Context(), p.TenantID, kind, cfg, sealed, &by, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "discovery.source.connected", "discovery_source", kind, map[string]any{"config": in.Config})
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "kind": kind})
}

func (s *Server) handleReadDiscoverySource(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	kind, ok := sourceKind(r)
	if !ok {
		writeError(w, r, http.StatusNotFound, "unknown discovery source")
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	res, err := cloud.Sync(r.Context(), s.db, s.sealer, s.notify, s.cloudReader, p.TenantID, kind)
	switch {
	case errors.Is(err, store.ErrNoDiscoverySource):
		writeError(w, r, http.StatusConflict, kind+" is not connected")
		return
	case err != nil:
		writeError(w, r, http.StatusBadGateway, readFailureCloud(err))
		return
	}
	s.auditOn(r, p, "discovery.source.read", "discovery_source", kind, map[string]any{
		"read": res.Read, "new_without_agent": res.NewWithoutAgent,
	})
	writeJSON(w, r, http.StatusOK, res)
}

func (s *Server) handleDeleteDiscoverySource(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	kind, ok := sourceKind(r)
	if !ok {
		writeError(w, r, http.StatusNotFound, "unknown discovery source")
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "discovery.source.delete", nil, nil,
		"disconnect "+kind+" from device discovery") {
		return
	}
	if err := s.db.DeleteDiscoverySource(r.Context(), p.TenantID, kind); errors.Is(err, store.ErrNoDiscoverySource) {
		writeError(w, r, http.StatusNotFound, kind+" is not connected")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "discovery.source.disconnected", "discovery_source", kind, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": false})
}

// readFailureCloud is what a failed provider read answers: the cloud
// package's own messages (provider and status), or a generic line.
func readFailureCloud(err error) string {
	msg := err.Error()
	if len(msg) > 7 && msg[:7] == "cloud: " {
		return "the read failed: " + msg[7:]
	}
	return "the read failed"
}
