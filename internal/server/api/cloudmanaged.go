package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/discovery/cloud"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Provider-managed updates (PRD 7.18): managed databases and Kubernetes
// read through the discovery sources' credentials. Shown on their own page,
// never as endpoint packages. "Apply now" is a request a second person with
// cloud.maintenance.apply approves; only then is the provider asked.

func (s *Server) handleListManaged(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	services, err := s.db.ListManagedServices(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	reqs, err := s.db.ListMaintenanceRequests(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"services": services, "requests": reqs})
}

// managedSource opens a discovery source's settings and secret.
func (s *Server) managedSource(ctx context.Context, tenantID uuid.UUID, kind string) (cloud.Config, []byte, error) {
	src, sealed, err := s.db.DiscoverySourceSecret(ctx, tenantID, kind)
	if err != nil {
		return cloud.Config{}, nil, err
	}
	var cfg cloud.Config
	if err := json.Unmarshal(src.Config, &cfg); err != nil {
		return cloud.Config{}, nil, err
	}
	if s.sealer == nil {
		return cloud.Config{}, nil, errors.New("a key encryption key is not configured")
	}
	secret, err := s.sealer.Open(ctx, sealed)
	return cfg, secret, err
}

func (s *Server) managedReader() *cloud.Reader {
	if s.cloudReader != nil {
		return s.cloudReader
	}
	return &cloud.Reader{HTTP: s.outbound(60 * time.Second)}
}

func (s *Server) handleReadManaged(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var in struct {
		Provider string `json:"provider"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if in.Provider != cloud.KindAWS && in.Provider != cloud.KindAzure && in.Provider != cloud.KindGCP {
		writeError(w, r, http.StatusBadRequest, "provider is aws, azure or gcp")
		return
	}
	cfg, secret, err := s.managedSource(r.Context(), p.TenantID, in.Provider)
	if err != nil {
		writeError(w, r, http.StatusConflict, "connect the "+in.Provider+" discovery source first (Settings, Discovery sources)")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	list, err := s.managedReader().ReadManaged(ctx, in.Provider, cfg, secret)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, strings.TrimPrefix(err.Error(), "cloud: "))
		return
	}
	now := time.Now().UTC()
	rows := make([]store.ManagedServiceRow, 0, len(list))
	for _, m := range list {
		b, _ := json.Marshal(m)
		rows = append(rows, store.ManagedServiceRow{Provider: m.Provider, ResourceID: m.ResourceID, Kind: m.Kind, Name: m.Name,
			Region: m.Region, Data: b})
	}
	if err := s.db.ReplaceManagedServices(r.Context(), p.TenantID, in.Provider, rows, now); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "cloud.managed_read", "discovery_source", in.Provider, map[string]any{"services": len(rows)})
	writeJSON(w, r, http.StatusOK, map[string]any{"read": len(rows)})
}

// handleRequestMaintenance files "apply this pending maintenance now".
func (s *Server) handleRequestMaintenance(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.CloudMaintenanceApply)
	if !ok {
		return
	}
	var in struct {
		Provider   string `json:"provider"`
		ResourceID string `json:"resource_id"`
		Action     string `json:"action"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if len(in.Reason) < 10 || len(in.Reason) > 1000 {
		writeError(w, r, http.StatusBadRequest, "a reason of 10 to 1000 characters is required")
		return
	}
	row, err := s.db.ManagedService(r.Context(), p.TenantID, in.Provider, in.ResourceID)
	if errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "no such managed service in the last read")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	var svc cloud.ManagedService
	_ = json.Unmarshal(row.Data, &svc)
	applicable := false
	for _, a := range svc.Pending {
		if a.Action == in.Action && a.Applicable {
			applicable = true
		}
	}
	if !applicable {
		writeError(w, r, http.StatusConflict, "that maintenance is not pending, or this provider's update is started in its own console")
		return
	}
	m := store.MaintenanceRequest{ID: uuid.New(), Provider: in.Provider, ResourceID: in.ResourceID, Action: in.Action,
		Service: row.Data, Reason: in.Reason, RequestedBy: p.UserID, RequestedEmail: p.Email}
	if err := s.db.CreateMaintenanceRequest(r.Context(), p.TenantID, m); errors.Is(err, store.ErrMaintenancePending) {
		writeError(w, r, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "cloud.maintenance_requested", "managed_service", in.ResourceID, map[string]any{
		"provider": in.Provider, "action": in.Action, "reason": in.Reason})
	writeJSON(w, r, http.StatusCreated, map[string]any{"id": m.ID, "state": "pending"})
}

// handleDecideMaintenance approves (and then applies) or rejects a request.
// The approver must not be the requester.
func (s *Server) handleDecideMaintenance(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.CloudMaintenanceApply)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	decision := r.PathValue("decision")
	if decision != "approve" && decision != "reject" {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	cur, err := s.db.MaintenanceRequestByID(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if cur.RequestedBy == p.UserID {
		writeError(w, r, http.StatusForbidden, "a second person must decide a maintenance request")
		return
	}
	state := "rejected"
	if decision == "approve" {
		state = "applied"
	}
	m, err := s.db.ClaimMaintenanceRequest(r.Context(), p.TenantID, id, p.UserID, p.Email, state, time.Now().UTC())
	if errors.Is(err, store.ErrNotPending) {
		writeError(w, r, http.StatusConflict, err.Error())
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if decision == "reject" {
		s.auditOn(r, p, "cloud.maintenance_rejected", "managed_service", m.ResourceID, map[string]any{"request": id.String()})
		writeJSON(w, r, http.StatusOK, map[string]any{"state": "rejected"})
		return
	}
	var svc cloud.ManagedService
	_ = json.Unmarshal(m.Service, &svc)
	result := "the provider accepted the request"
	cfg, secret, err := s.managedSource(r.Context(), p.TenantID, m.Provider)
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		err = s.managedReader().ApplyMaintenance(ctx, m.Provider, cfg, secret, svc, m.Action)
		cancel()
	}
	final := "applied"
	if err != nil {
		final, result = "failed", strings.TrimPrefix(err.Error(), "cloud: ")
	}
	if ferr := s.db.FinishMaintenanceRequest(r.Context(), p.TenantID, id, final, result); ferr != nil {
		s.fail(w, r, ferr)
		return
	}
	s.auditOn(r, p, "cloud.maintenance_"+final, "managed_service", m.ResourceID, map[string]any{
		"request": id.String(), "provider": m.Provider, "action": m.Action, "requested_by": m.RequestedEmail, "result": result})
	writeJSON(w, r, http.StatusOK, map[string]any{"state": final, "result": result})
}
