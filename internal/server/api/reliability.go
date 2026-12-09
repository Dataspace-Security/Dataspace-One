package api

import (
	"errors"
	"github.com/dataspace-security/dssone/internal/server/store"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dataspace-security/dssone/internal/server/flags"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Control-plane reliability surfaces (PRD 23-24): operator feature flags,
// and the health of the outbound integrations and the background queues.

func (s *Server) reliabilityRoutes() {
	// A workspace reads its own resolved flags: the console hides what is
	// dark for it. Every role may read; nobody in a workspace may write.
	s.mux.Handle("GET /api/v1/flags", s.authenticated(s.handleGetFlags))

	// The operator plane, behind s.platformAuthorized like the rest of it.
	s.mux.HandleFunc("GET /api/v1/platform/flags", s.handlePlatformListFlags)
	s.mux.HandleFunc("PUT /api/v1/platform/flags/{flag}", s.handlePlatformSetFlag)
	s.mux.HandleFunc("DELETE /api/v1/platform/flags/{flag}", s.handlePlatformClearFlag)
	s.mux.HandleFunc("GET /api/v1/platform/health/integrations", s.handlePlatformIntegrationHealth)
}

// flagged answers 404 when a flag is off for the caller's workspace: a dark
// feature does not exist yet, as far as that workspace can tell.
func (s *Server) flagged(flag string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, err := tenancy.TenantID(r.Context())
		if err == nil && !s.flags.Enabled(r.Context(), tenantID, flag) {
			writeErrorCode(w, r, http.StatusNotFound, "feature_not_available",
				"This feature is not available in this workspace yet.", map[string]any{"flag": flag})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleGetFlags(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"flags": s.flags.For(r.Context(), tenantID)})
}

func (s *Server) handlePlatformListFlags(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	overrides, err := s.db.ListFlagOverrides(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if overrides == nil {
		overrides = []store.FlagOverride{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"catalogue": flags.Catalogue(), "overrides": overrides})
}

type flagBody struct {
	Enabled *bool  `json:"enabled"`
	Tenant  string `json:"tenant"` // slug; empty for the deployment-wide override
	Note    string `json:"note"`
}

// flagTarget resolves the optional tenant slug of a flag override.
func (s *Server) flagTarget(w http.ResponseWriter, r *http.Request, slug string) (*uuid.UUID, bool) {
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return nil, true
	}
	t, err := s.db.OperatorTenantBySlug(r.Context(), slug)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no workspace with that address")
		return nil, false
	}
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	return &t.ID, true
}

// handlePlatformSetFlag: PUT /api/v1/platform/flags/{flag}
// {enabled, tenant?, note}. Allowed on-prem too: a flag is a release tool,
// not a commercial fact, so the licence does not govern it.
func (s *Server) handlePlatformSetFlag(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	name := r.PathValue("flag")
	if !flags.Known(name) {
		writeError(w, r, http.StatusNotFound, "no such flag")
		return
	}
	var body flagBody
	if err := decodeJSON(w, r, &body); err != nil || body.Enabled == nil {
		writeError(w, r, http.StatusBadRequest, "enabled (true or false) is required")
		return
	}
	tenant, ok := s.flagTarget(w, r, body.Tenant)
	if !ok {
		return
	}
	if err := s.db.SetFlagOverride(r.Context(), name, tenant, *body.Enabled, strings.TrimSpace(body.Note), platformActor(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.flags.Invalidate()
	s.auditPlatformAct(r, "platform.flag.set", "flag", name, tenant, map[string]any{
		"flag": name, "enabled": *body.Enabled, "tenant": body.Tenant, "note": body.Note,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"flag": name, "tenant": body.Tenant, "enabled": *body.Enabled})
}

// handlePlatformClearFlag: DELETE /api/v1/platform/flags/{flag}?tenant=slug.
func (s *Server) handlePlatformClearFlag(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	name := r.PathValue("flag")
	if !flags.Known(name) {
		writeError(w, r, http.StatusNotFound, "no such flag")
		return
	}
	slug := r.URL.Query().Get("tenant")
	tenant, ok := s.flagTarget(w, r, slug)
	if !ok {
		return
	}
	if err := s.db.ClearFlagOverride(r.Context(), name, tenant); err != nil {
		s.fail(w, r, err)
		return
	}
	s.flags.Invalidate()
	s.auditPlatformAct(r, "platform.flag.clear", "flag", name, tenant, map[string]any{"flag": name, "tenant": slug})
	writeJSON(w, r, http.StatusOK, map[string]any{"flag": name, "tenant": slug, "cleared": true})
}

// handlePlatformIntegrationHealth: GET /api/v1/platform/health/integrations.
// Every outbound circuit breaker with its host, and the job and patch queue
// depths -- the operator's view across tenants.
func (s *Server) handlePlatformIntegrationHealth(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	ctx := r.Context()
	out := map[string]any{"circuit_breakers": s.breakers.Snapshot(), "checked_at": time.Now().UTC()}
	if q, err := s.db.JobQueueStats(ctx); err == nil {
		out["job_queue"] = q
	} else {
		out["job_queue_error"] = err.Error()
	}
	if q, err := s.db.PatchQueueStats(ctx, time.Now()); err == nil {
		out["patch_queue"] = q
	} else {
		out["patch_queue_error"] = err.Error()
	}
	writeJSON(w, r, http.StatusOK, out)
}
