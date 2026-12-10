package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/scripts"
	"github.com/dataspace-security/dssone/internal/server/servers"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Servers (PRD 13, 0572): the server inventory (devices tagged server),
// clusters, dependencies, and rolling patch runs. Cluster and dependency
// changes are admin-only; starting a rolling run needs patch.deploy, and
// script.run as well when the cluster has drain hooks, because the run
// starts those scripts in the caller's name.
//
//	GET    /api/v1/servers
//	GET    /api/v1/servers/clusters
//	POST   /api/v1/servers/clusters
//	PUT    /api/v1/servers/clusters/{id}
//	DELETE /api/v1/servers/clusters/{id}
//	GET    /api/v1/servers/dependencies
//	POST   /api/v1/servers/dependencies
//	DELETE /api/v1/servers/dependencies/{id}
//	GET    /api/v1/servers/rolling-runs
//	POST   /api/v1/servers/rolling-runs
//	GET    /api/v1/servers/rolling-runs/{id}
//	POST   /api/v1/servers/rolling-runs/{id}/cancel
//	POST   /api/v1/servers/rolling-runs/{id}/retry

func (s *Server) registerServerRoutes() {
	s.mux.Handle("GET /api/v1/servers", s.authenticated(s.handleListServers))
	s.mux.Handle("GET /api/v1/servers/clusters", s.authenticated(s.handleListClusters))
	s.mux.Handle("POST /api/v1/servers/clusters", s.authenticated(s.handleSaveCluster))
	s.mux.Handle("PUT /api/v1/servers/clusters/{id}", s.authenticated(s.handleSaveCluster))
	s.mux.Handle("DELETE /api/v1/servers/clusters/{id}", s.authenticated(s.handleDeleteCluster))
	s.mux.Handle("GET /api/v1/servers/dependencies", s.authenticated(s.handleListServerDependencies))
	s.mux.Handle("POST /api/v1/servers/dependencies", s.authenticated(s.handleAddDependency))
	s.mux.Handle("DELETE /api/v1/servers/dependencies/{id}", s.authenticated(s.handleDeleteDependency))
	s.mux.Handle("GET /api/v1/servers/rolling-runs", s.authenticated(s.handleListRollingRuns))
	s.mux.Handle("POST /api/v1/servers/rolling-runs", s.authenticated(s.handleStartRollingRun))
	s.mux.Handle("GET /api/v1/servers/rolling-runs/{id}", s.authenticated(s.handleGetRollingRun))
	s.mux.Handle("POST /api/v1/servers/rolling-runs/{id}/cancel", s.authenticated(s.handleRollingRunAction))
	s.mux.Handle("POST /api/v1/servers/rolling-runs/{id}/retry", s.authenticated(s.handleRollingRunAction))
}

// RollingRuns is the rolling-run orchestrator, nil without the patch
// control plane. The server runs its loop (RunLoop) on console replicas.
func (s *Server) RollingRuns() *servers.Service {
	s.rollingMu.Lock()
	defer s.rollingMu.Unlock()
	if s.rolling == nil && s.patch != nil {
		var hooks servers.Hooks
		if s.scripts.svc != nil && s.scripts.svc.Ready() {
			hooks = scriptHooks{s: s}
		}
		s.rolling = servers.New(s.db, s.patch, hooks, s.log)
	}
	return s.rolling
}

// scriptHooks runs drain hooks through the script library, as one-device
// runs the run's own audit trail names.
type scriptHooks struct{ s *Server }

func (h scriptHooks) Start(ctx context.Context, tenantID, scriptID, deviceID uuid.UUID, reason string) (uuid.UUID, error) {
	if h.s.scripts.capability != nil {
		on, err := h.s.scripts.capability(ctx, tenantID)
		if err != nil {
			return uuid.Nil, err
		}
		if !on {
			return uuid.Nil, errors.New("script execution is switched off under Security controls")
		}
	}
	run, err := h.s.scripts.svc.Start(ctx, tenantID, scripts.RunRequest{
		ScriptID: scriptID, DeviceIDs: []uuid.UUID{deviceID}, Reason: reason,
		Actor:  scripts.Actor{Email: servers.Actor, AuditExtra: map[string]any{"rolling_patch": true}},
		Source: "rolling_patch",
	})
	return run.ID, err
}

func (h scriptHooks) Result(ctx context.Context, tenantID, runID uuid.UUID) (bool, bool, string, error) {
	sum, err := h.s.scripts.svc.Summary(ctx, tenantID, runID)
	if err != nil {
		return false, false, "", err
	}
	if !sum.Done {
		return false, false, "", nil
	}
	if sum.Failed > 0 || sum.Succeeded+sum.Fixed+sum.Compliant == 0 {
		return true, false, "The script did not finish successfully; see Scripts, Runs.", nil
	}
	return true, true, "", nil
}

func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	out, err := s.db.ListServers(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"servers": out})
}

func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	out, err := s.db.ListClusters(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"clusters": out})
}

type clusterRequest struct {
	Name               string                 `json:"name"`
	MinHealthy         int                    `json:"min_healthy"`
	HealthChecks       []protocol.HealthCheck `json:"health_checks"`
	PreHookScriptID    *uuid.UUID             `json:"pre_hook_script_id"`
	PostHookScriptID   *uuid.UUID             `json:"post_hook_script_id"`
	HookTimeoutMinutes int                    `json:"hook_timeout_minutes"`
	Members            []uuid.UUID            `json:"members"`
}

func (s *Server) handleSaveCluster(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req clusterRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	switch {
	case req.Name == "" || len(req.Name) > 100:
		writeError(w, r, http.StatusBadRequest, "a name of 1 to 100 characters is required")
		return
	case req.MinHealthy < 0 || req.MinHealthy > 1000:
		writeError(w, r, http.StatusBadRequest, "min_healthy must be between 0 and 1000")
		return
	case req.HookTimeoutMinutes != 0 && (req.HookTimeoutMinutes < 1 || req.HookTimeoutMinutes > 240):
		writeError(w, r, http.StatusBadRequest, "hook_timeout_minutes must be between 1 and 240")
		return
	case len(req.Members) > 200 || len(req.HealthChecks) > 20:
		writeError(w, r, http.StatusBadRequest, "at most 200 members and 20 health checks")
		return
	case len(req.Members) > 0 && req.MinHealthy >= len(req.Members):
		writeError(w, r, http.StatusBadRequest, "min_healthy must be less than the number of members, or no member could ever be patched")
		return
	}
	for i, c := range req.HealthChecks {
		if err := protocol.ValidateHealthCheck(c); err != nil {
			writeError(w, r, http.StatusBadRequest, "health check "+strconv.Itoa(i+1)+": "+err.Error())
			return
		}
	}
	// Hooks run without a second person's approval each time, so a hook
	// must not be a high-tier script (installs, deletes, network changes).
	for _, id := range []*uuid.UUID{req.PreHookScriptID, req.PostHookScriptID} {
		if id == nil {
			continue
		}
		sc, err := s.db.GetScript(r.Context(), p.TenantID, *id)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "no such script for a hook")
			return
		}
		if sc.Current.Tier == protocol.ScriptTierHigh {
			writeError(w, r, http.StatusBadRequest, "a drain hook cannot be a high-tier script: it runs on each member without a second approval")
			return
		}
	}
	checks, _ := json.Marshal(req.HealthChecks)
	if req.HealthChecks == nil {
		checks = []byte("[]")
	}
	c := store.ServerCluster{Name: req.Name, MinHealthy: req.MinHealthy, HealthChecks: checks,
		PreHookScriptID: req.PreHookScriptID, PostHookScriptID: req.PostHookScriptID,
		HookTimeoutMinutes: req.HookTimeoutMinutes, CreatedBy: p.Email}
	action := "server_cluster.create"
	if idText := r.PathValue("id"); idText != "" {
		id, err := uuid.Parse(idText)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed cluster id")
			return
		}
		c.ID, action = id, "server_cluster.update"
	}
	out, err := s.db.SaveCluster(r.Context(), p.TenantID, c, req.Members)
	switch {
	case errors.Is(err, store.ErrClusterNotFound):
		writeError(w, r, http.StatusNotFound, "no such cluster")
		return
	case errors.Is(err, store.ErrClusterExists):
		writeError(w, r, http.StatusConflict, "a cluster with that name already exists")
		return
	case errors.Is(err, store.ErrNotServer):
		writeError(w, r, http.StatusBadRequest, "every member must be a device tagged server (Devices, Remote)")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, action, "server_cluster", out.ID.String(), map[string]any{
		"name": out.Name, "min_healthy": out.MinHealthy, "members": len(out.Members),
		"pre_hook": out.PreHookScriptID, "post_hook": out.PostHookScriptID, "health_checks": req.HealthChecks,
	})
	status := http.StatusOK
	if action == "server_cluster.create" {
		status = http.StatusCreated
	}
	writeJSON(w, r, status, out)
}

func (s *Server) handleDeleteCluster(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed cluster id")
		return
	}
	if err := s.db.DeleteCluster(r.Context(), p.TenantID, id); errors.Is(err, store.ErrClusterNotFound) {
		writeError(w, r, http.StatusNotFound, "no such cluster")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "server_cluster.delete", "server_cluster", id.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListServerDependencies(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	out, err := s.db.ListDependencies(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"dependencies": out})
}

type dependencyRequest struct {
	From    uuid.UUID `json:"from_device"`
	To      uuid.UUID `json:"to_device"`
	Port    *int      `json:"port"`
	Service string    `json:"service"`
}

func (s *Server) handleAddDependency(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req dependencyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Service = strings.TrimSpace(req.Service)
	switch {
	case req.From == uuid.Nil || req.To == uuid.Nil || req.From == req.To:
		writeError(w, r, http.StatusBadRequest, "name two different devices")
		return
	case req.Port != nil && (*req.Port < 1 || *req.Port > 65535):
		writeError(w, r, http.StatusBadRequest, "port must be between 1 and 65535")
		return
	case len(req.Service) > 100:
		writeError(w, r, http.StatusBadRequest, "the service name is at most 100 characters")
		return
	}
	d, err := s.db.AddDependency(r.Context(), p.TenantID, store.Dependency{From: req.From, To: req.To, Port: req.Port, Service: req.Service}, p.Email)
	switch {
	case errors.Is(err, store.ErrDependencyExists):
		writeError(w, r, http.StatusConflict, "that dependency is already declared")
		return
	case errors.Is(err, store.ErrDeviceNotFound):
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "server_dependency.add", "server_dependency", d.ID.String(), map[string]any{
		"from": req.From, "to": req.To, "port": req.Port, "service": req.Service})
	writeJSON(w, r, http.StatusCreated, d)
}

func (s *Server) handleDeleteDependency(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed id")
		return
	}
	if err := s.db.DeleteDependency(r.Context(), p.TenantID, id); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such dependency")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "server_dependency.delete", "server_dependency", id.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListRollingRuns(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	out, err := s.db.ListRollingRuns(r.Context(), p.TenantID, 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"runs": out})
}

func (s *Server) handleGetRollingRun(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed id")
		return
	}
	run, err := s.db.GetRollingRun(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrRollingRunNotFound) {
		writeError(w, r, http.StatusNotFound, "no such run")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, run)
}

type rollingRunRequest struct {
	ClusterID uuid.UUID `json:"cluster_id"`
	PackageID string    `json:"package_id"`
	Reason    string    `json:"reason"`
}

func (s *Server) handleStartRollingRun(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	svc := s.RollingRuns()
	if svc == nil {
		writeError(w, r, http.StatusServiceUnavailable, "patch management is not configured on this server")
		return
	}
	var req rollingRunRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || len(req.Reason) > 500 || strings.TrimSpace(req.PackageID) == "" {
		writeError(w, r, http.StatusBadRequest, "a package and a reason (at most 500 characters) are required")
		return
	}
	c, err := s.db.GetCluster(r.Context(), p.TenantID, req.ClusterID)
	if errors.Is(err, store.ErrClusterNotFound) {
		writeError(w, r, http.StatusNotFound, "no such cluster")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if c.PreHookScriptID != nil || c.PostHookScriptID != nil {
		if _, ok := s.requireWith(w, r, rbac.ScriptRun, "this cluster's drain hooks are scripts: starting the run needs script.run as well"); !ok {
			return
		}
	}
	run, err := svc.Start(r.Context(), p.TenantID, req.ClusterID, strings.TrimSpace(req.PackageID), req.Reason, p.Email)
	switch {
	case errors.Is(err, servers.ErrNoMembers):
		writeError(w, r, http.StatusConflict, "the cluster has no members")
		return
	case errors.Is(err, servers.ErrNoHooks):
		writeError(w, r, http.StatusServiceUnavailable, err.Error())
		return
	case err != nil:
		s.patchFail(w, r, err)
		return
	}
	s.auditOn(r, p, "rolling_run.start", "rolling_run", run.ID.String(), map[string]any{
		"cluster": c.Name, "package_id": run.PackageID, "deployment_id": run.DeploymentID, "reason": req.Reason,
		"order": hostnames(run.Steps)})
	writeJSON(w, r, http.StatusCreated, run)
}

func hostnames(steps []store.RollingStep) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.Hostname)
	}
	return out
}

func (s *Server) handleRollingRunAction(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	svc := s.RollingRuns()
	if svc == nil {
		writeError(w, r, http.StatusServiceUnavailable, "patch management is not configured on this server")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSON(w, r, &req)
	action := "retry"
	if strings.HasSuffix(r.URL.Path, "/cancel") {
		action = "cancel"
		if strings.TrimSpace(req.Reason) == "" {
			writeError(w, r, http.StatusBadRequest, "a reason is required to cancel")
			return
		}
		err = svc.Cancel(r.Context(), p.TenantID, id, p.Email, strings.TrimSpace(req.Reason))
	} else {
		err = svc.Retry(r.Context(), p.TenantID, id)
	}
	if errors.Is(err, store.ErrRollingRunNotFound) {
		writeError(w, r, http.StatusNotFound, "no such run")
		return
	}
	if err != nil {
		writeError(w, r, http.StatusConflict, err.Error())
		return
	}
	s.auditOn(r, p, "rolling_run."+action, "rolling_run", id.String(), map[string]any{"reason": req.Reason})
	run, err := s.db.GetRollingRun(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, run)
}

// rollingLoopEvery is how often rolling runs are stepped.
const rollingLoopEvery = 30 * time.Second

// RunRollingRuns steps rolling runs until ctx ends (console replicas).
func (s *Server) RunRollingRuns(ctx context.Context) {
	if svc := s.RollingRuns(); svc != nil {
		svc.RunLoop(ctx, rollingLoopEvery)
	}
}
