package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/infrapatch"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Infrastructure patching (PRD 7.10, 7.11, 7.14, 7.15, 7.16):
// internal/server/infrapatch.
//
// Who may do what:
//   - anyone in the workspace reads the inventory, advisories, clusters,
//     registered devices (never their credentials) and changes;
//   - patch.intake maintains the advisory catalogue;
//   - infra.device.manage registers network devices and hypervisor
//     managers with their credentials, reads them and takes configuration
//     backups (read-only on the device);
//   - patch.deploy defines clusters and requests, continues, halts or
//     cancels a change;
//   - patch.approve decides a change, and never one the same person
//     requested, and never with an API token.

func (s *Server) setupInfraPatch() {
	if s.infra != nil {
		return
	}
	s.infra = infrapatch.New(infrapatch.Options{DB: s.db, Sealer: s.sealer, Reach: s.siemReach, Log: s.log})
	s.infra.SetHosts(infrapatch.ScriptHosts{Svc: s.scripts.svc,
		Capability: itops.CapabilityCheck(s.db, protocol.CapabilityScriptExecution)})
}

// InfraPatch is the infrastructure patching service, for the background
// sweep that advances approved changes (cmd/dssone-server).
func (s *Server) InfraPatch() *infrapatch.Service { return s.infra }

func (s *Server) infraRoutes() {
	h := func(pattern string, fn http.HandlerFunc) { s.mux.Handle(pattern, s.authenticated(fn)) }
	h("GET /api/v1/infra/summary", s.handleInfraSummary)
	h("GET /api/v1/infra/products", s.handleInfraProducts)
	h("GET /api/v1/infra/inventory", s.handleInfraInventory)
	h("GET /api/v1/infra/advisories", s.handleInfraAdvisories)
	h("POST /api/v1/infra/advisories", s.handleInfraUpsertAdvisories)
	h("DELETE /api/v1/infra/advisories/{id}", s.handleInfraDeleteAdvisory)
	h("GET /api/v1/infra/clusters", s.handleInfraClusters)
	h("POST /api/v1/infra/clusters", s.handleInfraSaveCluster)
	h("PUT /api/v1/infra/clusters/{id}", s.handleInfraSaveCluster)
	h("GET /api/v1/infra/targets", s.handleInfraTargets)
	h("POST /api/v1/infra/targets", s.handleInfraCreateTarget)
	h("PUT /api/v1/infra/targets/{id}", s.handleInfraUpdateTarget)
	h("DELETE /api/v1/infra/targets/{id}", s.handleInfraDeleteTarget)
	h("POST /api/v1/infra/targets/{id}/refresh", s.handleInfraRefreshTarget)
	h("POST /api/v1/infra/targets/{id}/backups", s.handleInfraBackupTarget)
	h("GET /api/v1/infra/targets/{id}/backups", s.handleInfraListBackups)
	h("GET /api/v1/infra/backups/diff", s.handleInfraDiffBackups)
	h("GET /api/v1/infra/changes", s.handleInfraChanges)
	h("POST /api/v1/infra/changes", s.handleInfraRequestChange)
	h("GET /api/v1/infra/changes/{id}", s.handleInfraGetChange)
	h("POST /api/v1/infra/changes/{id}/{action}", s.handleInfraChangeAction)
}

func infraActor(p tenancy.Principal) infrapatch.Actor {
	return infrapatch.Actor{UserID: changeapproval.RequesterHuman(p), Email: p.Email,
		Machine: p.ServiceAccountTokenID != uuid.Nil}
}

func (s *Server) infraFail(w http.ResponseWriter, r *http.Request, err error) {
	msg := err.Error()
	for _, pre := range []string{"infrapatch: invalid: ", "infrapatch: conflict: ", "infrapatch: forbidden: ",
		"infrapatch: not found: ", "infrapatch: vendor unavailable: "} {
		msg = strings.TrimPrefix(msg, pre)
	}
	switch {
	case errors.Is(err, infrapatch.ErrNotFound):
		writeError(w, r, http.StatusNotFound, msg)
	case errors.Is(err, infrapatch.ErrInvalid), errors.Is(err, infrapatch.ErrManualUpgrade):
		writeError(w, r, http.StatusBadRequest, msg)
	case errors.Is(err, infrapatch.ErrConflict):
		writeError(w, r, http.StatusConflict, msg)
	case errors.Is(err, infrapatch.ErrForbidden):
		writeError(w, r, http.StatusForbidden, msg)
	case errors.Is(err, infrapatch.ErrUnavailable):
		writeError(w, r, http.StatusBadGateway, msg)
	case errors.Is(err, infrapatch.ErrNotConfigured):
		writeError(w, r, http.StatusServiceUnavailable, "infrastructure patching is not configured on this server")
	default:
		s.fail(w, r, err)
	}
}

func (s *Server) handleInfraSummary(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	out, err := s.infra.Summary(r.Context(), tenantID)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"categories": out})
}

func (s *Server) handleInfraProducts(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.readerTenant(w, r); !ok {
		return
	}
	rec := map[string]infrapatch.Recovery{}
	for _, k := range []string{infrapatch.KindFortiGate, infrapatch.KindPANOS, infrapatch.KindIOSXE,
		infrapatch.KindSSH, infrapatch.KindVCenter, infrapatch.KindProxmox} {
		rec[k] = infrapatch.VendorRecovery(k)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"products": infrapatch.Products, "vendor_recovery": rec})
}

func (s *Server) handleInfraInventory(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	out, err := s.infra.Inventory(r.Context(), tenantID, r.URL.Query().Get("category"))
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"assets": out})
}

func (s *Server) handleInfraAdvisories(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	out, err := s.infra.ListAdvisories(r.Context(), tenantID, r.URL.Query().Get("product"))
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"advisories": out})
}

// handleInfraUpsertAdvisories takes one entry, or a feed document
// {"source": "feed", "advisories": [...]}.
func (s *Server) handleInfraUpsertAdvisories(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	var in struct {
		infrapatch.Advisory
		Source     string                `json:"source"`
		Advisories []infrapatch.Advisory `json:"advisories"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	list, source := in.Advisories, "feed"
	if len(list) == 0 {
		list, source = []infrapatch.Advisory{in.Advisory}, "catalogue"
	}
	n, err := s.infra.UpsertAdvisories(r.Context(), p.TenantID, infraActor(p), list, source)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"written": n})
}

func (s *Server) handleInfraDeleteAdvisory(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "advisory")
	if !ok {
		return
	}
	if err := s.infra.DeleteAdvisory(r.Context(), p.TenantID, infraActor(p), id); err != nil {
		s.infraFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleInfraClusters(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	out, err := s.infra.ListClusters(r.Context(), tenantID)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"clusters": out})
}

func (s *Server) handleInfraSaveCluster(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var c infrapatch.Cluster
	if err := decodeJSON(w, r, &c); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	c.ID = uuid.Nil
	status := http.StatusCreated
	if r.PathValue("id") != "" {
		id, ok := pathUUID(w, r, "cluster")
		if !ok {
			return
		}
		c.ID, status = id, http.StatusOK
	}
	out, err := s.infra.SaveCluster(r.Context(), p.TenantID, infraActor(p), c)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, status, out)
}

func (s *Server) handleInfraTargets(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	out, err := s.infra.ListTargets(r.Context(), tenantID)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"targets": out})
}

func (s *Server) handleInfraCreateTarget(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.InfraDeviceManage)
	if !ok {
		return
	}
	var in infrapatch.NewTarget
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	out, err := s.infra.CreateTarget(r.Context(), p.TenantID, infraActor(p), in)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, out)
}

func (s *Server) handleInfraUpdateTarget(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.InfraDeviceManage)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "device")
	if !ok {
		return
	}
	var in infrapatch.NewTarget
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	out, err := s.infra.UpdateTarget(r.Context(), p.TenantID, infraActor(p), id, in)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleInfraDeleteTarget(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.InfraDeviceManage)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "device")
	if !ok {
		return
	}
	if err := s.infra.DeleteTarget(r.Context(), p.TenantID, infraActor(p), id); err != nil {
		s.infraFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleInfraRefreshTarget(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.InfraDeviceManage)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "device")
	if !ok {
		return
	}
	out, err := s.infra.RefreshTarget(r.Context(), p.TenantID, infraActor(p), id)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleInfraBackupTarget(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.InfraDeviceManage)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "device")
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = decodeOptionalJSON(w, r, &in)
	reason := in.Reason
	if strings.TrimSpace(reason) == "" {
		reason = "on demand"
	}
	out, err := s.infra.BackupTarget(r.Context(), p.TenantID, infraActor(p), id, nil, reason)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, out)
}

func (s *Server) handleInfraListBackups(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "device")
	if !ok {
		return
	}
	out, err := s.infra.ListBackups(r.Context(), tenantID, id)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"backups": out})
}

// handleInfraDiffBackups shows what changed between two backups, secrets
// masked. It opens sealed configurations, so it needs infra.device.manage
// and is audited.
func (s *Server) handleInfraDiffBackups(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.InfraDeviceManage)
	if !ok {
		return
	}
	before, err1 := uuid.Parse(r.URL.Query().Get("before"))
	after, err2 := uuid.Parse(r.URL.Query().Get("after"))
	if err1 != nil || err2 != nil {
		writeError(w, r, http.StatusBadRequest, "before and after are backup ids")
		return
	}
	out, err := s.infra.DiffBackups(r.Context(), p.TenantID, infraActor(p), before, after)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleInfraChanges(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	out, err := s.infra.ListChanges(r.Context(), tenantID, r.URL.Query().Get("category"))
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"changes": out})
}

func (s *Server) handleInfraGetChange(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "change")
	if !ok {
		return
	}
	out, err := s.infra.GetChange(r.Context(), tenantID, id)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleInfraRequestChange(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var in infrapatch.NewChange
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	out, err := s.infra.RequestChange(r.Context(), p.TenantID, infraActor(p), in)
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, out)
}

// handleInfraChangeAction: approve and reject need patch.approve; cancel,
// halt, continue and advance need patch.deploy.
func (s *Server) handleInfraChangeAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	perm := rbac.PatchDeploy
	switch action {
	case "approve", "reject":
		perm = rbac.PatchApprove
	case "cancel", "halt", "continue", "advance":
	default:
		writeError(w, r, http.StatusNotFound, "unknown action")
		return
	}
	p, ok := s.require(w, r, perm)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "change")
	if !ok {
		return
	}
	var in struct {
		Note string `json:"note"`
	}
	_ = decodeOptionalJSON(w, r, &in)
	a := infraActor(p)
	ctx := r.Context()
	var out infrapatch.Change
	var err error
	switch action {
	case "approve", "reject":
		out, err = s.infra.Decide(ctx, p.TenantID, a, id, action == "approve", in.Note)
	case "cancel":
		out, err = s.infra.Cancel(ctx, p.TenantID, a, id)
	case "halt":
		out, err = s.infra.Halt(ctx, p.TenantID, a, id, in.Note)
	case "continue":
		out, err = s.infra.Continue(ctx, p.TenantID, a, id, in.Note)
	case "advance":
		out, err = s.infra.Advance(ctx, p.TenantID, id)
	}
	if err != nil {
		s.infraFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}
