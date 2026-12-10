package api

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/billing"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Console REST surface of the patch control plane (internal/server/patch).
//
// Reads are open to any authenticated caller in the tenant, like the other
// list endpoints. Every mutation is behind a patch.* permission (s.require;
// owner and admin hold them all, a custom role can add one), and the tenant
// always comes from the Principal, never from the path or body. The patch
// service audits each mutation on the tenant's hash chain in the same
// transaction as the state change, so these handlers add no second audit row.
// When the patch plane is not configured (no object store or sealer) every
// route answers 503, the same nil-safety the other optional services follow.

const patchNotConfigured = "patch control plane not configured"

// patchConfigured answers 503 and returns false when there is no patch plane,
// and 403 when the tenant does not hold the Patcher product.
//
// The console hides Patcher from a tenant without the entitlement, but a menu
// is not a boundary: the routes behind it have to refuse as well, or any
// signed-in member of a DLP-only tenant can list packages, upload bundles and
// register signing keys by calling them directly. The entitlement is read
// through the same seam the account view uses (entitledProducts), so the
// licence grant on-prem and tenant_entitlements in SaaS both count.
func (s *Server) patchConfigured(w http.ResponseWriter, r *http.Request) bool {
	if s.patch == nil {
		writeError(w, r, http.StatusServiceUnavailable, patchNotConfigured)
		return false
	}
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return false
	}
	for _, view := range s.visibleProducts(r.Context(), tenantID) {
		if view.Product == billing.ProductPatcher {
			return true
		}
	}
	writeError(w, r, http.StatusForbidden, "Patcher is not part of this account")
	return false
}

// readerTenant is the guard for patch reads: any authenticated caller, tenant
// taken from the Principal only.
func (s *Server) readerTenant(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return uuid.Nil, false
	}
	return tenantID, true
}

// patchErrText is what a patch sentinel error says to the console. The
// service wraps its sentinels as "patch: conflict: <reason>" (errf), and the
// reason is the whole point of the message -- but the "patch: conflict:" Go
// error prefix is not, and a 409 that reads "patch: conflict: you created
// this deployment" shows the error type, not the fact.
func patchErrText(err error) string {
	s := err.Error()
	for _, prefix := range []string{
		"patch: not found: ", "patch: conflict: ", "patch: invalid: ", "patch: forbidden: ",
	} {
		if rest := strings.TrimPrefix(s, prefix); rest != s {
			return rest
		}
	}
	return s
}

// patchFail maps the patch service's sentinels onto HTTP statuses.
func (s *Server) patchFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, patchsvc.ErrNotFound):
		writeError(w, r, http.StatusNotFound, patchErrText(err))
	case errors.Is(err, patchsvc.ErrConflict):
		writeError(w, r, http.StatusConflict, patchErrText(err))
	case errors.Is(err, patchsvc.ErrInvalid):
		writeError(w, r, http.StatusBadRequest, patchErrText(err))
	case errors.Is(err, patchsvc.ErrForbidden):
		writeError(w, r, http.StatusForbidden, patchErrText(err))
	case errors.Is(err, patchsvc.ErrUnavailable):
		writeError(w, r, http.StatusBadGateway, patchErrText(err))
	case errors.Is(err, patchsvc.ErrObjectsNotConfigured):
		writeError(w, r, http.StatusServiceUnavailable, "patch content store not configured")
	case errors.Is(err, objstore.ErrUnknownRegion):
		// F1: say why, instead of a 500 or "not configured".
		writeError(w, r, http.StatusConflict, "this workspace's data residency region is not served by this deployment")
	default:
		s.fail(w, r, err)
	}
}

// decodeOptionalJSON decodes a body that may be absent: an empty body leaves
// into untouched.
func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, into any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	if err := decodeJSON(w, r, into); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

type patchReasonRequest struct {
	Reason string `json:"reason"`
}

// patchActor is how the patch domain names a console user in its audit rows.
func patchActor(email string) string { return "user:" + email }

// handleListPatchPackages lists the catalog, optionally filtered by ?state=.
func (s *Server) handleListPatchPackages(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	pkgs, err := s.patch.ListPackages(r.Context(), tenantID, r.URL.Query().Get("state"))
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"packages": pkgs})
}

// handlePurgePatchPackage permanently removes a superseded or revoked package.
func (s *Server) handlePurgePatchPackage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	var req patchReasonRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if _, err := s.patch.PurgePackage(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), req.Reason); err != nil {
		s.patchFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePatchPackageAction approves, rejects or revokes a package. Approval
// publishes the content into the tenant's repository before the state changes.
func (s *Server) handlePatchPackageAction(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	action := r.PathValue("action")
	switch action {
	case "approve", "reject", "revoke":
	default:
		writeError(w, r, http.StatusBadRequest, "action must be approve, reject or revoke")
		return
	}
	var req patchReasonRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	var publish func(patchsvc.Package) error
	if action == "approve" {
		publish = s.patch.PublishFunc(p.TenantID)
	}
	pkg, err := s.patch.SetPackageState(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), action, req.Reason, publish)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, pkg)
}

// handleListPatchDeployments lists deployments, newest first.
func (s *Server) handleListPatchDeployments(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	ds, err := s.patch.ListDeployments(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"deployments": ds})
}

// handleCreatePatchDeployment records a deployment waiting for approval.
func (s *Server) handleCreatePatchDeployment(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	var n patchsvc.NewDeployment
	if err := decodeJSON(w, r, &n); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if n.PreScriptID != nil || n.PostScriptID != nil {
		// A pre/post-install script runs on every device the deployment
		// reaches: its author must be allowed to run scripts, and the
		// workspace must have scripts switched on (PRD 10.4).
		if _, ok := s.require(w, r, scriptRunPermission); !ok {
			return
		}
		if !s.requireScriptCapability(w, r, p) {
			return
		}
	}
	d, err := s.patch.CreateDeployment(r.Context(), p.TenantID, patchActor(p.Email), n)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, d)
}

// handleGetPatchDeployment returns a deployment with its targets: the
// two-phase state, deadline and overdue flag of each endpoint.
func (s *Server) handleGetPatchDeployment(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	d, ts, err := s.patch.GetDeployment(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	// Per-device pre-download progress while it waits for approval.
	pre, err := s.patch.DeploymentPrestage(r.Context(), tenantID, d.DeploymentID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"deployment": d, "targets": ts, "prestage": pre})
}

type patchInstallHaltRequest struct {
	Halt   bool   `json:"halt"`
	Reason string `json:"reason"`
}

// handleGetPatchInstallHalt reports the one workspace halt for new patch installs.
func (s *Server) handleGetPatchInstallHalt(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	h, err := s.patch.InstallHalt(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, h)
}

// handleSetPatchInstallHalt engages or clears that halt. A deployment's own
// pause is a different control and is left alone.
func (s *Server) handleSetPatchInstallHalt(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	var req patchInstallHaltRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	h, err := s.patch.SetInstallHalt(r.Context(), p.TenantID, patchActor(p.Email), req.Halt, req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, h)
}

// handlePatchDeploymentAction pauses, resumes, cancels or advances.
func (s *Server) handlePatchDeploymentAction(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	action := r.PathValue("action")
	switch action {
	case "pause", "resume", "cancel", "advance", "advance-all":
	default:
		writeError(w, r, http.StatusBadRequest, "action must be pause, resume, cancel, advance or advance-all")
		return
	}
	var req patchReasonRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if action == "advance-all" {
		// Through every remaining ring after the first, under the advance's
		// permission (patch.deploy); audited by the patch service.
		walk, d, err := s.patch.AdvanceThroughRings(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"))
		if err != nil {
			s.patchFail(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"deployment": d, "walk": walk})
		return
	}
	d, err := s.patch.DeploymentAction(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), action, req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, d)
}

// handleApprovePatchDeployment records the caller's approval (two-person rule).
func (s *Server) handleApprovePatchDeployment(w http.ResponseWriter, r *http.Request) {
	s.decidePatchDeployment(w, r, false)
}

// handleRejectPatchDeployment ends a deployment waiting for approval.
func (s *Server) handleRejectPatchDeployment(w http.ResponseWriter, r *http.Request) {
	s.decidePatchDeployment(w, r, true)
}

func (s *Server) decidePatchDeployment(w http.ResponseWriter, r *http.Request, reject bool) {
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	var req patchReasonRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	var (
		d   patchsvc.Deployment
		err error
	)
	if reject {
		d, err = s.patch.RejectDeployment(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), req.Reason)
	} else {
		d, err = s.patch.ApproveDeployment(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), req.Reason)
	}
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, d)
}

type patchInstallRequest struct {
	Scope patchsvc.TriggerScope `json:"scope"`
	// IgnoreWindow is a shorthand for scope.ignore_window. It only takes effect
	// when the deployment itself allows ignoring maintenance windows.
	IgnoreWindow bool   `json:"ignore_window"`
	Reason       string `json:"reason"`
}

// handleInstallPatchDeployment is the admin install trigger: it asks every
// selected endpoint that has already staged the package to install now.
// Owner/admin only, a reason is required, and the service touches only staged
// or deferred targets.
func (s *Server) handleInstallPatchDeployment(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchInstallNow)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	var req patchInstallRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	scope := req.Scope
	scope.IgnoreWindow = scope.IgnoreWindow || req.IgnoreWindow
	res, err := s.patch.TriggerInstall(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), scope, req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, res)
}

// handleRetryFailedPatchDeployment re-assigns failed targets back to assigned.
func (s *Server) handleRetryFailedPatchDeployment(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	n, err := s.patch.RetryFailed(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"))
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"retried": n})
}

// patchUploadDeadline bounds reading one uploaded bundle and answering: the
// console server's 30s read / 60s write timeouts are far too short for a
// multi-GiB bundle, so this route extends them for its own connection.
const patchUploadDeadline = time.Hour

// handleUploadPatchBundle is the live intake path: owner/admin (including an
// admin API key with the patch:intake scope, which is how a connected
// acquisition host pushes bundles to the hosted service, and what
// `dssonectl patch send -via api` uses on premises) posts one signed .pmb,
// either as the raw body (application/octet-stream; optional ?filename=) or
// as the "bundle" file of a multipart/form-data body. The body is capped at
// -patch-max-bundle-bytes and streamed to a scratch file under the patch
// quarantine directory; the service verifies it (signature against the
// tenant's trusted keys, payload hashes, vendor signatures) and records it,
// auditing on the tenant chain. 201 with the validated bundle, 422 with the
// rejected bundle and its failing checks.
func (s *Server) handleUploadPatchBundle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	limit := s.patch.MaxBundleBytes()
	if r.ContentLength > limit {
		writeError(w, r, http.StatusRequestEntityTooLarge, "bundle exceeds the upload limit")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(patchUploadDeadline))
	_ = rc.SetWriteDeadline(time.Now().Add(patchUploadDeadline))
	body := http.MaxBytesReader(w, r.Body, limit)

	var src io.Reader
	filename := r.URL.Query().Get("filename")
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case err == nil && mt == "application/octet-stream":
		src = body
	case err == nil && mt == "multipart/form-data" && params["boundary"] != "":
		mr := multipart.NewReader(body, params["boundary"])
		for {
			part, perr := mr.NextPart()
			if perr != nil {
				writeError(w, r, http.StatusBadRequest, "multipart body has no \"bundle\" file part")
				return
			}
			if part.FormName() == "bundle" {
				src = part
				if fn := part.FileName(); fn != "" {
					filename = fn
				}
				break
			}
			part.Close()
		}
	default:
		writeError(w, r, http.StatusUnsupportedMediaType, "send the bundle as application/octet-stream or multipart/form-data")
		return
	}
	filename = filepath.Base(strings.ReplaceAll(filename, `\`, "/"))
	if filename == "." || filename == "/" || filename == "" {
		filename = "upload.pmb"
	}
	if len(filename) > 200 {
		filename = filename[:200]
	}

	dir := filepath.Join(s.patch.QuarantineDir(), "uploads")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		s.fail(w, r, err)
		return
	}
	tmp, err := os.CreateTemp(dir, "upload-*.pmb")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, src)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "bundle exceeds the upload limit")
			return
		}
		writeError(w, r, http.StatusBadRequest, "reading the bundle failed")
		return
	}

	b, err := s.patch.IntakeFile(r.Context(), p.TenantID, tmp.Name(), patchsvc.IntakeOptions{
		Filename: filename, Actor: patchActor(p.Email), Adapter: "api",
	})
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	status := http.StatusCreated
	if b.State != "validated" {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, r, status, b)
}

type patchKeyRequest struct {
	PublicKey string   `json:"public_key"`
	Sources   []string `json:"sources"`
}

// handleListPatchKeys lists the tenant's trusted bundle-signing keys.
func (s *Server) handleListPatchKeys(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	keys, err := s.patch.ListTrustedKeys(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"keys": keys})
}

// handleRegisterPatchKey trusts a bundle-signing public key (owner/admin).
func (s *Server) handleRegisterPatchKey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchKeyManage)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	var req patchKeyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	k, err := s.patch.RegisterTrustedKey(r.Context(), p.TenantID, patchActor(p.Email), req.PublicKey, req.Sources)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, k)
}

// handleRetirePatchKey stops a key from signing new bundles (owner/admin).
func (s *Server) handleRetirePatchKey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchKeyManage)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	var req patchReasonRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	k, err := s.patch.RetireTrustedKey(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("key_id"), req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, k)
}

// handleListPatchNeeded returns a per-endpoint, per-approved-package gap
// report: every approved package that does not yet appear on each endpoint's
// inventory, grouped by endpoint and ordered by severity.
func (s *Server) handleListPatchNeeded(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	rep, err := s.patch.NeededReport(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	// The same compliance figure Home and the Patches page read, so no
	// reader of this report computes its own.
	comp, err := s.patch.Compliance(r.Context(), tenantID, "")
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"compliance":        comp,
		"needed":            rep.Endpoints,
		"approved_packages": rep.ApprovedPkgs,
		"total_endpoints":   rep.TotalEndpoints,
		"total_needed":      rep.TotalNeeded,
		"total_approved":    rep.TotalApproved,
		// Endpoints that have never reported an inventory: a gap on them is
		// unconfirmed, not confirmed.
		"inventory_unreported": rep.InventoryUnreported,
	})
}

// handlePatchReport generates a CSV or PDF report and streams it back.
func (s *Server) handlePatchReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	kind := r.URL.Query().Get("kind")
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "pdf" {
		writeError(w, r, http.StatusBadRequest, "format must be csv or pdf")
		return
	}
	ctx := r.Context()
	var rep patchsvc.Report
	var err error
	switch kind {
	case "compliance":
		group := r.URL.Query().Get("group")
		rep, err = s.patch.GenerateComplianceReport(ctx, p.TenantID, format, group)
	case "deployment":
		depID := r.URL.Query().Get("id")
		if depID == "" {
			writeError(w, r, http.StatusBadRequest, "id is required for deployment reports")
			return
		}
		rep, err = s.patch.GenerateDeploymentReport(ctx, p.TenantID, depID, format)
	case "endpoint":
		epID := r.URL.Query().Get("id")
		if epID == "" {
			writeError(w, r, http.StatusBadRequest, "id is required for endpoint reports")
			return
		}
		rep, err = s.patch.GenerateEndpointReport(ctx, p.TenantID, epID, format)
	case "evidence":
		depID := r.URL.Query().Get("id")
		if depID == "" {
			writeError(w, r, http.StatusBadRequest, "id is required for evidence reports")
			return
		}
		rep, err = s.patch.GenerateEvidenceReport(ctx, p.TenantID, depID, format)
	default:
		writeError(w, r, http.StatusBadRequest, "kind must be compliance, deployment, endpoint or evidence")
		return
	}
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	ext := rep.Format
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="patch-%s-%d.%s"`, kind, time.Now().Unix(), ext))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(rep.File)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rep.File)
}

// handlePatchFleetTrend returns the daily compliance trend as JSON.
func (s *Server) handlePatchFleetTrend(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	q := r.URL.Query()
	fromStr := q.Get("from")
	toStr := q.Get("to")
	if fromStr == "" || toStr == "" {
		writeError(w, r, http.StatusBadRequest, "from and to are required (YYYY-MM-DD)")
		return
	}
	from, err := time.Parse("2006-01-02", fromStr)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid from date")
		return
	}
	to, err := time.Parse("2006-01-02", toStr)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid to date")
		return
	}
	rows, err := s.patch.FleetDailyTrend(r.Context(), p.TenantID, from, to)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"trend": rows})
}

// handlePatchLifecycle is the per-package evidence export (G-89): catalog
// row, deployments, targets, exceptions, related audit, and chain status.
func (s *Server) handlePatchLifecycle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, r, http.StatusBadRequest, "package id is required")
		return
	}
	exp, err := s.patch.ExportLifecycle(r.Context(), p.TenantID, patchActor(p.Email), id)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="patch-lifecycle.json"`)
	writeJSON(w, r, http.StatusOK, exp)
}
