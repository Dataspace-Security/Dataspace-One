package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

const (
	// patchDownloadPath asks for a download grant; patchContentPath streams the
	// package when the backend cannot hand out a presigned URL.
	patchDownloadPath = "/api/agent/v1/patch/download"
	patchContentPath  = "/api/agent/v1/patch/content/{deployment}/{package}"
	// patchSyncPath is the device's patch check-in: it registers the endpoint,
	// reports assignment state and gets cancellations and refreshed tickets.
	patchSyncPath = "/api/agent/v1/patch/sync"
)

// patchStreamTimeout is how long one streamed package response may take.
const patchStreamTimeout = 30 * time.Minute

// maxPatchStreams is how many fleet packages the API tier streams at once.
// Each stream is copied from disk to the device; the cap keeps a mass
// rollout from opening one reader per device in the same process.
const maxPatchStreams = 8

var patchStreamSlots = make(chan struct{}, maxPatchStreams)

// maxPatchIDLen bounds the identifiers in a patch request; real ones are
// short business keys ("d-<12 hex>", vendor package ids).
const maxPatchIDLen = 256

// PatchDistributor is what the agent listener needs from the patch control
// plane. *patch.Service satisfies it; tests supply a fake.
type PatchDistributor interface {
	AuthorizeDownload(ctx context.Context, tenantID, deviceID uuid.UUID, deploymentID, packageID string) (patchsvc.DownloadGrant, error)
	OpenContent(ctx context.Context, tenantID, deviceID uuid.UUID, deploymentID, packageID string) (io.ReadCloser, objstore.ObjectInfo, string, error)
}

// PatchSyncer is the two-phase half of the patch control plane. It is a
// separate interface (checked by type assertion on whatever SetPatch was given)
// so a distributor that only serves downloads still satisfies PatchDistributor.
// *patch.Service implements both.
type PatchSyncer interface {
	Sync(ctx context.Context, tenantID, deviceID uuid.UUID, req patchsvc.SyncRequest) (patchsvc.SyncResponse, error)
}

// PatchAssignmentFailer lets a command's failure reach the patch target it was
// dispatched for. Like PatchSyncer it is found by type assertion on whatever
// SetPatch was given; *patch.Service implements it.
type PatchAssignmentFailer interface {
	FailAssignment(ctx context.Context, tenantID, deviceID, commandID uuid.UUID, reason string) error
}

// SetPatch wires patch distribution. Set once at startup; until then the patch
// routes answer 503 rather than panicking, like commands.
func (s *Server) SetPatch(p PatchDistributor) { s.patch = p }

// downloadRequest names what the device wants. It carries no sha, size or URL:
// those come from the catalog row, never from the caller.
type downloadRequest struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
}

// writePatchError maps the patch service's sentinels onto HTTP. "Not found"
// covers every assignment that is not this device's, so a device cannot tell a
// deployment that does not exist from one aimed at another endpoint.
func (s *Server) writePatchError(w http.ResponseWriter, err error, device tenancy.Device) {
	switch {
	case errors.Is(err, patchsvc.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, patchsvc.ErrForbidden):
		writeError(w, http.StatusForbidden, "download not permitted")
	case errors.Is(err, patchsvc.ErrObjectsNotConfigured):
		writeError(w, http.StatusServiceUnavailable, "patch distribution is not configured")
	case errors.Is(err, objstore.ErrUnknownRegion):
		// F1: the tenant's residency region is not served here.
		writeError(w, http.StatusServiceUnavailable, "patch content is not available in this workspace's data residency region")
	default:
		s.log.Error("patch distribution", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// peerIP is the transport peer address of the mTLS connection, for the audited
// download grant. It deliberately ignores X-Forwarded-For (a header the device
// controls); behind a load balancer it is the balancer's address.
func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// handlePatchDownload returns a download grant for one (deployment, package).
// Device and tenant come only from the client certificate.
func (s *Server) handlePatchDownload(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.patch == nil {
		writeError(w, http.StatusServiceUnavailable, "patch distribution is not configured")
		return
	}

	var req downloadRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if req.DeploymentID == "" || req.PackageID == "" ||
		len(req.DeploymentID) > maxPatchIDLen || len(req.PackageID) > maxPatchIDLen {
		writeError(w, http.StatusBadRequest, "deployment_id and package_id are required")
		return
	}

	grant, err := s.patch.AuthorizeDownload(patchsvc.WithClientIP(r.Context(), peerIP(r)), device.TenantID, device.DeviceID, req.DeploymentID, req.PackageID)
	if err != nil {
		s.writePatchError(w, err, device)
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

// handlePatchSync is the device's patch check-in. Tenant and device come only
// from the client certificate; the body is the report (inventory and the state
// of each assignment) and carries no identity the server would trust. The
// state machine, the defer rules and the cancellations are enforced by the
// patch service; this handler only decodes and maps errors.
func (s *Server) handlePatchSync(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	syncer, ok := s.patch.(PatchSyncer)
	if !ok { // also false while s.patch is nil
		writeError(w, http.StatusServiceUnavailable, "patch distribution is not configured")
		return
	}

	var req patchsvc.SyncRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	resp, err := syncer.Sync(r.Context(), device.TenantID, device.DeviceID, req)
	if err != nil {
		if errors.Is(err, patchsvc.ErrInvalid) {
			writeError(w, http.StatusBadRequest, "malformed request")
			return
		}
		s.writePatchError(w, err, device)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// handlePatchInstallCheck rechecks live state for the certificate's assignment.
// Refusal (including an unknown assignment) is not an authentication failure.
func (s *Server) handlePatchInstallCheck(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	checker, ok := s.patch.(interface {
		InstallAllowed(context.Context, uuid.UUID, uuid.UUID, string, string) (bool, error)
	})
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "patch distribution is not configured")
		return
	}
	var req protocol.PatchInstallCheckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil ||
		req.DeploymentID == "" || req.PackageID == "" ||
		len(req.DeploymentID) > maxPatchIDLen || len(req.PackageID) > maxPatchIDLen {
		writeError(w, http.StatusBadRequest, "valid deployment_id and package_id are required")
		return
	}
	allowed, err := checker.InstallAllowed(r.Context(), device.TenantID, device.DeviceID, req.DeploymentID, req.PackageID)
	if err != nil {
		s.writePatchError(w, err, device)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, protocol.PatchInstallCheckResponse{Allowed: allowed})
}

// handlePatchContent streams a package for a device whose grant mode is
// stream. It authorizes exactly like the grant and is refused when the grant
// would have been presigned.
func (s *Server) handlePatchContent(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.patch == nil {
		writeError(w, http.StatusServiceUnavailable, "patch distribution is not configured")
		return
	}

	deployment, pkg := r.PathValue("deployment"), r.PathValue("package")
	if deployment == "" || pkg == "" || len(deployment) > maxPatchIDLen || len(pkg) > maxPatchIDLen {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}

	select {
	case patchStreamSlots <- struct{}{}:
		defer func() { <-patchStreamSlots }()
	default:
		w.Header().Set("Retry-After", "15")
		writeError(w, http.StatusTooManyRequests, "the server is already streaming patches to other devices; try again shortly")
		return
	}

	rc, info, sha, err := s.patch.OpenContent(r.Context(), device.TenantID, device.DeviceID, deployment, pkg)
	if err != nil {
		s.writePatchError(w, err, device)
		return
	}
	defer rc.Close()

	// The listener's WriteTimeout is sized for small JSON; a package can take
	// minutes on a slow link. Extend the deadline for this response only.
	// Best-effort: a wrapper that cannot do it leaves the server default.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(patchStreamTimeout))

	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("ETag", `"`+sha+`"`)

	// A seekable backend (the filesystem) gets Range support, so an interrupted
	// download resumes. A plain stream (S3 body) is sent whole.
	if rs, ok := rc.(io.ReadSeeker); ok {
		http.ServeContent(w, r, "", info.ModTime, rs)
		return
	}
	h.Set("Content-Length", strconv.FormatInt(info.Size, 10))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, rc); err != nil {
		s.log.Warn("patch content stream interrupted", "err", err, "device_id", device.DeviceID)
	}
}

// PatchRelayer serves gateway relays (feature 35). Found by type assertion on
// whatever SetPatch was given; *patch.Service implements it.
type PatchRelayer interface {
	RelayObject(ctx context.Context, tenantID, relayID uuid.UUID, sha string) (string, io.ReadCloser, objstore.ObjectInfo, error)
}

// handleRelayObject: GET /api/agent/v1/patch/relay-object/{sha}. A gateway
// relay fetching an object its site needs: a redirect to the presigned or
// vendor URL, or the bytes.
func (s *Server) handleRelayObject(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	relayer, ok := s.patch.(PatchRelayer)
	if s.patch == nil || !ok {
		writeError(w, http.StatusServiceUnavailable, "patch distribution is not configured")
		return
	}
	sha := r.PathValue("sha")
	select {
	case patchStreamSlots <- struct{}{}:
		defer func() { <-patchStreamSlots }()
	default:
		w.Header().Set("Retry-After", "15")
		writeError(w, http.StatusTooManyRequests, "the server is already streaming patches; try again shortly")
		return
	}
	redirect, rc, info, err := relayer.RelayObject(r.Context(), device.TenantID, device.DeviceID, sha)
	if err != nil {
		s.writePatchError(w, err, device)
		return
	}
	if redirect != "" {
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, redirect, http.StatusTemporaryRedirect)
		return
	}
	defer rc.Close()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(patchStreamTimeout))
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.FormatInt(info.Size, 10))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, rc); err != nil {
		s.log.Warn("relay object stream interrupted", "err", err, "device_id", device.DeviceID)
	}
}
