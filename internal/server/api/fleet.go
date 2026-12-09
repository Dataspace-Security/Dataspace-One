package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Fleet endpoints (gaps-p7): device facts, moving a device between groups,
// installing a patch on one device, the patch rescan, the software catalogue
// policy and summary, and file-integrity watched paths and change review.
//
// Every read is tenant-scoped through InTenant (RLS) and the principal's
// tenant; every write is role-gated like its neighbours and audited.

func (s *Server) fleetRoutes() {
	s.mux.Handle("GET /api/v1/devices/facts", s.authenticated(s.handleListDeviceFacts))
	s.mux.Handle("GET /api/v1/devices/{id}/facts", s.authenticated(s.handleGetDeviceFacts))
	s.mux.Handle("PUT /api/v1/devices/{id}/group", s.authenticated(s.handleSetDeviceGroup))
	s.mux.Handle("POST /api/v1/devices/{id}/patches/{package}/install", s.authenticated(s.handleInstallPatchOnDevice))
	s.mux.Handle("GET /api/v1/patch/scan", s.authenticated(s.handleGetPatchScan))
	s.mux.Handle("POST /api/v1/patch/scan", s.authenticated(s.handlePatchScan))
	s.mux.Handle("GET /api/v1/software/summary", s.authenticated(s.handleSoftwareSummary))
	s.mux.Handle("GET /api/v1/software/policy", s.authenticated(s.handleListSoftwarePolicy))
	s.mux.Handle("PUT /api/v1/software/policy", s.authenticated(s.handlePutSoftwarePolicy))
	s.mux.Handle("DELETE /api/v1/software/policy/{id}", s.authenticated(s.handleDeleteSoftwarePolicy))
	s.mux.Handle("GET /api/v1/fim/watches", s.authenticated(s.handleListFIMWatches))
	s.mux.Handle("POST /api/v1/fim/watches", s.authenticated(s.handleCreateFIMWatch))
	s.mux.Handle("PUT /api/v1/fim/watches/{id}", s.authenticated(s.handleUpdateFIMWatch))
	s.mux.Handle("DELETE /api/v1/fim/watches/{id}", s.authenticated(s.handleDeleteFIMWatch))
	s.mux.Handle("GET /api/v1/fim/changes", s.authenticated(s.handleListFIMChanges))
	s.mux.Handle("POST /api/v1/fim/changes/review", s.authenticated(s.handleReviewFIMChange))
}

// --- Device facts -------------------------------------------------------------

type deviceFactsJSON struct {
	DeviceID uuid.UUID `json:"device_id"`
	// Reported is false while the device's agent has never sent facts (an
	// agent older than them): every other field is then empty, and the
	// console says "not reported by this agent version".
	Reported bool `json:"reported"`
	// PrimaryUser is shown under the tenant's pseudonym setting;
	// PrimaryUserPseudonym says it is a pseudonym.
	PrimaryUser          string     `json:"primary_user"`
	PrimaryUserPseudonym bool       `json:"primary_user_pseudonym,omitempty"`
	PrimaryUserAt        *time.Time `json:"primary_user_at,omitempty"`
	IPAddress            string     `json:"ip_address"`
	DiskEncryption       string     `json:"disk_encryption"`
	DiskEncryptionMethod string     `json:"disk_encryption_method"`
	DiskFreeBytes        int64      `json:"disk_free_bytes"`
	DiskTotalBytes       int64      `json:"disk_total_bytes"`
	AgentCPUPercent      *float64   `json:"agent_cpu_percent,omitempty"`
	AgentCPUAt           *time.Time `json:"agent_cpu_at,omitempty"`
	CollectedAt          *time.Time `json:"collected_at,omitempty"`
	ReportedAt           *time.Time `json:"reported_at,omitempty"`
}

func showFacts(view interface {
	User(string, bool) (string, bool)
}, f store.DeviceFacts, reported bool) deviceFactsJSON {
	out := deviceFactsJSON{DeviceID: f.DeviceID, Reported: reported}
	if !reported {
		return out
	}
	out.PrimaryUser, out.PrimaryUserPseudonym = view.User(f.PrimaryUser, false)
	out.PrimaryUserAt = f.PrimaryUserAt
	out.IPAddress = f.IPAddress
	out.DiskEncryption, out.DiskEncryptionMethod = f.DiskEncryption, f.DiskEncryptionMethod
	out.DiskFreeBytes, out.DiskTotalBytes = f.DiskFreeBytes, f.DiskTotalBytes
	// The CPU figure is the heartbeat's; an agent new enough to send facts
	// measures it (older ones always sent 0), so it is shown only with them.
	cpu := f.AgentCPUPercent
	out.AgentCPUPercent, out.AgentCPUAt = &cpu, f.AgentCPUAt
	out.CollectedAt = f.CollectedAt
	at := f.ReportedAt
	out.ReportedAt = &at
	return out
}

// handleListDeviceFacts serves the Devices list's Person column: every role
// that reads the device list reads this, under the pseudonym setting.
func (s *Server) handleListDeviceFacts(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	facts, err := s.db.ListDeviceFacts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	out := make([]deviceFactsJSON, 0, len(facts))
	for _, f := range facts {
		out = append(out, showFacts(view, f, true))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"facts": out})
}

type deviceFactsResponse struct {
	deviceFactsJSON
	// Tamper is the device's own report of tamper protection, for the roles
	// that read tamper state (owner, admin, auditor); nil for the others.
	Tamper *deviceTamperFact `json:"tamper,omitempty"`
}

type deviceTamperFact struct {
	Reported  bool       `json:"reported"`
	Protected bool       `json:"protected"`
	Detected  bool       `json:"detected"`
	At        *time.Time `json:"at,omitempty"`
}

func (s *Server) handleGetDeviceFacts(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	f, reported, err := s.db.GetDeviceFacts(r.Context(), p.TenantID, deviceID)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f.DeviceID = deviceID
	resp := deviceFactsResponse{deviceFactsJSON: showFacts(s.peopleView(r), f, reported)}
	if slices.Contains([]string{"owner", "admin", "auditor"}, p.Role) {
		st, rep, err := s.db.DeviceAgentStateFor(r.Context(), p.TenantID, deviceID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		resp.Tamper = &deviceTamperFact{Reported: rep, Protected: st.TamperProtected, Detected: st.TamperDetected, At: st.UpdatedAt}
	}
	writeJSON(w, r, http.StatusOK, resp)
}

// --- Device group -------------------------------------------------------------

type setDeviceGroupRequest struct {
	// GroupID is the group to move the device into; null takes it out of
	// every group.
	GroupID *uuid.UUID `json:"group_id"`
	Reason  string     `json:"reason"`
}

const fleetReasonMin, fleetReasonMax = 4, 500

func fleetReason(raw string) (string, bool) {
	r := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(r)
	return r, n >= fleetReasonMin && n <= fleetReasonMax
}

// handleSetDeviceGroup moves a device between device groups: which bundle
// it runs when a group has its own, and which group-scoped settings apply.
// Admin-only, like creating a group; a reason is required and audited.
//
// Bundles are per group, so a move can put a device under a weaker bundle
// -- relaxing its enforcement as surely as lowering a policy's stage or
// switching a policy off. It asks for the same step-up those do (gaps
// security M3). No change-approval setting covers it: bundle.publish gates
// publishing, and the bundle a device moves onto has already been through
// that gate.
func (s *Server) handleSetDeviceGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	var req setDeviceGroupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	reason, ok := fleetReason(req.Reason)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "a reason of 4 to 500 characters is required; it goes in the audit log")
		return
	}
	if !s.requireStepUp(w, r, p, "device.change_group") {
		return
	}
	ch, err := s.db.SetDeviceGroup(r.Context(), p.TenantID, deviceID, req.GroupID)
	switch {
	case errors.Is(err, store.ErrDeviceNotFound):
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	case errors.Is(err, store.ErrDeviceGroupNotFound):
		writeError(w, r, http.StatusBadRequest, "no such device group")
		return
	case errors.Is(err, store.ErrConflictFleet):
		writeError(w, r, http.StatusConflict, "a retired device cannot change group; reinstate it first")
		return
	case errors.Is(err, store.ErrGroupIsDynamic):
		writeError(w, r, http.StatusConflict, "that is a dynamic group: its rule decides which devices are in it")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	if !ch.Unchanged {
		s.auditOn(r, p, "device.change_group", "device", deviceID.String(), map[string]any{
			"hostname": ch.Hostname, "from": ch.From, "from_name": ch.FromName,
			"to": ch.To, "to_name": ch.ToName, "reason": reason,
		})
	}
	writeJSON(w, r, http.StatusOK, ch)
}

// --- Install a patch on one device ---------------------------------------------

type installOnDeviceResponse struct {
	// Mode is "triggered" when the device already held the package staged
	// for an approved deployment and was asked to install it now, or
	// "deployment" when a single-device deployment was created and waits
	// for approval.
	Mode       string                  `json:"mode"`
	Trigger    *patchsvc.TriggerResult `json:"trigger,omitempty"`
	Deployment *patchsvc.Deployment    `json:"deployment,omitempty"`
}

// handleInstallPatchOnDevice is Device 360's "Install now". It keeps the
// deployment rules whole: a package already staged on the device for an
// approved deployment is installed through that deployment's trigger
// (patch.install_now); otherwise a deployment whose only ring is this device
// is created (patch.deploy) and waits for the workspace's approvals.
func (s *Server) handleInstallPatchOnDevice(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	pkg := strings.TrimSpace(r.PathValue("package"))
	if pkg == "" || len(pkg) > 200 {
		writeError(w, r, http.StatusBadRequest, "malformed package id")
		return
	}
	var req patchReasonRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	reason, ok := fleetReason(req.Reason)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "a reason of 4 to 500 characters is required; it goes in the audit log")
		return
	}
	retired, hostname, err := s.db.DeviceRetiredAt(r.Context(), p.TenantID, deviceID)
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if retired != nil {
		writeError(w, r, http.StatusConflict, "the device is retired")
		return
	}
	staged, err := s.patch.StagedOnDevice(r.Context(), p.TenantID, deviceID.String(), pkg)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	if staged != "" {
		if _, ok := s.require(w, r, rbac.PatchInstallNow); !ok {
			return
		}
		res, err := s.patch.TriggerInstall(r.Context(), p.TenantID, patchActor(p.Email), staged,
			patchsvc.TriggerScope{EndpointIDs: []string{deviceID.String()}, IgnoreWindow: true}, reason)
		if err != nil {
			s.patchFail(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, installOnDeviceResponse{Mode: "triggered", Trigger: &res})
		return
	}
	if _, ok := s.require(w, r, rbac.PatchDeploy); !ok {
		return
	}
	d, err := s.patch.CreateDeviceDeployment(r.Context(), p.TenantID, patchActor(p.Email), deviceID.String(), hostname, pkg, reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, installOnDeviceResponse{Mode: "deployment", Deployment: &d})
}

// --- Patch rescan ------------------------------------------------------------------

// patchScanOnline is how recently a device must have checked in to be asked
// to re-inventory now: the console's own "online" (seen within a day).
const patchScanOnline = 24 * time.Hour

type patchScanResponse struct {
	Requested int `json:"requested"`
	// Offline devices were not asked: they inventory on their own schedule
	// when they next start.
	Offline int                `json:"offline"`
	Latest  store.CommandBatch `json:"latest"`
}

// handleGetPatchScan reports the latest "Scan now": when, to how many
// devices, how many answered.
func (s *Server) handleGetPatchScan(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	b, err := s.db.LatestCommandBatch(r.Context(), tenantID, protocol.CommandKindPatchScan)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, patchScanResponse{Latest: b})
}

// handlePatchScan is the Patches page's "Scan now": every device seen within
// a day is asked to send a fresh patch and software inventory. It changes
// nothing on a device; patch.deploy, like the other Patches actions that
// reach devices. Audited with the count.
func (s *Server) handlePatchScan(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	if s.commands == nil {
		writeError(w, r, http.StatusServiceUnavailable, "device commands are not configured")
		return
	}
	online, offline, err := s.db.OnlineDeviceIDs(r.Context(), p.TenantID, time.Now().Add(-patchScanOnline))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, id := range online {
		if _, err := s.db.CreateCommand(r.Context(), p.TenantID, id, protocol.CommandKindPatchScan,
			json.RawMessage(`{}`), &p.UserID); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	for _, id := range online {
		s.commands.Pending().Notify(p.TenantID, id)
	}
	s.auditOn(r, p, "patch.scan", "fleet", "", map[string]any{"requested": len(online), "offline": offline})
	b, err := s.db.LatestCommandBatch(r.Context(), p.TenantID, protocol.CommandKindPatchScan)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusAccepted, patchScanResponse{Requested: len(online), Offline: offline, Latest: b})
}

// --- Software catalogue ------------------------------------------------------------

type softwareSummaryResponse struct {
	Apps []store.SoftwareApp `json:"apps"`
	Scan store.SoftwareScan  `json:"scan"`
	// Capped says the summary read its row limit (MaxRows installs), so the
	// figures are over those installs, not the whole fleet.
	Capped  bool `json:"capped,omitempty"`
	MaxRows int  `json:"max_rows"`
}

// handleSoftwareSummary is the Software inventory page: every app across the
// live fleet with its versions, devices and policy. Readable by every role
// that reads the per-device list. ?q= matches name or publisher.
func (s *Server) handleSoftwareSummary(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 200 {
		writeError(w, r, http.StatusBadRequest, "the search is too long")
		return
	}
	apps, capped, err := s.db.SoftwareSummary(r.Context(), tenantID, store.SoftwareSummaryFilter{Q: q})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	scan, err := s.db.SoftwareScanState(r.Context(), tenantID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, softwareSummaryResponse{Apps: apps, Scan: scan, Capped: capped,
		MaxRows: store.SoftwareSummaryMaxRows})
}

func (s *Server) handleListSoftwarePolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListSoftwarePolicy(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"policy": list})
}

type putSoftwarePolicyRequest struct {
	Name      string `json:"name"`
	Publisher string `json:"publisher"`
	Status    string `json:"status"`
	Category  string `json:"category"`
	Risk      string `json:"risk"`
	Note      string `json:"note"`
	// Replace must be true to change an app already on the list; without
	// it the put is refused with 409 and the existing entry.
	Replace bool `json:"replace"`
}

// handlePutSoftwarePolicy approves or blocks an app. Admin-only. Blocking
// reports the app as unapproved; nothing is removed from any device.
//
// Changing an entry already on the list needs "replace": true. Without it
// the answer is 409 with code software_policy_exists and the entry as
// "existing", so the console can say "Already Unapproved · High; replace?"
// instead of overwriting it with whatever a reset form held.
func (s *Server) handlePutSoftwarePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req putSoftwarePolicyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in := store.SoftwarePolicy{
		Name: strings.TrimSpace(req.Name), Publisher: strings.TrimSpace(req.Publisher),
		Status: req.Status, Category: strings.TrimSpace(req.Category), Risk: req.Risk,
		Note: strings.TrimSpace(req.Note),
	}
	switch {
	case in.Name == "" || utf8.RuneCountInString(in.Name) > 256 || utf8.RuneCountInString(in.Publisher) > 256:
		writeError(w, r, http.StatusBadRequest, "a name (up to 256 characters) is required")
		return
	case in.Status != "approved" && in.Status != "blocked":
		writeError(w, r, http.StatusBadRequest, "status must be approved or blocked")
		return
	case in.Risk != "" && in.Risk != "low" && in.Risk != "medium" && in.Risk != "high":
		writeError(w, r, http.StatusBadRequest, "risk must be low, medium or high")
		return
	case utf8.RuneCountInString(in.Category) > 64 || utf8.RuneCountInString(in.Note) > 500:
		writeError(w, r, http.StatusBadRequest, "the category or note is too long")
		return
	}
	out, before, err := s.db.PutSoftwarePolicy(r.Context(), p.TenantID, in, req.Replace, &p.UserID, p.Email)
	if errors.Is(err, store.ErrSoftwarePolicyExists) && before != nil {
		writeErrorCode(w, r, http.StatusConflict, "software_policy_exists",
			softwarePolicyExistsMessage(*before), map[string]any{"existing": before})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"name": out.Name, "publisher": out.Publisher, "status": out.Status,
		"category": out.Category, "risk": out.Risk}
	if before != nil {
		detail["before"] = map[string]any{"status": before.Status, "category": before.Category, "risk": before.Risk}
	}
	s.auditOn(r, p, "software.policy_set", "software", out.ID.String(), detail)
	writeJSON(w, r, http.StatusOK, out)
}

// softwarePolicyExistsMessage is the 409's sentence: what the entry is now.
func softwarePolicyExistsMessage(p store.SoftwarePolicy) string {
	state := "Approved"
	if p.Status == "blocked" {
		state = "Unapproved"
	}
	if p.Risk != "" {
		state += " · " + strings.ToUpper(p.Risk[:1]) + p.Risk[1:] + " risk"
	}
	return fmt.Sprintf("%s is already on the list as %s. Replace it, or edit the existing entry.", p.Name, state)
}

func (s *Server) handleDeleteSoftwarePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "policy")
	if !ok {
		return
	}
	out, err := s.db.DeleteSoftwarePolicy(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNotFoundFleet) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "software.policy_clear", "software", out.ID.String(),
		map[string]any{"name": out.Name, "publisher": out.Publisher, "status": out.Status})
	w.WriteHeader(http.StatusNoContent)
}

// --- File integrity -------------------------------------------------------------

type fimWatchesResponse struct {
	CapabilityEnabled bool                 `json:"capability_enabled"`
	Days              int                  `json:"days"`
	Watches           []store.FIMWatchPath `json:"watches"`
	// FromSecurityControls are the paths still set in Security controls'
	// FIM switch: watched on every device, every change kind, hashes only.
	FromSecurityControls []string `json:"from_security_controls"`
	CanEdit              bool     `json:"can_edit"`
}

func fimDays(w http.ResponseWriter, r *http.Request) (int, bool) {
	days := fimDefaultDays
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > fimMaxDays {
			writeError(w, r, http.StatusBadRequest, "days must be between 1 and 90")
			return 0, false
		}
		days = n
	}
	return days, true
}

func (s *Server) handleListFIMWatches(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.FIMView)
	if !ok {
		return
	}
	days, ok := fimDays(w, r)
	if !ok {
		return
	}
	on, err := s.capabilityEnabled(r.Context(), p.TenantID, protocol.CapabilityFIM)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	since := time.Now().UTC().AddDate(0, 0, -(days - 1))
	list, err := s.db.ListFIMWatchPaths(r.Context(), p.TenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	extra := []string{}
	if c, err := s.db.GetTenantCapability(r.Context(), p.TenantID, protocol.CapabilityFIM); err == nil {
		var o struct {
			ExtraPaths []string `json:"extra_paths"`
		}
		if json.Unmarshal(c.Options, &o) == nil && o.ExtraPaths != nil {
			extra = o.ExtraPaths
		}
	}
	writeJSON(w, r, http.StatusOK, fimWatchesResponse{CapabilityEnabled: on, Days: days, Watches: list,
		FromSecurityControls: extra, CanEdit: canChangeCapabilities(p)})
}

type fimWatchRequest struct {
	DeviceGroupID *uuid.UUID `json:"device_group_id"`
	Path          string     `json:"path"`
	Ops           []string   `json:"ops"`
	ScanSensitive *bool      `json:"scan_sensitive"`
	Enabled       *bool      `json:"enabled"`
}

var fimOpsValid = []string{protocol.FIMOpCreated, protocol.FIMOpModified, protocol.FIMOpDeleted, protocol.FIMOpPermissions}

// fimPathOK accepts an absolute path on Windows (C:\..., \\server\share) or
// elsewhere (/...), with no NUL, up to 1024 bytes.
var fimWinPath = regexp.MustCompile(`^(?:[A-Za-z]:[\\/]|\\\\)`)

func fimPathOK(p string) bool {
	if p == "" || len(p) > 1024 || strings.ContainsRune(p, 0) {
		return false
	}
	return strings.HasPrefix(p, "/") || fimWinPath.MatchString(p) || filepath.IsAbs(p)
}

func cleanFIMOps(ops []string) ([]string, bool) {
	out := []string{}
	for _, o := range ops {
		if !slices.Contains(fimOpsValid, o) {
			return nil, false
		}
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	slices.Sort(out)
	return out, len(out) > 0
}

// The watched-path writes are the owner's, the same as the FIM switch and
// its paths in Security controls: what a device watches is a fleet-wide
// monitoring decision.
func (s *Server) fimWriter(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, false
	}
	if !canChangeCapabilities(p) {
		s.auditOn(r, p, "authz.denied", "fim_watch", "", map[string]any{"permission": "owner"})
		writeError(w, r, http.StatusForbidden, "only the workspace owner can change what devices watch")
		return tenancy.Principal{}, false
	}
	return p, true
}

func (s *Server) handleCreateFIMWatch(w http.ResponseWriter, r *http.Request) {
	p, ok := s.fimWriter(w, r)
	if !ok {
		return
	}
	var req fimWatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	path := strings.TrimSpace(req.Path)
	if !fimPathOK(path) {
		writeError(w, r, http.StatusBadRequest, "the path must be absolute, such as C:\\Finance or /etc")
		return
	}
	ops := fimOpsValid
	if req.Ops != nil {
		var ok bool
		if ops, ok = cleanFIMOps(req.Ops); !ok {
			writeError(w, r, http.StatusBadRequest, "ops must be one or more of created, modified, deleted, permissions")
			return
		}
	}
	in := store.FIMWatchPath{DeviceGroupID: req.DeviceGroupID, Path: path, Ops: ops, Enabled: true}
	if req.ScanSensitive != nil {
		in.ScanSensitive = *req.ScanSensitive
	}
	if req.Enabled != nil {
		in.Enabled = *req.Enabled
	}
	out, err := s.db.CreateFIMWatchPath(r.Context(), p.TenantID, in, &p.UserID)
	switch {
	case errors.Is(err, store.ErrDeviceGroupNotFound):
		writeError(w, r, http.StatusBadRequest, "no such device group")
		return
	case errors.Is(err, store.ErrFIMWatchExists):
		writeError(w, r, http.StatusConflict, "that path is already watched for that group")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "fim.watch_add", "fim_watch", out.ID.String(), map[string]any{
		"path": out.Path, "group": out.DeviceGroupID, "group_name": out.GroupName, "ops": out.Ops,
		"scan_sensitive": out.ScanSensitive, "enabled": out.Enabled,
	})
	writeJSON(w, r, http.StatusCreated, out)
}

func (s *Server) handleUpdateFIMWatch(w http.ResponseWriter, r *http.Request) {
	p, ok := s.fimWriter(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "watched path")
	if !ok {
		return
	}
	var req fimWatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	u := store.FIMWatchUpdate{ScanSensitive: req.ScanSensitive, Enabled: req.Enabled}
	if req.Ops != nil {
		ops, ok := cleanFIMOps(req.Ops)
		if !ok {
			writeError(w, r, http.StatusBadRequest, "ops must be one or more of created, modified, deleted, permissions")
			return
		}
		u.Ops = ops
	}
	before, after, err := s.db.UpdateFIMWatchPath(r.Context(), p.TenantID, id, u)
	if errors.Is(err, store.ErrNotFoundFleet) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "fim.watch_change", "fim_watch", id.String(), map[string]any{
		"path": after.Path, "group_name": after.GroupName,
		"before": map[string]any{"ops": before.Ops, "scan_sensitive": before.ScanSensitive, "enabled": before.Enabled},
		"after":  map[string]any{"ops": after.Ops, "scan_sensitive": after.ScanSensitive, "enabled": after.Enabled},
	})
	writeJSON(w, r, http.StatusOK, after)
}

func (s *Server) handleDeleteFIMWatch(w http.ResponseWriter, r *http.Request) {
	p, ok := s.fimWriter(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "watched path")
	if !ok {
		return
	}
	out, err := s.db.DeleteFIMWatchPath(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNotFoundFleet) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "fim.watch_remove", "fim_watch", id.String(), map[string]any{
		"path": out.Path, "group_name": out.GroupName,
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleListFIMChanges is the change list with its detail: process is not
// known to a polling monitor, so it is never in it; owner, hashes, modes and
// sensitive-data counts come from agents new enough to send them.
func (s *Server) handleListFIMChanges(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.FIMView)
	if !ok {
		return
	}
	days, ok := fimDays(w, r)
	if !ok {
		return
	}
	f := store.FIMChangeFilter{View: r.URL.Query().Get("view")}
	if f.View != "" && f.View != "review" && f.View != "sensitive" {
		writeError(w, r, http.StatusBadRequest, "view must be review or sensitive")
		return
	}
	if v := r.URL.Query().Get("device_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device_id")
			return
		}
		f.DeviceID = &id
	}
	on, err := s.capabilityEnabled(r.Context(), p.TenantID, protocol.CapabilityFIM)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	since := time.Now().UTC().AddDate(0, 0, -(days - 1))
	changes, err := s.db.FIMChanges(r.Context(), p.TenantID, since, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"capability_enabled": on, "days": days, "changes": changes})
}

// handleReviewFIMChange marks a change that needed review as reviewed.
// Owners and admins; audited with who and the change.
func (s *Server) handleReviewFIMChange(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var k store.FIMChangeKey
	if err := decodeJSON(w, r, &k); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if k.DeviceID == uuid.Nil || k.Path == "" || k.Kind == "" {
		writeError(w, r, http.StatusBadRequest, "device_id, day, path and kind are required")
		return
	}
	if _, err := time.Parse("2006-01-02", k.Day); err != nil {
		writeError(w, r, http.StatusBadRequest, "day must be YYYY-MM-DD")
		return
	}
	g, err := s.db.ReviewFIMChange(r.Context(), p.TenantID, k, &p.UserID, p.Email)
	switch {
	case errors.Is(err, store.ErrNotFoundFleet):
		writeError(w, r, http.StatusNotFound, "not found")
		return
	case errors.Is(err, store.ErrConflictFleet):
		writeError(w, r, http.StatusConflict, "this change does not need review")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "fim.change_reviewed", "device", k.DeviceID.String(), map[string]any{
		"hostname": g.Hostname, "day": k.Day, "path": k.Path, "kind": k.Kind,
	})
	writeJSON(w, r, http.StatusOK, g)
}
