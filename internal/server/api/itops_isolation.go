package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Device isolation.
//
//	GET  /api/v1/devices/{id}/isolation               the isolation in force and the history
//	POST /api/v1/devices/{id}/isolation               isolate: reason, hours (device.isolate, switch on, step-up)
//	POST /api/v1/devices/{id}/isolation/release       release: reason (device.release)
//	POST /api/v1/devices/{id}/isolation/release-code  an offline release code (device.release)
//
// The device blocks everything but the control plane and the tenant's
// exceptions until the expiry, which it enforces on its own clock. Isolating
// is a step-up act: it takes a person's network away. Releasing never waits on
// the switch or on step-up -- letting a device back on is always allowed to
// the people who hold device.release.

const (
	isolationReasonMin = 10
	isolationReasonMax = 500
	releaseReasonMin   = 3
)

type isolationView struct {
	CapabilityEnabled bool                    `json:"capability_enabled"`
	CanIsolate        bool                    `json:"can_isolate"`
	CanRelease        bool                    `json:"can_release"`
	MaxHours          int                     `json:"max_hours"`
	Current           *store.DeviceIsolation  `json:"current"`
	History           []store.DeviceIsolation `json:"history"`
}

func (s *Server) handleDeviceIsolation(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Readers: whoever may act, and the administrators and auditors who read
	// every other device record.
	if !set.Has(rbac.DeviceIsolate) && !set.Has(rbac.DeviceRelease) && !p.IsAdmin() && p.Role != "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	if _, err := s.db.DeviceByID(r.Context(), p.TenantID, deviceID); err != nil {
		s.deviceLookupFailed(w, r, err)
		return
	}
	c, err := s.db.GetTenantCapability(r.Context(), p.TenantID, protocol.CapabilityDeviceIsolation)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	current, err := s.db.OpenIsolation(r.Context(), p.TenantID, deviceID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	history, err := s.db.DeviceIsolations(r.Context(), p.TenantID, deviceID, 50)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, isolationView{
		CapabilityEnabled: c.Enabled,
		CanIsolate:        c.Enabled && set.Has(rbac.DeviceIsolate),
		CanRelease:        set.Has(rbac.DeviceRelease),
		MaxHours:          itops.IsolationOptionsOf(c.Options).MaxHours,
		Current:           current, History: history,
	})
}

func (s *Server) deviceLookupFailed(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrDeviceNotFound) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	}
	s.fail(w, r, err)
}

type isolateRequest struct {
	Reason        string `json:"reason"`
	DurationHours int    `json:"duration_hours"`
}

func (s *Server) handleIsolateDevice(w http.ResponseWriter, r *http.Request) {
	p, c, ok := s.requireCapability(w, r, rbac.DeviceIsolate, protocol.CapabilityDeviceIsolation)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	var req isolateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(req.Reason); n < isolationReasonMin || n > isolationReasonMax {
		writeError(w, r, http.StatusBadRequest,
			fmt.Sprintf("say why, in %d to %d characters; the reason goes in the audit log", isolationReasonMin, isolationReasonMax))
		return
	}
	opts := itops.IsolationOptionsOf(c.Options)
	if req.DurationHours < 1 || req.DurationHours > opts.MaxHours {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("duration_hours must be between 1 and %d", opts.MaxHours))
		return
	}
	dev, err := s.db.DeviceByID(r.Context(), p.TenantID, deviceID)
	if err != nil {
		s.deviceLookupFailed(w, r, err)
		return
	}
	if dev.Retired() {
		writeError(w, r, http.StatusConflict, "a retired device cannot be isolated")
		return
	}
	if !s.itops.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "isolation needs a key encryption key on this deployment")
		return
	}
	if !s.requireStepUp(w, r, p, "device.isolate") {
		return
	}
	allow, err := json.Marshal(opts.Allow)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	iso, err := s.db.CreateIsolation(r.Context(), p.TenantID, store.NewIsolation{
		DeviceID: deviceID, Reason: req.Reason, RequestedBy: p.UserID,
		ExpiresAt: time.Now().UTC().Add(time.Duration(req.DurationHours) * time.Hour),
		Allow:     allow, AllowDNS: opts.AllowDNS,
	})
	if errors.Is(err, store.ErrAlreadyIsolated) {
		writeErrorCode(w, r, http.StatusConflict, "already_isolated", "this device is already isolated", nil)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "device.isolate", "device", deviceID.String(), map[string]any{
		"isolation": iso.ID.String(), "hostname": dev.Hostname, "reason": req.Reason,
		"expires_at": iso.ExpiresAt, "hours": req.DurationHours,
		"exceptions": len(opts.Allow), "allow_dns": opts.AllowDNS,
	})
	s.pushOps(r, p, deviceID, protocol.CommandKindIsolate)
	s.itops.Notify(r.Context(), p.TenantID, notify.DeviceIsolated, notify.Payload{
		Title: "Isolating " + dev.Hostname,
		Body: fmt.Sprintf("%s ordered %s off the network until %s: %s", p.Email, dev.Hostname,
			iso.ExpiresAt.Format(time.RFC1123), req.Reason),
		Link: "/devices",
	})
	writeJSON(w, r, http.StatusCreated, iso)
}

type releaseRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) handleReleaseDevice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.DeviceRelease)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	var req releaseRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(req.Reason); n < releaseReasonMin || n > isolationReasonMax {
		writeError(w, r, http.StatusBadRequest, "say why the device is being released")
		return
	}
	dev, err := s.db.DeviceByID(r.Context(), p.TenantID, deviceID)
	if err != nil {
		s.deviceLookupFailed(w, r, err)
		return
	}
	iso, err := s.db.ReleaseIsolation(r.Context(), p.TenantID, deviceID, p.UserID, req.Reason)
	if errors.Is(err, store.ErrNotIsolated) {
		writeErrorCode(w, r, http.StatusConflict, "not_isolated", "this device is not isolated", nil)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "device.release", "device", deviceID.String(), map[string]any{
		"isolation": iso.ID.String(), "hostname": dev.Hostname, "reason": req.Reason,
	})
	s.pushOps(r, p, deviceID, protocol.CommandKindRelease)
	s.itops.Notify(r.Context(), p.TenantID, notify.DeviceIsolated, notify.Payload{
		Title: "Releasing " + dev.Hostname,
		Body:  fmt.Sprintf("%s let %s back on the network: %s", p.Email, dev.Hostname, req.Reason),
		Link:  "/devices",
	})
	writeJSON(w, r, http.StatusOK, iso)
}

func (s *Server) handleIsolationReleaseCode(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.DeviceRelease)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	if _, err := s.db.DeviceByID(r.Context(), p.TenantID, deviceID); err != nil {
		s.deviceLookupFailed(w, r, err)
		return
	}
	if !s.itops.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "release codes need a key encryption key on this deployment")
		return
	}
	code, err := s.itops.IssueReleaseCode(r.Context(), p.TenantID, deviceID)
	if errors.Is(err, store.ErrNotIsolated) {
		writeErrorCode(w, r, http.StatusConflict, "not_isolated", "this device is not isolated", nil)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The code itself is never written down: not here, not in a log.
	s.auditOn(r, p, "device.release_code.issue", "device", deviceID.String(), map[string]any{
		"isolation": code.IsolationID.String(), "expires_at": code.ExpiresAt,
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, code)
}

// releaseAllIsolations ends every isolation in the tenant when the owner
// switches the capability off, and tells each device at once.
func (s *Server) releaseAllIsolations(r *http.Request, p tenancy.Principal) {
	devices, err := s.db.ReleaseAllIsolations(r.Context(), p.TenantID, p.UserID, "Device isolation was switched off")
	if err != nil {
		s.log.Warn("release isolations on switch-off", "err", err)
		return
	}
	for _, d := range devices {
		s.auditOn(r, p, "device.release", "device", d.String(), map[string]any{"reason": "capability switched off"})
		s.pushOps(r, p, d, protocol.CommandKindRelease)
	}
}

// pushOps queues the device's current ops document as an isolate or release
// command, so it acts within seconds rather than at its next poll. Best
// effort: the poll carries the same document, so a failure here only costs
// time.
func (s *Server) pushOps(r *http.Request, p tenancy.Principal, deviceID uuid.UUID, kind string) {
	if s.commands == nil || !s.itops.Ready() {
		return
	}
	doc, err := s.itops.Document(r.Context(), p.TenantID, deviceID)
	if err != nil {
		s.log.Warn("ops document for command", "err", err, "device_id", deviceID)
		return
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		return
	}
	by := p.UserID
	if _, err := s.db.CreateCommand(r.Context(), p.TenantID, deviceID, kind, payload, &by); err != nil {
		s.log.Warn("queue ops command", "err", err, "device_id", deviceID)
		return
	}
	s.commands.Pending().Notify(p.TenantID, deviceID)
}
