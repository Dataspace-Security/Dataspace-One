package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// queryWaitTimeout bounds how long a console request holds the connection
// open for a device to answer. Longer than the agent's own long-poll would
// ever need to wake up and reply, short enough that a request from the
// console does not sit open for the lifetime of a browser tab.
const queryWaitTimeout = 20 * time.Second

// SetQueryWaitTimeout overrides how long handleQueryDevice waits for an
// answer, the same override agentapi.Server.SetCommandPollTimeout gives
// tests -- without it, exercising the "device never answers" path costs
// every test queryWaitTimeout's full duration.
func (s *Server) SetQueryWaitTimeout(d time.Duration) {
	if d > 0 {
		s.queryWaitTimeout = d
	}
}

func (s *Server) queryWaitFor() time.Duration {
	if s.queryWaitTimeout > 0 {
		return s.queryWaitTimeout
	}
	return queryWaitTimeout
}

// investigatorOr403 is the guard live device queries share with triage: an
// auditor may read what already happened, not reach out and ask a device
// something new. Unlike retiring or revoking a device -- fleet-changing
// actions restricted to admins -- asking a device a bounded, read-only
// question is triage work, open to the same roles that can assign or note an
// incident.
func (s *Server) investigatorOr403(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, false
	}
	if p.Role == "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return tenancy.Principal{}, false
	}
	return p, true
}

type queryDeviceRequest struct {
	// Table names the fixed, agent-known fact set to ask for -- see
	// protocol.QueryPayload for why this is never arbitrary SQL or a
	// free-text question.
	Table string `json:"table"`
}

type queryDeviceResponse struct {
	CommandID uuid.UUID       `json:"command_id"`
	Status    string          `json:"status"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// handleQueryDevice dispatches a live ad-hoc query to a device and waits for
// its answer, up to queryWaitTimeout.
//
// The wait is real, not a poll from the browser: the command row is created,
// then this request blocks on commands.Service's ResultNotifier the same way
// the agent's own long-poll blocks on its PendingNotifier, and only after
// that wakes (or times out) does it read the row back to answer. A timeout
// is reported as "pending", not an error -- the device may simply be
// offline, and the command stays queued for whenever it next polls.
func (s *Server) handleQueryDevice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	if s.commands == nil {
		writeError(w, r, http.StatusServiceUnavailable, "live query is not configured")
		return
	}

	var req queryDeviceRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Table == "" {
		writeError(w, r, http.StatusBadRequest, "table is required")
		return
	}

	if _, err := s.db.DeviceByID(r.Context(), p.TenantID, deviceID); err != nil {
		if errors.Is(err, store.ErrDeviceNotFound) {
			writeError(w, r, http.StatusNotFound, "no such device")
			return
		}
		s.fail(w, r, err)
		return
	}

	payload, err := json.Marshal(protocol.QueryPayload{Table: req.Table})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	cmd, err := s.db.CreateCommand(r.Context(), p.TenantID, deviceID, protocol.CommandKindQuery, payload, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.commands.Pending().Notify(p.TenantID, deviceID)
	s.commands.Results().Wait(r.Context(), cmd.ID, s.queryWaitFor())

	final, err := s.db.GetCommand(r.Context(), p.TenantID, cmd.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "device.query", "device", deviceID.String(), map[string]any{
		"command_id": final.ID,
		"table":      req.Table,
		"answered":   final.CompletedAt != nil,
	})

	resp := queryDeviceResponse{CommandID: final.ID, Result: final.Result, Error: final.Error}
	switch {
	case final.CompletedAt == nil:
		resp.Status = "pending"
	case final.Error != "":
		resp.Status = "error"
	default:
		resp.Status = "completed"
	}
	writeJSON(w, r, http.StatusOK, resp)
}

type setLabelRequest struct {
	// Path is a file path on the device's own filesystem, exactly as an
	// earlier scan or event already reported it for this device -- the
	// console has no other way to know one.
	Path string `json:"path"`
	// Label names the floor to set, one of detection's four built-in
	// names. Empty clears any existing floor instead of setting one.
	Label string `json:"label"`

	// Justification is required when the change lowers the file's label
	// (PRD 1.4; classification.go labelChangeGate), and kept in its label
	// history either way. ReviewDueAt is when the label is due for
	// reassessment; nil takes the workspace's review period, if any.
	Justification string     `json:"justification,omitempty"`
	ReviewDueAt   *time.Time `json:"review_due_at,omitempty"`
}

type setLabelResponse struct {
	CommandID uuid.UUID       `json:"command_id"`
	Status    string          `json:"status"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// handleSetLabelFloor dispatches a label-floor write (or clear, when Label
// is empty) to a device and waits for its answer, up to queryWaitTimeout --
// the console-dispatched side of dssonectl label set/clear
// (docs/features/01-detection-classification.md, "User-applied
// classification").
//
// Admin-gated, unlike handleQueryDevice's investigatorOr403: this changes
// what the device's own decision loop and discovery scanner do with a file
// afterward, the same "fleet-changing, not read-only" line RevokeUserSession
// and RetireDevice already draw against their own endpoint-facing actions.
func (s *Server) handleSetLabelFloor(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	if s.commands == nil {
		writeError(w, r, http.StatusServiceUnavailable, "live commands are not configured")
		return
	}

	var req setLabelRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Path == "" {
		writeError(w, r, http.StatusBadRequest, "path is required")
		return
	}
	if req.Label != "" {
		custom, err := s.db.ListTenantLabels(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if _, ok := detection.ParseLabelNameIn(tenantLabelsAsDetection(custom), req.Label); !ok {
			writeError(w, r, http.StatusBadRequest,
				"label must be PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, HIGHLY_RESTRICTED, or one of this tenant's own labels")
			return
		}
	}

	if _, err := s.db.DeviceByID(r.Context(), p.TenantID, deviceID); err != nil {
		if errors.Is(err, store.ErrDeviceNotFound) {
			writeError(w, r, http.StatusNotFound, "no such device")
			return
		}
		s.fail(w, r, err)
		return
	}

	// A downgrade needs a justification and, if the workspace says so, a
	// second person (classification.go).
	change, ok := s.labelChangeGate(w, r, p, deviceID, req)
	if !ok {
		return
	}

	payload, err := json.Marshal(protocol.LabelPayload{Path: req.Path, Label: req.Label})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	cmd, err := s.db.CreateCommand(r.Context(), p.TenantID, deviceID, protocol.CommandKindLabel, payload, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.commands.Pending().Notify(p.TenantID, deviceID)
	s.commands.Results().Wait(r.Context(), cmd.ID, s.queryWaitFor())

	final, err := s.db.GetCommand(r.Context(), p.TenantID, cmd.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "device.label", "device", deviceID.String(), map[string]any{
		"command_id": final.ID,
		"path":       req.Path,
		"label":      req.Label,
		"answered":   final.CompletedAt != nil,
	})

	if final.Error == "" {
		s.recordManualLabel(r.Context(), p, deviceID, req, change)
	}

	resp := setLabelResponse{CommandID: final.ID, Result: final.Result, Error: final.Error}
	switch {
	case final.CompletedAt == nil:
		resp.Status = "pending"
	case final.Error != "":
		resp.Status = "error"
	default:
		resp.Status = "completed"
	}
	writeJSON(w, r, http.StatusOK, resp)
}
