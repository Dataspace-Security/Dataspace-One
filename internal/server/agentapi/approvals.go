package agentapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// approvalsPath is where the agent files a remote-approval request for one
// browser/AI-prompt operation an `approve` policy stopped, and
// approvalStatusPath is where it polls the outcome.
//
// A poll, not a long-poll: unlike handleCommands, nothing here holds the
// connection open waiting for a decision. An `approve` verdict cannot make
// the endpoint wait for a remote answer without either stretching the
// browser channel's own three-second handling budget or, worse, tempting a
// future change to stretch the kernel shim's fail-open deadline to match --
// see docs/adr/0004-agent-safety.md. So the agent denies the first attempt
// immediately and asks again later, on its own schedule, the same as any
// other retry.
const (
	approvalsPath      = "/api/agent/v1/approvals"
	approvalStatusPath = "/api/agent/v1/approvals/{id}"
)

// handleCreateApproval files a request for one device's operation, or
// returns the already-pending one for the same content -- see
// CreateApprovalRequest's dedupe behaviour.
func (s *Server) handleCreateApproval(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}

	var req protocol.ApprovalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if req.DedupeKey == "" || req.Channel == "" || req.Message == "" {
		writeError(w, http.StatusBadRequest, "dedupe_key, channel and message are required")
		return
	}

	if len(req.Message) > 2000 || len(req.DedupeKey) > 200 || len(req.Channel) > 64 || len(req.ActorUser) > 512 {
		writeError(w, http.StatusBadRequest, "request field too long")
		return
	}

	var approval store.ApprovalRequest
	switch req.Kind {
	case "", protocol.ApprovalKindApproval:
		approval, err = s.db.CreateApprovalRequest(r.Context(), device.TenantID, device.DeviceID,
			req.DedupeKey, req.Channel, req.ActorUser, req.Message)
	case protocol.ApprovalKindException:
		in, msg := exceptionRequestOf(req)
		if msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		approval, err = s.db.CreateExceptionRequest(r.Context(), device.TenantID, device.DeviceID, in)
	default:
		writeError(w, http.StatusBadRequest, "kind must be approval or exception")
		return
	}
	if err != nil {
		s.log.Error("create approval request", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// Once per request, not once per retry of the prompt that filed it,
	// for the outbound notice and the approvers' notification alike. The
	// webhook's message is left out: it is written for the approver's
	// screen and may name the file.
	if !approval.Deduped {
		s.webhooks.Emit(r.Context(), device.TenantID, webhooks.EventApprovalRequested, map[string]any{
			"approval_id": approval.ID.String(),
			"device_id":   device.DeviceID.String(),
			"channel":     approval.Channel,
			"actor_user":  approval.ActorUser,
			"kind":        approval.Kind,
			"link":        s.webhooks.Link("/approvals"),
		})
		s.announceApproval(r.Context(), device, approval)
	}

	writeJSON(w, http.StatusOK, protocol.ApprovalStatusResponse{
		ID: approval.ID.String(), Status: approval.Status, Note: approval.Note,
	})
}

// operationShape is an operation as collector.Op* spells it.
var operationShape = regexp.MustCompile(`^[a-z_]{1,40}$`)

// exceptionRequestOf checks an exception request and shapes it for the
// store, or says what is wrong with it. The agent checks the same bounds
// before filing; they are checked again here because an agent is a program
// on somebody's laptop.
func exceptionRequestOf(req protocol.ApprovalRequest) (store.ExceptionRequest, string) {
	reason := strings.TrimSpace(req.Reason)
	switch {
	case utf8.RuneCountInString(reason) < protocol.MinExceptionReasonChars:
		return store.ExceptionRequest{}, "an exception request needs a reason"
	case len(reason) > protocol.MaxExceptionReasonBytes:
		return store.ExceptionRequest{}, "reason is too long"
	case !protocol.ValidExceptionDuration(req.Duration):
		return store.ExceptionRequest{}, "duration must be 1h, 1d or 1w"
	}
	// A hostname, as the agent read it off the request: what an approver may
	// narrow the grant to. Anything else is dropped rather than refused, so
	// an odd destination never costs the person their request.
	destination := strings.ToLower(strings.TrimSpace(req.Destination))
	if len(destination) > protocol.MaxDestinationBytes || strings.ContainsAny(destination, "/:@ \t\r\n") {
		destination = ""
	}
	in := store.ExceptionRequest{
		DedupeKey: req.DedupeKey, Channel: req.Channel, ActorUser: req.ActorUser,
		Message: req.Message, Reason: reason, Duration: req.Duration,
		Destination: destination,
	}
	// The event id is the agent's own UUID for the event it recorded; the
	// console reads that event's context on the same device only, so an odd
	// value costs nothing but the context.
	if id := strings.TrimSpace(req.EventID); len(id) <= 64 && !strings.ContainsAny(id, " \t\r\n") {
		in.EventID = id
	}
	// The operation, as collector.Op* spells it; anything else is dropped,
	// which leaves the grant for any operation on the channel, as an older
	// agent's request does.
	if op := strings.TrimSpace(req.Operation); operationShape.MatchString(op) {
		in.Operation = op
	}
	if req.PolicyID != "" {
		id, err := uuid.Parse(req.PolicyID)
		if err != nil {
			return store.ExceptionRequest{}, "malformed policy_id"
		}
		in.PolicyID = &id
	}
	return in, ""
}

// handleApprovalStatus answers the agent's poll for a decision. Scoped to the
// device that filed the request -- see GetApprovalRequestForDevice.
func (s *Server) handleApprovalStatus(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}

	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed approval id")
		return
	}

	approval, err := s.db.GetApprovalRequestForDevice(r.Context(), device.TenantID, device.DeviceID, id)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, protocol.ApprovalStatusResponse{
			ID: approval.ID.String(), Status: approval.Status, Note: approval.Note,
		})
	case errors.Is(err, store.ErrApprovalNotFound):
		writeError(w, http.StatusNotFound, "approval request not found")
	default:
		s.log.Error("get approval request", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}
