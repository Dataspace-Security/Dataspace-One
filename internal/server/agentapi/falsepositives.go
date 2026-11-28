package agentapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// falsePositivesPath is where a device sends an employee's "Report as false
// positive" on a block or warn message (internal/agent/browser/fpreport.go).
const falsePositivesPath = "/api/agent/v1/false-positives"

// The per-device limit on reports. A person who is stopped a dozen times an
// hour and reports every one is the signal the tuning view wants; a device
// that sends hundreds is a script, and the reports it would file are noise
// in the console that tuning decisions get made from.
const (
	falsePositiveWindow = time.Hour
	falsePositiveMax    = 30
)

// SetFalsePositiveRateLimit overrides the per-device report limit, for
// tests.
func (s *Server) SetFalsePositiveRateLimit(window time.Duration, max int) {
	s.fpWindow, s.fpMax = window, max
}

// handleFalsePositive records a report about one of the calling device's
// own events. The event is named by the id the device gave it, and need not
// have arrived yet; the report is linked to it when the console reads it.
// It is about the event, so nothing about the person is accepted here.
func (s *Server) handleFalsePositive(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}

	var req protocol.FalsePositiveReport
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	eventID := strings.TrimSpace(req.EventID)
	comment := strings.TrimSpace(req.Comment)
	switch {
	case eventID == "" || len(eventID) > 64:
		writeError(w, http.StatusBadRequest, "event_id is required")
		return
	case !utf8.ValidString(comment) || utf8.RuneCountInString(comment) > protocol.MaxFalsePositiveCommentChars:
		writeError(w, http.StatusBadRequest, "comment is limited to 500 characters")
		return
	}
	var policyID *uuid.UUID
	if req.PolicyID != "" {
		id, err := uuid.Parse(req.PolicyID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "malformed policy_id")
			return
		}
		policyID = &id
	}

	// Per device, counted in the same store-backed fixed window every other
	// limit here uses, so the number means the same on every replica.
	window, max := cmpOr(s.fpWindow, falsePositiveWindow), cmpOr(s.fpMax, falsePositiveMax)
	n, err := s.db.RecordLoginAttempt(r.Context(), "fp-report:"+device.DeviceID.String(), window, time.Now())
	if err != nil {
		s.log.Warn("false-positive rate limit check failed; allowing the report", "err", err)
	} else if n > max {
		w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
		writeError(w, http.StatusTooManyRequests, "too many reports from this device; try again later")
		return
	}

	duplicate, err := s.db.CreateFalsePositiveReport(r.Context(), device.TenantID, device.DeviceID,
		eventID, policyID, comment, time.Now())
	if err != nil {
		s.log.Error("create false positive report", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, protocol.FalsePositiveReportResponse{Duplicate: duplicate})
}

func cmpOr[T comparable](v, fallback T) T {
	var zero T
	if v == zero {
		return fallback
	}
	return v
}
