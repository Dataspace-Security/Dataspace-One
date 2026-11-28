package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// handleSetPolicyStage moves a policy between simulate, notify and enforce.
//
// Same permission as switching a policy on or off, because it is the same
// kind of decision: what the fleet does to a user when the rule matches. Like
// every policy edit it reaches devices with the next publish, and until then
// shows as an unpublished change.
func (s *Server) handleSetPolicyStage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}
	var req struct {
		Stage string `json:"stage"`
		Note  string `json:"note"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	stage := policy.Stage(strings.TrimSpace(req.Stage))
	if !policy.ValidStage(stage) {
		writeError(w, r, http.StatusBadRequest, "stage must be simulate, notify or enforce")
		return
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > maxBundleNote {
		writeError(w, r, http.StatusBadRequest, "the note is too long")
		return
	}

	// Moving a policy that is on to a weaker stage asks for the same step-up
	// as deleting it (policy_weaken.go); moving one up never does.
	weakens, ok := s.singlePolicyWeakening(w, r, p, policyID, "policy.stage_lower", func(b storedPolicy) policyAfter {
		return policyAfter{Enabled: b.Enabled, Stage: string(stage)}
	})
	if !ok {
		return
	}

	before, err := s.db.SetPolicyStage(r.Context(), p.TenantID, policyID, string(stage), time.Now())
	if errors.Is(err, store.ErrNoPolicy) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if before != string(stage) {
		detail := map[string]any{"from": before, "to": string(stage)}
		if note != "" {
			detail["note"] = note
		}
		if len(weakens) > 0 {
			detail["weakens"] = weakens
		}
		s.audit(r, p, "policy.stage", policyID.String(), detail)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"stage": stage, "previous": before})
}

// handlePolicyEvidence reports, for every policy, its stage and what it has
// done on devices since it got there. Readable by anyone who can read the
// policies themselves.
func (s *Server) handlePolicyEvidence(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	evidence, err := s.db.PolicyStageEvidence(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if evidence == nil {
		evidence = []store.StageEvidence{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"policies": evidence})
}
