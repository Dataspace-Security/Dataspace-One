package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// restorePolicyVersionRequest carries the optional reason a restore is
// recorded with.
type restorePolicyVersionRequest struct {
	Reason string `json:"reason"`
}

// restoreReasonMax bounds the reason kept in the audit row.
const restoreReasonMax = 500

// handleRestorePolicyVersion puts one earlier version of a single policy
// back, by saving that version's rule as a new version: history is append
// only, so the version being replaced stays on record and restoring it is
// the undo. The policy's name, severity, order, switch and stage are left
// as they are -- each has its own endpoint and safety rules -- and nothing
// is published: devices pick the rule up with the next bundle, as after any
// save.
//
// The restored rule goes through the same checks an edit does: it must
// still validate, the detectors, destination lists and groups it names must
// still exist, and a restore that weakens the policy (a lower verdict, a
// narrower match) asks for the same step-up as an edit that does. It is
// audited as policy.restore, naming the version restored, the version it
// replaced, the new version and the reason.
//
// POST /api/v1/policies/{id}/versions/{version}/restore
func (s *Server) handleRestorePolicyVersion(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}
	target, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || target < 1 {
		writeError(w, r, http.StatusBadRequest, "malformed version")
		return
	}
	var req restorePolicyVersionRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > restoreReasonMax {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("the reason is limited to %d characters", restoreReasonMax))
		return
	}

	current, err := s.db.GetPolicy(r.Context(), p.TenantID, policyID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	versions, err := s.db.ListPolicyVersions(r.Context(), p.TenantID, policyID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var version *store.PolicyVersion
	for i := range versions {
		if versions[i].Version == target {
			version = &versions[i]
			break
		}
	}
	if version == nil {
		writeError(w, r, http.StatusNotFound, fmt.Sprintf("this policy has no version %d", target))
		return
	}
	if target == current.CurrentVersion {
		writeError(w, r, http.StatusConflict, fmt.Sprintf("v%d is already this policy's current version", target))
		return
	}

	var doc policy.PolicyDocument
	if err := json.Unmarshal(version.Document, &doc); err != nil {
		s.fail(w, r, fmt.Errorf("policy %s v%d: %w", policyID, target, err))
		return
	}
	rule := policyRequest{
		Name: current.Name, Severity: current.Severity, EvalOrder: current.EvalOrder,
		Enabled: current.Enabled, Document: doc,
	}
	if err := compileDeviceControl(rule.Name, &rule.Document); err != nil {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("v%d can no longer be restored: %v", target, err))
		return
	}
	if err := rule.validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("v%d can no longer be restored: %v", target, err))
		return
	}
	if err := s.referencesResolve(r.Context(), p.TenantID, rule.Document.Match); err != nil {
		s.refuseReference(w, r, err)
		return
	}
	weakens, ok := s.singlePolicyWeakening(w, r, p, policyID, "policy.update_weaken", func(before storedPolicy) policyAfter {
		return policyAfter{Enabled: current.Enabled, Stage: before.Stage, Document: &rule.Document}
	})
	if !ok {
		return
	}

	newVersion, err := s.db.PublishVersion(r.Context(), p.TenantID, policyID, rule.Document, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	detail := map[string]any{
		"name": current.Name, "version": newVersion, "restored_version": target,
		"replaced_version": current.CurrentVersion,
	}
	if reason != "" {
		detail["reason"] = reason
	}
	if len(weakens) > 0 {
		detail["weakens"] = weakens
	}
	s.audit(r, p, "policy.restore", policyID.String(), detail)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"version": newVersion, "restored_from": target, "replaced": current.CurrentVersion,
	})
}
