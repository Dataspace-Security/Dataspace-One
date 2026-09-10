package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dlp/internal/policy"
	"github.com/dataspace-security/dlp/internal/server/simulate"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var validSeverities = map[string]bool{
	"low": true, "medium": true, "high": true, "critical": true,
}

type policyRequest struct {
	Name      string                `json:"name"`
	Severity  string                `json:"severity"`
	EvalOrder int                   `json:"eval_order"`
	Enabled   bool                  `json:"enabled"`
	Document  policy.PolicyDocument `json:"document"`
}

// validate rejects a policy the evaluator could not act on.
//
// The important one is the empty condition. policy.Condition.eval returns false
// for a node with nothing set, so an empty match is inert -- but an author who
// wrote one meant something, and silently storing a rule that can never fire is
// worse than refusing it. The verdict check is the same argument: a policy with
// no action is a policy that does nothing.
func (r policyRequest) validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("name is required")
	}
	if len(r.Name) > 200 {
		return errors.New("name is too long")
	}
	if r.Severity != "" && !validSeverities[r.Severity] {
		return errors.New("severity must be low, medium, high, or critical")
	}
	if r.Document.Action.Verdict == "" {
		return errors.New("an action verdict is required")
	}
	if !validVerdict(r.Document.Action.Verdict) {
		return errors.New("unknown action verdict")
	}
	if conditionIsEmpty(r.Document.Match) {
		return errors.New("the match condition is empty, so this policy could never fire")
	}
	if depth := conditionDepth(r.Document.Match); depth > 12 {
		// Bounded so a pathological rule cannot make evaluation expensive on
		// every endpoint in the fleet.
		return errors.New("the match condition is nested too deeply")
	}
	return nil
}

func validVerdict(v policy.Verdict) bool {
	switch v {
	case policy.Allow, policy.Log, policy.Warn, policy.Justify,
		policy.Approve, policy.Block, policy.Quarantine, policy.Encrypt:
		return true
	}
	return false
}

func conditionIsEmpty(c policy.Condition) bool {
	if len(c.All) > 0 || len(c.Any) > 0 || c.Not != nil {
		return false
	}
	return len(c.Channel) == 0 && c.Data == nil && c.Subject == nil &&
		c.Device == nil && c.Destination == nil && c.Application == nil
}

func conditionDepth(c policy.Condition) int {
	deepest := 0
	for _, sub := range c.All {
		if d := conditionDepth(sub); d > deepest {
			deepest = d
		}
	}
	for _, sub := range c.Any {
		if d := conditionDepth(sub); d > deepest {
			deepest = d
		}
	}
	if c.Not != nil {
		if d := conditionDepth(*c.Not); d > deepest {
			deepest = d
		}
	}
	return deepest + 1
}

// handleCreatePolicy creates a policy and publishes its first version.
func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}

	var req policyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	created, err := s.db.CreatePolicy(r.Context(), store.Policy{
		TenantID: p.TenantID, Name: strings.TrimSpace(req.Name),
		Severity: req.Severity, EvalOrder: req.EvalOrder, Enabled: req.Enabled,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	version, err := s.db.PublishVersion(r.Context(), p.TenantID, created.ID, req.Document, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	created.CurrentVersion = version

	s.audit(r, p, "policy.create", created.ID.String(), map[string]any{
		"name": created.Name, "verdict": string(req.Document.Action.Verdict),
		"enabled": created.Enabled,
	})

	writeJSON(w, r, http.StatusCreated, created)
}

// handleUpdatePolicy changes a policy and publishes a new version of its rule.
//
// The document always produces a new immutable version, even when it is
// unchanged, because an incident cites the exact version that produced it and
// "which rule text was in force" must have one answer per version number.
func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}

	var req policyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.db.UpdatePolicy(r.Context(), p.TenantID, store.Policy{
		ID: policyID, Name: strings.TrimSpace(req.Name), Severity: req.Severity,
		EvalOrder: req.EvalOrder, Enabled: req.Enabled,
	}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	version, err := s.db.PublishVersion(r.Context(), p.TenantID, policyID, req.Document, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.audit(r, p, "policy.update", policyID.String(), map[string]any{
		"name": req.Name, "version": version, "enabled": req.Enabled,
	})

	writeJSON(w, r, http.StatusOK, map[string]any{"version": version})
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}

	detail, err := s.db.GetPolicy(r.Context(), tenantID, policyID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, detail)
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}

	if err := s.db.DeletePolicy(r.Context(), p.TenantID, policyID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.audit(r, p, "policy.delete", policyID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleListPolicyVersions(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}

	versions, err := s.db.ListPolicyVersions(r.Context(), tenantID, policyID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"versions": versions})
}

// --- Simulation -----------------------------------------------------------

type simulateRequest struct {
	Name     string                `json:"name"`
	Severity string                `json:"severity"`
	Document policy.PolicyDocument `json:"document"`
	// WindowDays bounds the replay. Zero uses the default.
	WindowDays int `json:"window_days"`
}

// handleSimulatePolicy answers "what would this rule have done?"
//
// The reason this exists at all, from docs/POLICY_MODEL.md §3: nobody enables
// blocking without it. An admin about to turn on a rule that stops people
// working needs to see, against their own fleet's history, how many operations
// it would have stopped and whose.
func (s *Server) handleSimulatePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.simulate == nil {
		writeError(w, r, http.StatusServiceUnavailable, "simulation is not configured")
		return
	}

	var req simulateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}

	candidate := policyRequest{Name: req.Name, Severity: req.Severity, Document: req.Document}
	if candidate.Name == "" {
		candidate.Name = "candidate"
	}
	if err := candidate.validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	window := time.Duration(req.WindowDays) * 24 * time.Hour
	result, err := s.simulate.Run(r.Context(), p.TenantID, policy.Policy{
		Name: candidate.Name, Severity: candidate.Severity,
		Match: req.Document.Match, Action: req.Document.Action,
		Exceptions: req.Document.Exceptions,
	}, window)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, result)
}

// handleSimulateBundle replays the whole enabled policy set, which is what the
// fleet would actually enforce once first-match-wins is applied across it.
func (s *Server) handleSimulateBundle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.simulate == nil {
		writeError(w, r, http.StatusServiceUnavailable, "simulation is not configured")
		return
	}

	result, err := s.simulate.RunBundle(r.Context(), p.TenantID, 0)
	if err != nil {
		if errors.Is(err, simulate.ErrNoPolicy) {
			writeError(w, r, http.StatusBadRequest, "no policies are enabled")
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, result)
}

// audit records an administrative action. Best effort: a failure to write the
// audit row must not fail the change it describes, and the hash chain surfaces
// any gap.
func (s *Server) audit(r *http.Request, p tenancy.Principal, action, target string, detail map[string]any) {
	body, err := json.Marshal(detail)
	if err != nil {
		body = []byte("{}")
	}
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: p.TenantID, ActorID: &p.UserID, ActorEmail: p.Email,
		Action: action, TargetType: "policy", TargetID: target, Detail: body,
	}); err != nil {
		s.log.Warn("could not write audit entry", "action", action, "err", err)
	}
}
