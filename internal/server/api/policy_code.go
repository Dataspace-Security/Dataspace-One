package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Policies as code.
//
//	GET  /api/v1/policies/export          the tenant's policies as one document
//	POST /api/v1/policies/import?mode=plan   what applying a document would change
//	POST /api/v1/policies/import?mode=apply  apply it (policy.publish); step-up
//	                                         when the plan weakens a policy
//
// The document is JSON so it diffs cleanly in a repository and needs nothing
// beyond the standard library on either side. Policies are matched by name,
// which is unique per tenant; classifiers are referenced by name the same way
// a policy written in the console references them, and must already exist.
//
// Importing changes policies, not endpoints: what it changes shows as
// unpublished on the Policies page and reaches devices through the same
// Review & publish (or POST /bundles/publish) as an edit made by hand.

// policyCodeKind names the document format, so a later format can be told
// apart and a file of something else is refused rather than half-read.
const policyCodeKind = "dssone.policies/v1"

// maxPolicyCodeBytes bounds an import. A thousand large policies fit.
const maxPolicyCodeBytes = 4 << 20

type policyCode struct {
	Kind       string           `json:"kind"`
	ExportedAt *time.Time       `json:"exported_at,omitempty"`
	Policies   []policyCodeItem `json:"policies"`
}

type policyCodeItem struct {
	Name      string                `json:"name"`
	Severity  string                `json:"severity"`
	EvalOrder int                   `json:"eval_order"`
	Enabled   bool                  `json:"enabled"`
	Stage     policy.Stage          `json:"stage,omitempty"`
	Document  policy.PolicyDocument `json:"document"`
}

// handleExportPolicies writes every policy, enabled or not, as a document
// that POST /policies/import accepts unchanged.
func (s *Server) handleExportPolicies(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	doc, base, err := s.exportPolicies(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("X-Policies-Base", base)
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`attachment; filename="dssone-policies-%s.json"`, time.Now().UTC().Format("2006-01-02")))
	}
	writeJSON(w, r, http.StatusOK, doc)
}

// exportPolicies builds the document and its base: a digest of the
// policies' content (not of when it was exported), which an apply can pass
// back to refuse running against a tenant that changed since the plan.
func (s *Server) exportPolicies(ctx context.Context, tenantID uuid.UUID) (policyCode, string, error) {
	stored, err := s.db.PoliciesAsCode(ctx, tenantID)
	if err != nil {
		return policyCode{}, "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	out := policyCode{Kind: policyCodeKind, ExportedAt: &now, Policies: make([]policyCodeItem, 0, len(stored))}
	for _, p := range stored {
		var doc policy.PolicyDocument
		if len(p.Document) > 0 {
			if err := json.Unmarshal(p.Document, &doc); err != nil {
				return policyCode{}, "", fmt.Errorf("policy %q does not decode: %w", p.Name, err)
			}
		}
		out.Policies = append(out.Policies, policyCodeItem{
			Name: p.Name, Severity: p.Severity, EvalOrder: p.EvalOrder, Enabled: p.Enabled,
			Stage: policy.Stage(p.Stage), Document: doc,
		})
	}
	body, err := json.Marshal(out.Policies)
	if err != nil {
		return policyCode{}, "", err
	}
	sum := sha256.Sum256(body)
	return out, hex.EncodeToString(sum[:]), nil
}

// policyCodeChange is one line of a plan.
type policyCodeChange struct {
	Name string `json:"name"`
	// Action is create, update, unchanged or delete.
	Action string `json:"action"`
	// Fields lists what an update changes: document, severity, eval_order,
	// enabled, stage.
	Fields []string `json:"fields,omitempty"`
	// Error is why this policy cannot be applied; any error makes the whole
	// plan unappliable.
	Error string `json:"error,omitempty"`
}

type policyCodePlan struct {
	Valid   bool               `json:"valid"`
	Base    string             `json:"base"`
	Changes []policyCodeChange `json:"changes"`
	Summary map[string]int     `json:"summary"`
	// Applied is set by an apply.
	Applied bool `json:"applied,omitempty"`
}

type policyImportRequest struct {
	policyCode
	// Prune deletes policies the document does not name. Off by default: a
	// file that lists some policies should not silently remove the rest.
	Prune bool `json:"prune,omitempty"`
	// Base, when given, refuses an apply if the tenant's policies changed
	// since the plan that returned it.
	Base string `json:"base,omitempty"`
}

// handleImportPolicies plans or applies a policies document.
//
// Planning is open to anyone who could apply it; applying needs
// policy.publish, like every policy edit. Every policy is checked before
// anything is written -- the same validation and reference checks the
// console's editor gets -- so a document with one bad rule changes nothing.
func (s *Server) handleImportPolicies(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "plan"
	}
	if mode != "plan" && mode != "apply" {
		writeError(w, r, http.StatusBadRequest, "mode must be plan or apply")
		return
	}
	var req policyImportRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPolicyCodeBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policies document: "+err.Error())
		return
	}
	if req.Kind != policyCodeKind {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("kind must be %q", policyCodeKind))
		return
	}
	// A device-control rule is stored compiled from its rule, whatever match
	// the file carries. One that does not compile is left as it is, and the
	// plan reports why (checkPolicyItem).
	for i := range req.Policies {
		doc := req.Policies[i].Document
		if compileDeviceControl(req.Policies[i].Name, &doc) == nil {
			req.Policies[i].Document = doc
		}
	}

	plan, current, err := s.planPolicies(r.Context(), p.TenantID, req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if mode == "plan" {
		writeJSON(w, r, http.StatusOK, plan)
		return
	}
	if req.Base != "" && req.Base != plan.Base {
		writeError(w, r, http.StatusConflict, "the policies changed since this plan was made; plan again")
		return
	}
	if !plan.Valid {
		writeJSON(w, r, http.StatusUnprocessableEntity, plan)
		return
	}
	// An apply that deletes a policy, or moves one to a weaker footing, is
	// held to the bar deleting a policy by hand is (handleDeletePolicy):
	// step-up. One that only adds or strengthens is not asked. Checked after
	// the plan is known valid and before anything is written, so a refusal
	// changes nothing.
	weakens, err := s.importWeakens(r.Context(), p.TenantID, plan, req, current)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(weakens) > 0 && !s.requireStepUp(w, r, p, "policy.import_weaken") {
		return
	}
	if err := s.applyPolicies(r, p, req, plan, current); err != nil {
		// Validated up front, so this is a database failure part-way. Say so
		// plainly: what was applied stays applied, and a fresh plan shows
		// what is left.
		s.log.Error("policy import failed part-way", "err", err)
		writeError(w, r, http.StatusInternalServerError,
			"the import stopped part-way: "+err.Error()+". Plan again to see what is left.")
		return
	}
	plan.Applied = true
	detail := map[string]any{"summary": plan.Summary, "prune": req.Prune, "base": plan.Base}
	if len(weakens) > 0 {
		detail["weakens"] = weakens
	}
	s.audit(r, p, "policy.import", p.TenantID.String(), detail)
	writeJSON(w, r, http.StatusOK, plan)
}

// planPolicies compares a document with the tenant's policies.
func (s *Server) planPolicies(ctx context.Context, tenantID uuid.UUID, req policyImportRequest) (policyCodePlan, map[string]store.PolicyAsCode, error) {
	stored, err := s.db.PoliciesAsCode(ctx, tenantID)
	if err != nil {
		return policyCodePlan{}, nil, err
	}
	_, base, err := s.exportPolicies(ctx, tenantID)
	if err != nil {
		return policyCodePlan{}, nil, err
	}
	current := make(map[string]store.PolicyAsCode, len(stored))
	for _, p := range stored {
		current[strings.ToLower(p.Name)] = p
	}

	plan := policyCodePlan{Valid: true, Base: base, Summary: map[string]int{}}
	seen := map[string]bool{}
	for _, item := range req.Policies {
		item.Name = strings.TrimSpace(item.Name)
		key := strings.ToLower(item.Name)
		c := policyCodeChange{Name: item.Name}
		switch {
		case seen[key]:
			c.Error = "named twice in this document"
		default:
			c.Error = s.checkPolicyItem(ctx, tenantID, item)
		}
		seen[key] = true

		if existing, ok := current[key]; ok {
			c.Fields = changedFields(existing, item)
			c.Action = "update"
			if len(c.Fields) == 0 {
				c.Action = "unchanged"
			}
		} else {
			c.Action = "create"
		}
		if c.Error != "" {
			plan.Valid = false
		}
		plan.Summary[c.Action]++
		plan.Changes = append(plan.Changes, c)
	}
	if req.Prune {
		for _, p := range stored {
			if !seen[strings.ToLower(p.Name)] {
				plan.Changes = append(plan.Changes, policyCodeChange{Name: p.Name, Action: "delete"})
				plan.Summary["delete"]++
			}
		}
	}
	return plan, current, nil
}

// stageRank orders the stages from doing least to doing what the policy
// says: simulate only records, notify warns, enforce applies the verdict.
func stageRank(stage string) int {
	switch policy.Stage(stage) {
	case policy.StageSimulate:
		return 0
	case policy.StageNotify:
		return 1
	}
	return 2
}

// importWeakens lists what in a plan weakens an existing policy:
//
//   - a delete (prune);
//   - enabled turned off;
//   - a weaker stage (enforce -> notify -> simulate);
//   - a weaker verdict (policy.VerdictRank: block -> warn, say);
//   - a narrower match on a policy that is on (policyMatchWeakening, the
//     check PUT /policies/{id} makes too).
//
// A create, an unchanged policy and a change in the stronger direction are
// not listed.
func (s *Server) importWeakens(ctx context.Context, tenantID uuid.UUID, plan policyCodePlan, req policyImportRequest,
	current map[string]store.PolicyAsCode) ([]string, error) {
	items := map[string]policyCodeItem{}
	for _, item := range req.Policies {
		items[strings.ToLower(strings.TrimSpace(item.Name))] = item
	}
	var out []string
	for _, c := range plan.Changes {
		key := strings.ToLower(c.Name)
		existing, ok := current[key]
		if !ok {
			continue
		}
		switch c.Action {
		case "delete":
			out = append(out, existing.Name+": deleted")
		case "update":
			item := items[key]
			if existing.Enabled && !item.Enabled {
				out = append(out, existing.Name+": disabled")
			}
			if next := stageOf(item.Stage); stageRank(next) < stageRank(existing.Stage) {
				out = append(out, fmt.Sprintf("%s: stage %s -> %s", existing.Name, existing.Stage, next))
			}
			if contains(c.Fields, "document") {
				var have policy.PolicyDocument
				if err := json.Unmarshal(existing.Document, &have); err == nil &&
					policy.VerdictRank(item.Document.Action.Verdict) < policy.VerdictRank(have.Action.Verdict) {
					out = append(out, fmt.Sprintf("%s: verdict %s -> %s", existing.Name,
						have.Action.Verdict, item.Document.Action.Verdict))
				}
				narrowed, err := s.policyMatchWeakening(ctx, tenantID, existing.Name, existing.Enabled,
					existing.Stage, existing.Document, item.Document.Match)
				if err != nil {
					return nil, err
				}
				out = append(out, narrowed...)
			}
		}
	}
	return out, nil
}

// checkPolicyItem runs the checks the console's editor gets.
func (s *Server) checkPolicyItem(ctx context.Context, tenantID uuid.UUID, item policyCodeItem) string {
	req := policyRequest{Name: item.Name, Severity: item.Severity, EvalOrder: item.EvalOrder,
		Enabled: item.Enabled, Document: item.Document}
	if err := compileDeviceControl(req.Name, &req.Document); err != nil {
		return err.Error()
	}
	if err := req.validate(); err != nil {
		return err.Error()
	}
	if item.Stage != "" && !policy.ValidStage(item.Stage) {
		return "stage must be simulate, notify or enforce"
	}
	if err := s.referencesResolve(ctx, tenantID, item.Document.Match); err != nil {
		return err.Error()
	}
	return ""
}

func stageOf(s policy.Stage) string {
	if s == "" {
		return string(policy.StageEnforce)
	}
	return string(s)
}

// changedFields lists what applying item would change on existing.
func changedFields(existing store.PolicyAsCode, item policyCodeItem) []string {
	var fields []string
	if !sameDocument(existing.Document, item.Document) {
		fields = append(fields, "document")
	}
	if existing.Name != strings.TrimSpace(item.Name) {
		fields = append(fields, "name")
	}
	if existing.Severity != item.Severity && item.Severity != "" {
		fields = append(fields, "severity")
	}
	if existing.EvalOrder != item.EvalOrder {
		fields = append(fields, "eval_order")
	}
	if existing.Enabled != item.Enabled {
		fields = append(fields, "enabled")
	}
	if existing.Stage != stageOf(item.Stage) {
		fields = append(fields, "stage")
	}
	return fields
}

// sameDocument compares a stored document with one from a file by their
// canonical encoding: both decoded into the same struct and re-encoded, so
// key order and whitespace in the file do not read as a change.
func sameDocument(stored []byte, doc policy.PolicyDocument) bool {
	var have policy.PolicyDocument
	if err := json.Unmarshal(stored, &have); err != nil {
		return false
	}
	a, errA := json.Marshal(have)
	b, errB := json.Marshal(doc)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// applyPolicies writes a valid plan. Each policy is its own write, through
// the same store calls the console's edits use, and audited as such with
// "via": "import"; a document change publishes a new version only when the
// rule actually changed, so re-applying the same file is a no-op.
func (s *Server) applyPolicies(r *http.Request, p tenancy.Principal, req policyImportRequest,
	plan policyCodePlan, current map[string]store.PolicyAsCode) error {
	ctx := r.Context()
	items := map[string]policyCodeItem{}
	for _, item := range req.Policies {
		items[strings.ToLower(strings.TrimSpace(item.Name))] = item
	}
	for _, c := range plan.Changes {
		key := strings.ToLower(c.Name)
		item := items[key]
		switch c.Action {
		case "create":
			created, err := s.db.CreatePolicy(ctx, store.Policy{
				TenantID: p.TenantID, Name: strings.TrimSpace(item.Name),
				Severity: item.Severity, EvalOrder: item.EvalOrder, Enabled: item.Enabled,
			})
			if err != nil {
				return fmt.Errorf("create %q: %w", c.Name, err)
			}
			if _, err := s.db.PublishVersion(ctx, p.TenantID, created.ID, item.Document, &p.UserID); err != nil {
				return fmt.Errorf("create %q: %w", c.Name, err)
			}
			if stage := stageOf(item.Stage); stage != string(policy.StageEnforce) {
				if _, err := s.db.SetPolicyStage(ctx, p.TenantID, created.ID, stage, time.Now()); err != nil {
					return fmt.Errorf("stage %q: %w", c.Name, err)
				}
			}
			s.audit(r, p, "policy.create", created.ID.String(), map[string]any{
				"name": created.Name, "verdict": string(item.Document.Action.Verdict),
				"enabled": item.Enabled, "stage": stageOf(item.Stage), "via": "import",
			})
		case "update":
			existing := current[key]
			if err := s.db.UpdatePolicy(ctx, p.TenantID, store.Policy{
				ID: existing.ID, Name: strings.TrimSpace(item.Name), Severity: firstNonEmpty(item.Severity, existing.Severity),
				EvalOrder: item.EvalOrder, Enabled: item.Enabled,
			}); err != nil {
				return fmt.Errorf("update %q: %w", c.Name, err)
			}
			detail := map[string]any{"name": item.Name, "fields": c.Fields, "via": "import"}
			if contains(c.Fields, "document") {
				v, err := s.db.PublishVersion(ctx, p.TenantID, existing.ID, item.Document, &p.UserID)
				if err != nil {
					return fmt.Errorf("update %q: %w", c.Name, err)
				}
				detail["version"] = v
			}
			if contains(c.Fields, "stage") {
				if _, err := s.db.SetPolicyStage(ctx, p.TenantID, existing.ID, stageOf(item.Stage), time.Now()); err != nil {
					return fmt.Errorf("stage %q: %w", c.Name, err)
				}
				detail["stage"] = stageOf(item.Stage)
			}
			s.audit(r, p, "policy.update", existing.ID.String(), detail)
		case "delete":
			existing := current[key]
			if err := s.db.DeletePolicy(ctx, p.TenantID, existing.ID); err != nil {
				return fmt.Errorf("delete %q: %w", c.Name, err)
			}
			s.audit(r, p, "policy.delete", existing.ID.String(), map[string]any{"name": existing.Name, "via": "import"})
		}
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
