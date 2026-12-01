package api

// Policies: the list summary, discarding a draft, where a policy came from,
// directory groups for scoping, and what the live version did in a
// simulation's window (gaps GA20, GA21, GA22, GA23, GA25).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/simulate"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// maxPolicyDescription is 0180's CHECK, so a long line is a 400, not a 500.
const maxPolicyDescription = 300

// validDescription trims and bounds a description.
func validDescription(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	if len([]rune(d)) > maxPolicyDescription {
		return "", fmt.Errorf("description is at most %d characters", maxPolicyDescription)
	}
	return d, nil
}

// templateExists reports whether id is a catalogue template.
func templateExists(id string) bool {
	for _, t := range policyTemplates {
		if t.ID == id {
			return true
		}
	}
	return false
}

// applyPolicyMetaTx stores a create or update's description and, on create,
// its template, inside the transaction the policy change is on, so the
// metadata lands atomically with the policy row it belongs to.
func (s *Server) applyPolicyMetaTx(ctx context.Context, tx pgx.Tx, policyID uuid.UUID, req policyRequest, create bool) error {
	if req.Description != nil {
		d, err := validDescription(*req.Description)
		if err != nil {
			return err
		}
		if err := s.db.SetPolicyDescriptionTx(ctx, tx, policyID, d); err != nil {
			return err
		}
	}
	if create && req.TemplateID != "" {
		if err := s.db.SetPolicyTemplateTx(ctx, tx, policyID, req.TemplateID); err != nil {
			return err
		}
	}
	return nil
}

// checkPolicyMeta refuses a description or template id the store would.
func checkPolicyMeta(req policyRequest) error {
	if req.Description != nil {
		if _, err := validDescription(*req.Description); err != nil {
			return err
		}
	}
	if req.TemplateID != "" && !templateExists(req.TemplateID) {
		return fmt.Errorf("template_id: %q is not a policy template", req.TemplateID)
	}
	return nil
}

type policySummaryResponse struct {
	Range string    `json:"range"`
	Since time.Time `json:"since"`
	// TotalMatches is the sum of every policy's matches in the range.
	TotalMatches int                   `json:"total_matches"`
	Policies     []store.PolicySummary `json:"policies"`
}

// handlePolicySummary is what the Policies list shows beside each row.
//
// GET /api/v1/policies/summary?range=24h|7d|30d (default 7d)
//
// Every role, like GET /api/v1/policies: the counts are of events the caller
// may already list, and the actor is what the audit log already shows.
func (s *Server) handlePolicySummary(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	rng := store.SummaryRangeWeek
	if raw := r.URL.Query().Get("range"); raw != "" {
		parsed, ok := store.ParseSummaryRange(raw)
		if !ok {
			writeError(w, r, http.StatusBadRequest, "range must be one of 24h, 7d, 30d")
			return
		}
		rng = parsed
	}
	since := time.Now().Add(-rng.Window())
	rows, err := s.db.PolicySummaries(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := policySummaryResponse{Range: string(rng), Since: since, Policies: rows}
	if out.Policies == nil {
		out.Policies = []store.PolicySummary{}
	}
	for _, p := range rows {
		out.TotalMatches += p.Matches
	}
	writeJSON(w, r, http.StatusOK, out)
}

// liveRule is the rule the tenant-wide live bundle carries for a policy: the
// newest bundle published for all devices, rolling or complete. ok is false
// when there is none, or it does not carry the policy, or its contents
// cannot be read.
func (s *Server) liveRule(ctx context.Context, tenantID, policyID uuid.UUID) (rule policy.Policy, bundleVersion int64, ok bool, err error) {
	heads, err := s.db.LatestBundlePerScope(ctx, tenantID)
	if err != nil {
		return policy.Policy{}, 0, false, err
	}
	for _, b := range heads {
		if b.DeviceGroupID != nil {
			continue
		}
		m, readable := bundle.ManifestFor(b)
		if !readable {
			return policy.Policy{}, 0, false, nil
		}
		for _, mp := range m.Policies {
			if mp.ID != policyID.String() {
				continue
			}
			var p policy.Policy
			if err := json.Unmarshal(mp.Rule, &p); err != nil {
				return policy.Policy{}, 0, false, nil
			}
			if p.Version == 0 {
				p.Version = mp.Version
			}
			return p, b.Version, true, nil
		}
		return policy.Policy{}, b.Version, false, nil
	}
	return policy.Policy{}, 0, false, nil
}

// newestLiveRule is the newest version of a policy any live bundle carries:
// the tenant-wide one or a device group's. A version a group's bundle runs
// is published, not a draft, even when the tenant-wide bundle is older.
// bundleVersion is the bundle that carries it. ok is false when no live
// bundle carries the policy, or one that might cannot be read.
func (s *Server) newestLiveRule(ctx context.Context, tenantID, policyID uuid.UUID) (rule policy.Policy, bundleVersion int64, ok bool, err error) {
	heads, err := s.db.LatestBundlePerScope(ctx, tenantID)
	if err != nil {
		return policy.Policy{}, 0, false, err
	}
	for _, b := range heads {
		m, readable := bundle.ManifestFor(b)
		if !readable {
			return policy.Policy{}, 0, false, nil
		}
		for _, mp := range m.Policies {
			if mp.ID != policyID.String() {
				continue
			}
			var p policy.Policy
			if err := json.Unmarshal(mp.Rule, &p); err != nil {
				return policy.Policy{}, 0, false, nil
			}
			if p.Version == 0 {
				p.Version = mp.Version
			}
			if !ok || p.Version > rule.Version {
				rule, bundleVersion, ok = p, b.Version, true
			}
		}
	}
	return rule, bundleVersion, ok, nil
}

// handleDiscardPolicyDraft throws away a policy's unpublished changes.
//
// POST /api/v1/policies/{id}/discard-draft
//
// The policy is pointed back at the newest version a live bundle carries
// for it -- the tenant-wide one or a device group's -- with that bundle's
// name, severity and order. Going back only to the tenant-wide version would
// mark a version a device group already runs as discarded, and that group's
// next publish would roll its devices back. Nothing is
// published, no bundle or rollout is touched, and no device receives
// anything: devices already run that version. The draft's versions stay on
// record, marked discarded (0180). The on/off switch and the stage are left
// alone -- each has its own endpoint and its own safety rules.
//
// A policy that was never published has no live version to go back to; that
// is a 409 pointing at Delete, which has its own step-up.
func (s *Server) handleDiscardPolicyDraft(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	if s.bundles == nil {
		writeError(w, r, http.StatusServiceUnavailable, "policy distribution is not configured")
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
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
	rule, bundleVersion, live, err := s.newestLiveRule(r.Context(), p.TenantID, policyID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !live {
		writeError(w, r, http.StatusConflict,
			"this policy is not in the live bundle, so there is no published version to go back to; delete it instead")
		return
	}
	res, err := s.db.DiscardPolicyDraft(r.Context(), p.TenantID, policyID, store.LiveSettings{
		Version: rule.Version, Name: rule.Name, Severity: rule.Severity, EvalOrder: rule.Order,
	}, &p.UserID)
	switch {
	case errors.Is(err, store.ErrNoDraft):
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"there is no draft to discard: v%d is what devices run", rule.Version))
		return
	case errors.Is(err, store.ErrPolicyNameTaken):
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"the live name %q now belongs to another policy; rename that one first", rule.Name))
		return
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "not found")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}

	s.audit(r, p, "policy.discard_draft", policyID.String(), map[string]any{
		"name": current.Name, "live_name": rule.Name, "from_version": res.From, "to_version": res.To,
		"discarded": res.Discarded, "live_bundle": bundleVersion,
	})
	writeJSON(w, r, http.StatusOK, res)
}

// handlePolicyTemplateUses says which policies came from which template.
//
// GET /api/v1/policy-templates/in-use
func (s *Server) handlePolicyTemplateUses(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	uses, err := s.db.PolicyTemplateUses(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"uses": uses})
}

// handleDirectoryGroups lists the directory groups a policy can be scoped to.
//
// GET /api/v1/directory-groups
//
// Names and member counts only, for every role: the Policies list shows a
// policy's scope by group name to anyone who can read the policy.
func (s *Server) handleDirectoryGroups(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	groups, err := s.db.ListDirectoryGroups(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"groups": groups})
}

// directoryGroupsResolve refuses a rule that names a directory group this
// tenant does not have: it would expand to nobody and never fire.
func (s *Server) directoryGroupsResolve(ctx context.Context, tenantID uuid.UUID, match policy.Condition) error {
	refs := policy.ReferencedDirectoryGroupsIn(match)
	if len(refs) == 0 {
		return nil
	}
	have, err := s.db.DirectoryGroupsExist(ctx, tenantID, refs)
	if err != nil {
		return fmt.Errorf("list directory groups: %w", err)
	}
	for _, id := range refs {
		if !have[id] {
			return unresolvedReference{fmt.Sprintf("subject.groups: %q is not a directory group in this "+
				"workspace, so the rule could never fire; groups come from your identity provider (SCIM)", id)}
		}
	}
	return nil
}

// liveComparison is what the live version of the policy did in the same
// window as a simulation (GA21: "+17 vs v1").
type liveComparison struct {
	Version int `json:"version"`
	Matched int `json:"matched"`
}

type simulateResponse struct {
	simulate.Result
	// Live is present when the request named a policy that is in the live
	// bundle.
	Live *liveComparison `json:"live,omitempty"`
}

// simulateLive replays the live version of policyID over the same window.
// Nil when the policy is not live; the simulation itself still answers.
func (s *Server) simulateLive(ctx context.Context, tenantID uuid.UUID, rawID string, window time.Duration) (*liveComparison, error) {
	policyID, err := uuid.Parse(rawID)
	if err != nil {
		return nil, nil
	}
	rule, _, live, err := s.liveRule(ctx, tenantID, policyID)
	if err != nil || !live {
		return nil, err
	}
	res, err := s.simulate.Run(ctx, tenantID, rule, window)
	if err != nil {
		return nil, err
	}
	return &liveComparison{Version: rule.Version, Matched: res.Matched}, nil
}

// Bounds on the message extras (gap GA24).
const (
	maxTranslations      = 12
	maxTranslationLength = 1000
	maxPolicyLink        = 500
)

// validateMessageExtras checks a policy's translated messages and its
// data-handling policy link: real language tags, bounded text, and an https
// link the prompt can render safely.
func validateMessageExtras(a policy.Action) error {
	if len(a.Translations) > maxTranslations {
		return fmt.Errorf("action.translations: at most %d languages", maxTranslations)
	}
	for tag, text := range a.Translations {
		if !languageTag.MatchString(tag) {
			return fmt.Errorf("action.translations: %q is not a language tag such as hi, ta or pt-BR", tag)
		}
		if strings.EqualFold(tag, "en") {
			return errors.New("action.translations: English is the message itself; add other languages here")
		}
		if strings.TrimSpace(text) == "" {
			return fmt.Errorf("action.translations: the %s message is empty; remove the language instead", tag)
		}
		if len([]rune(text)) > maxTranslationLength {
			return fmt.Errorf("action.translations: the %s message is longer than %d characters", tag, maxTranslationLength)
		}
	}
	if link := strings.TrimSpace(a.PolicyLink); link != "" {
		if len(link) > maxPolicyLink {
			return fmt.Errorf("action.policy_link is longer than %d characters", maxPolicyLink)
		}
		u, err := url.Parse(link)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("action.policy_link must be an https:// address")
		}
	}
	return nil
}

var languageTag = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$`)
