package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Risk-adaptive DLP (0100): the watchlist and stricter-on-repeat.
//
//   - Reading is for admins and the auditor: the block list names users, by
//     the ref their own events already carry.
//   - Switching either feature on or off, and the threshold, is the owner's
//     alone. Both make enforcement stricter for people on the server's say,
//     which is a governance decision, not fleet operations.
//   - Adding or revoking a watch and lifting a block are an admin's.
//
// Every change is audited and re-signs what devices are served
// (bundle.RefreshOverrides), so it reaches every ring within a long-poll.

func (s *Server) adaptiveRoutes() {
	s.mux.Handle("GET /api/v1/adaptive/settings", s.authenticated(s.handleGetAdaptiveSettings))
	s.mux.Handle("PUT /api/v1/adaptive/settings", s.authenticated(s.handleSetAdaptiveSettings))
	s.mux.Handle("GET /api/v1/adaptive/watchlist", s.authenticated(s.handleListWatches))
	s.mux.Handle("POST /api/v1/adaptive/watchlist", s.authenticated(s.handleCreateWatch))
	s.mux.Handle("POST /api/v1/adaptive/watchlist/{id}/revoke", s.authenticated(s.handleRevokeWatch))
	s.mux.Handle("GET /api/v1/adaptive/escalations", s.authenticated(s.handleListEscalations))
	s.mux.Handle("POST /api/v1/adaptive/escalations/{id}/lift", s.authenticated(s.handleLiftEscalation))
}

// watchVerdicts are the verdicts a watch may hold a policy at. Justify and
// block: both are enforced on every channel a stricter rule is likely to
// matter on, and neither needs machinery the endpoint lacks (approve is
// browser-only; quarantine depends on the file).
var watchVerdicts = map[policy.Verdict]bool{policy.Justify: true, policy.Block: true}

const maxWatchRules = 50

type adaptiveSettingsResponse struct {
	store.AdaptiveSettings
	// CanConfigure is whether the caller may change the switches (the owner).
	CanConfigure bool `json:"can_configure"`
	// CanManage is whether the caller may add watches and lift blocks.
	CanManage bool `json:"can_manage"`
}

func (s *Server) handleGetAdaptiveSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	settings, err := s.db.AdaptiveSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, adaptiveSettingsResponse{
		AdaptiveSettings: settings, CanConfigure: p.Role == "owner", CanManage: p.IsAdmin(),
	})
}

func (s *Server) handleSetAdaptiveSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	var req struct {
		WatchlistEnabled      *bool `json:"watchlist_enabled"`
		StrictRepeatEnabled   *bool `json:"strict_repeat_enabled"`
		StrictRepeatThreshold *int  `json:"strict_repeat_threshold"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	before, err := s.db.AdaptiveSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	next := before
	if req.WatchlistEnabled != nil {
		next.WatchlistEnabled = *req.WatchlistEnabled
	}
	if req.StrictRepeatEnabled != nil {
		next.StrictRepeatEnabled = *req.StrictRepeatEnabled
	}
	if req.StrictRepeatThreshold != nil {
		next.StrictRepeatThreshold = *req.StrictRepeatThreshold
	}
	if next.StrictRepeatThreshold < 1 || next.StrictRepeatThreshold > store.MaxStrictRepeatThreshold {
		writeError(w, r, http.StatusBadRequest,
			fmt.Sprintf("strict_repeat_threshold must be between 1 and %d", store.MaxStrictRepeatThreshold))
		return
	}
	by := p.UserID
	// The settings change and its audit row commit in one transaction, so a
	// lost audit insert cannot leave a switched control with no record of it.
	if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.SetAdaptiveSettingsTx(ctx, tx, p.TenantID, next, &by, time.Now()); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "adaptive.configure", "tenant", p.TenantID.String(), map[string]any{
			"watchlist_enabled_from": before.WatchlistEnabled, "watchlist_enabled_to": next.WatchlistEnabled,
			"strict_repeat_enabled_from": before.StrictRepeatEnabled, "strict_repeat_enabled_to": next.StrictRepeatEnabled,
			"threshold_from": before.StrictRepeatThreshold, "threshold_to": next.StrictRepeatThreshold,
		})
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	// A switch turned off takes its overrides out of every bundle; one
	// turned on puts back whatever is still in force.
	if before.WatchlistEnabled != next.WatchlistEnabled || before.StrictRepeatEnabled != next.StrictRepeatEnabled {
		s.refreshOverrides(r, p)
	}
	after, err := s.db.AdaptiveSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, adaptiveSettingsResponse{
		AdaptiveSettings: after, CanConfigure: true, CanManage: true,
	})
}

func (s *Server) handleListWatches(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	watches, err := s.db.ListWatches(r.Context(), p.TenantID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"watches": watches})
}

type createWatchRequest struct {
	DeviceGroupID uuid.UUID         `json:"device_group_id"`
	Label         string            `json:"label"`
	Days          int               `json:"days"`
	Rules         []store.WatchRule `json:"rules"`
}

func (s *Server) handleCreateWatch(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req createWatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	settings, err := s.db.AdaptiveSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !settings.WatchlistEnabled {
		writeError(w, r, http.StatusConflict, "the watchlist is switched off; the workspace owner can switch it on")
		return
	}
	req.Label = strings.TrimSpace(req.Label)
	if len(req.Label) > 120 {
		writeError(w, r, http.StatusBadRequest, "label must be at most 120 characters")
		return
	}
	if req.Days < 1 || req.Days > store.MaxWatchDays {
		writeError(w, r, http.StatusBadRequest,
			fmt.Sprintf("days must be between 1 and %d", store.MaxWatchDays))
		return
	}
	if err := s.validWatchGroup(r.Context(), p.TenantID, req.DeviceGroupID); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.validWatchRules(r.Context(), p.TenantID, req.Rules); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	now := time.Now()
	by := p.UserID
	// The watch and the audit row that records it commit in one transaction.
	var watch store.Watch
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		created, err := s.db.CreateWatchTx(ctx, tx, p.TenantID, store.Watch{
			DeviceGroupID: req.DeviceGroupID, Label: req.Label, Rules: req.Rules,
			Until: now.Add(time.Duration(req.Days) * 24 * time.Hour), CreatedBy: &by,
		})
		if err != nil {
			return err
		}
		watch = created
		return s.auditInTx(ctx, tx, p, "adaptive.watch.create", "adaptive_watch", watch.ID.String(), map[string]any{
			"device_group_id": watch.DeviceGroupID, "label": watch.Label,
			"rules": watch.Rules, "until": watch.Until,
		})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	refresh := s.refreshOverrides(r, p)
	writeJSON(w, r, http.StatusCreated, map[string]any{"watch": watch, "refresh": refresh})
}

func (s *Server) validWatchGroup(ctx context.Context, tenantID, groupID uuid.UUID) error {
	if groupID == uuid.Nil {
		return errors.New("device_group_id is required")
	}
	groups, err := s.db.ListDeviceGroups(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, g := range groups {
		if g.ID == groupID {
			return nil
		}
	}
	return errors.New("device_group_id does not name one of this workspace's device groups")
}

// validWatchRules checks every rule names an enabled, enforcing policy and a
// verdict strictly stricter than its own. An override that could not tighten
// is refused rather than stored inert: the admin meant something.
func (s *Server) validWatchRules(ctx context.Context, tenantID uuid.UUID, rules []store.WatchRule) error {
	if len(rules) == 0 {
		return errors.New("rules: name at least one policy")
	}
	if len(rules) > maxWatchRules {
		return fmt.Errorf("rules: at most %d", maxWatchRules)
	}
	enabled, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return err
	}
	byID := make(map[uuid.UUID]store.CompilablePolicy, len(enabled))
	for _, p := range enabled {
		byID[p.ID] = p
	}
	seen := map[uuid.UUID]bool{}
	for i, rule := range rules {
		v := policy.Verdict(rule.Verdict)
		if !watchVerdicts[v] {
			return fmt.Errorf("rules[%d].verdict must be justify or block", i)
		}
		if seen[rule.PolicyID] {
			return fmt.Errorf("rules[%d]: a policy may appear once", i)
		}
		seen[rule.PolicyID] = true
		p, ok := byID[rule.PolicyID]
		if !ok {
			return fmt.Errorf("rules[%d].policy_id does not name an enabled policy", i)
		}
		if p.Stage != "" && p.Stage != string(policy.StageEnforce) {
			return fmt.Errorf("rules[%d]: %q is still in %s; a watch only tightens enforcing policies",
				i, p.Name, p.Stage)
		}
		var doc policy.PolicyDocument
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			return fmt.Errorf("rules[%d]: policy %q does not decode", i, p.Name)
		}
		if !policy.IsStricter(v, doc.Action.Verdict) {
			return fmt.Errorf("rules[%d]: %q already %ss; a watch can only make a policy stricter",
				i, p.Name, doc.Action.Verdict)
		}
		if v == policy.Justify && conditionCanReachChannel(doc.Match, policy.AIResponse) {
			return fmt.Errorf("rules[%d]: justify cannot hold an ai_response operation open; use block", i)
		}
	}
	return nil
}

func (s *Server) handleRevokeWatch(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	by := p.UserID
	// The revocation and its audit row commit in one transaction.
	var watch store.Watch
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		w, err := s.db.RevokeWatchTx(ctx, tx, id, &by, time.Now())
		if err != nil {
			return err
		}
		watch = w
		return s.auditInTx(ctx, tx, p, "adaptive.watch.revoke", "adaptive_watch", watch.ID.String(), map[string]any{
			"device_group_id": watch.DeviceGroupID, "label": watch.Label, "until": watch.Until,
		})
	})
	if errors.Is(err, store.ErrWatchEnded) {
		writeError(w, r, http.StatusConflict, "the watch has already ended")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	refresh := s.refreshOverrides(r, p)
	writeJSON(w, r, http.StatusOK, map[string]any{"watch": watch, "refresh": refresh})
}

func (s *Server) handleListEscalations(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	list, err := s.db.ListEscalations(r.Context(), p.TenantID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	for i := range list {
		list[i].ActorUser, _ = view.User(list[i].ActorUser, false)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"escalations": list})
}

func (s *Server) handleLiftEscalation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	by := p.UserID
	e, err := s.db.LiftEscalation(r.Context(), p.TenantID, id, &by, time.Now())
	if errors.Is(err, store.ErrEscalationEnded) {
		writeError(w, r, http.StatusConflict, "the block has already ended")
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "adaptive.strict_repeat.lift", "adaptive_escalation", e.ID.String(), map[string]any{
		"policy_id": e.PolicyID, "policy_name": e.PolicyName, "user": e.ActorUser,
	})
	refresh := s.refreshOverrides(r, p)
	// Shown as the list shows it (handleListEscalations).
	e.ActorUser, _ = s.peopleView(r).User(e.ActorUser, false)
	writeJSON(w, r, http.StatusOK, map[string]any{"escalation": e, "refresh": refresh})
}

// refreshOverrides re-signs what devices are served after a change, and
// records which bundle versions carried it. A failure is logged and reported
// in the response rather than undoing the change: the next publish or the
// next change carries the overrides anyway, and an endpoint that keeps an
// override a little longer is stricter, never looser.
func (s *Server) refreshOverrides(r *http.Request, p tenancy.Principal) map[string]any {
	if s.bundles == nil {
		return map[string]any{"ok": false}
	}
	res, err := s.bundles.RefreshOverrides(r.Context(), p.TenantID)
	if err != nil {
		s.log.Error("adaptive: refresh overrides failed", "err", err,
			"request_id", RequestIDFrom(r.Context()))
		return map[string]any{"ok": false, "error": "the change is saved; devices will receive it with the next publish"}
	}
	if len(res.Versions) > 0 || len(res.Held) > 0 {
		s.auditOn(r, p, "adaptive.overrides.refresh", "tenant", p.TenantID.String(), map[string]any{
			"versions": res.Versions, "held": res.Held,
		})
	}
	return refreshJSON(res)
}

func refreshJSON(res bundle.RefreshResult) map[string]any {
	versions := res.Versions
	if versions == nil {
		versions = []int64{}
	}
	return map[string]any{"ok": true, "versions": versions, "held": len(res.Held)}
}
