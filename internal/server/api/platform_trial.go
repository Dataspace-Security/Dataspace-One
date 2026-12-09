package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// handlePlatformExtendTrial: POST /api/v1/platform/tenants/{slug}/trial
// {days, reason}. A platform operator gives a workspace more trial time:
// days (1-90) after the later of today and its current trial end. A
// workspace whose trial ended, or that cancelled, gets a trial again and its
// console is writable again. A paying workspace is refused: a trial would
// take it off its plan. Audited in the platform trail and the workspace's.
func (s *Server) handlePlatformExtendTrial(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceRefusesWrite(w, r) {
		return
	}
	var body struct {
		Days   int    `json:"days"`
		Reason string `json:"reason"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if body.Days < 1 || body.Days > 90 {
		writeError(w, r, http.StatusBadRequest, "days must be between 1 and 90")
		return
	}
	if reason == "" || len(reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "a reason (up to 500 characters) is required")
		return
	}
	t, err := s.db.OperatorTenantBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such tenant")
			return
		}
		s.fail(w, r, err)
		return
	}
	end, was, err := s.db.ExtendTrial(r.Context(), t.ID, body.Days, time.Now())
	switch {
	case errors.Is(err, store.ErrTrialOpenEnded):
		writeError(w, r, http.StatusConflict, "this trial has no end date, so there is nothing to extend")
		return
	case errors.Is(err, store.ErrNotOnTrial):
		writeError(w, r, http.StatusConflict, "this workspace is on a paid plan; a trial would take it off it")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.forgetAccountState(t.ID)
	if was != "trial" {
		// A cancelled workspace back on a trial is a plan change, kept in the
		// plan history as handlePlatformSetPlan keeps one.
		if _, err := s.db.RecordPlanChange(r.Context(), t.ID, store.PlanChange{
			FromPlan: was, ToPlan: "trial", EffectiveAt: time.Now(), Actor: platformActor(r), Reason: "trial extended: " + reason,
		}); err != nil {
			s.log.Warn("could not record a plan change", "err", err)
		}
	}
	id := t.ID
	s.auditPlatformAct(r, "platform.trial.extended", "tenant", t.Slug, &id, map[string]any{
		"tenant": t.Slug, "days": body.Days, "trial_ends_at": end, "was": was, "reason": reason,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"slug": t.Slug, "plan": "trial", "trial_ends_at": end, "days": body.Days,
	})
}
