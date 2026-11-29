package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Break-glass review sign-off and change counts (GC7, without the held
// owner-only skip-approvals session).
//
//	GET  /api/v1/break-glass/activity      per-grant change count + review, and the review counts
//	POST /api/v1/break-glass/{id}/review   {note}  an owner or admin who did not hold the grant
//
// The activity endpoint answers for exactly the grants GET /break-glass
// shows the caller: the tenant's with breakglass.view, otherwise their own.

type breakGlassActivityResponse struct {
	Activity []store.BreakGlassActivity `json:"activity"`
	// Ended is how many of the listed grants have ended (revoked or run
	// out); Reviewed is how many of those have a review.
	Ended    int `json:"ended"`
	Reviewed int `json:"reviewed"`
}

func (s *Server) handleBreakGlassActivity(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var only *uuid.UUID
	if !set.Has(rbac.BreakglassView) {
		only = &p.UserID
	}
	grants, err := s.db.ListBreakGlass(r.Context(), p.TenantID, only, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ids := make([]uuid.UUID, len(grants))
	for i, g := range grants {
		ids[i] = g.ID
	}
	act, err := s.db.BreakGlassActivityFor(r.Context(), p.TenantID, ids)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now()
	out := breakGlassActivityResponse{Activity: make([]store.BreakGlassActivity, 0, len(grants))}
	for _, g := range grants {
		a, ok := act[g.ID]
		if !ok {
			a = store.BreakGlassActivity{GrantID: g.ID}
		}
		out.Activity = append(out.Activity, a)
		if g.RevokedAt != nil || !g.ExpiresAt.After(now) {
			out.Ended++
			if a.Review != nil {
				out.Reviewed++
			}
		}
	}
	writeJSON(w, r, http.StatusOK, out)
}

const breakGlassReviewNoteMax = 2000

func (s *Server) handleReviewBreakGlass(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed grant id")
		return
	}
	var body struct {
		Note string `json:"note"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	note := strings.TrimSpace(body.Note)
	if note == "" {
		writeError(w, r, http.StatusBadRequest, "say what you checked; the note goes in the audit log")
		return
	}
	if utf8.RuneCountInString(note) > breakGlassReviewNoteMax {
		writeError(w, r, http.StatusBadRequest, "the note must be 2000 characters or fewer")
		return
	}
	g, err := s.db.GetBreakGlass(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrBreakGlassNotFound) {
		writeError(w, r, http.StatusNotFound, "grant not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The same rule as change approvals: nobody signs off their own act.
	if g.UserID == p.UserID {
		writeError(w, r, http.StatusForbidden, "someone other than the holder must review a grant")
		return
	}
	detail, _ := json.Marshal(map[string]any{
		"holder": g.UserEmail, "note": note, "requested_at": g.RequestedAt.UTC().Format(time.RFC3339),
	})
	rv, err := s.db.ReviewBreakGlass(r.Context(), p.TenantID, store.BreakGlassReview{
		GrantID: id, ReviewedBy: &p.UserID, ReviewerEmail: p.Email, Note: note,
	}, time.Now(), store.AuditEntry{
		ActorID: &p.UserID, ActorEmail: p.Email, Action: "break_glass.review",
		TargetType: "break_glass_grant", TargetID: id.String(), Detail: detail,
	})
	switch {
	case err == nil:
		writeJSON(w, r, http.StatusOK, rv)
	case errors.Is(err, store.ErrBreakGlassNotFound):
		writeError(w, r, http.StatusNotFound, "grant not found")
	case errors.Is(err, store.ErrBreakGlassStillLive):
		writeError(w, r, http.StatusConflict, "this grant is still live; review it after it ends")
	case errors.Is(err, store.ErrBreakGlassReviewed):
		writeError(w, r, http.StatusConflict, "this grant has already been reviewed")
	default:
		s.fail(w, r, err)
	}
}
