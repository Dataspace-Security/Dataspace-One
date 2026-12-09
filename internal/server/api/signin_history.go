package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Sign-in history (PRD 16, 0531).
//
//	GET /api/v1/signins       the workspace's sign-ins (owners, admins, auditors); ?user_id= one member,
//	                          ?result=success|failure|locked|refused, ?method=, ?before=RFC3339, ?limit=
//	GET /api/v1/me/signins    my own
//
// Rows are written by the sign-in paths themselves: every session minted
// (issueSession, whatever proved who the person is) and every refusal it
// makes, the password paths' failures and lockouts (local and LDAP), and the
// second factor a session later proves (markMFA), stamped onto the row of the
// sign-in it completed.

// signInRecord is one attempt as a sign-in path knows it.
type signInRecord struct {
	TenantID  uuid.UUID
	UserID    *uuid.UUID
	Email     string
	Method    string
	Result    string
	Reason    string
	SessionID *uuid.UUID
	MFAMethod string
}

// recordSignIn appends an attempt. Best effort: the history is a record of
// the decision, not part of it, so a failed write is logged and the sign-in
// stands (or stays refused) as decided.
func (s *Server) recordSignIn(r *http.Request, rec signInRecord) {
	if rec.TenantID == uuid.Nil {
		return
	}
	if rec.Method == "" {
		rec.Method = "unknown"
	}
	ev := store.SignInEvent{
		UserID: rec.UserID, Email: rec.Email, Method: rec.Method, Result: rec.Result,
		Reason: rec.Reason, IP: clientIP(r), UserAgent: r.UserAgent(), SessionID: rec.SessionID,
		MFAMethod: rec.MFAMethod,
	}
	if rec.MFAMethod != "" {
		now := time.Now()
		ev.MFAAt = &now
	}
	if err := s.db.RecordSignIn(r.Context(), rec.TenantID, ev); err != nil {
		s.log.Warn("could not record a sign-in", "err", err, "tenant", rec.TenantID)
	}
}

func (s *Server) handleListSignIns(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	if !p.IsAdmin() && p.Role != "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	q, ok := signInQuery(w, r)
	if !ok {
		return
	}
	if v := r.URL.Query().Get("user_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed user_id")
			return
		}
		q.UserID = &id
	}
	s.writeSignIns(w, r, p.TenantID, q)
}

func (s *Server) handleListMySignIns(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	q, ok := signInQuery(w, r)
	if !ok {
		return
	}
	id := p.UserID
	q.UserID = &id
	s.writeSignIns(w, r, p.TenantID, q)
}

func signInQuery(w http.ResponseWriter, r *http.Request) (store.SignInQuery, bool) {
	var q store.SignInQuery
	v := r.URL.Query()
	switch res := v.Get("result"); res {
	case "", store.SignInSuccess, store.SignInFailure, store.SignInLocked, store.SignInRefused:
		q.Result = res
	default:
		writeError(w, r, http.StatusBadRequest, "result must be success, failure, locked or refused")
		return q, false
	}
	q.Method = strings.TrimSpace(v.Get("method"))
	if b := v.Get("before"); b != "" {
		t, err := time.Parse(time.RFC3339, b)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "before must be an RFC 3339 time")
			return q, false
		}
		q.Before = &t
	}
	if l := v.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 500 {
			writeError(w, r, http.StatusBadRequest, "limit must be 1-500")
			return q, false
		}
		q.Limit = n
	}
	return q, true
}

func (s *Server) writeSignIns(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, q store.SignInQuery) {
	rows, err := s.db.ListSignIns(r.Context(), tenantID, q)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"signins": rows})
}
