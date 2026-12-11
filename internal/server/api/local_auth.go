package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/auth"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const minLocalPasswordLen = 12

// The guess budget on POST /me/password's current-password check, per user.
const (
	changePasswordWindow = 15 * time.Minute
	changePasswordMax    = 10
)

func (s *Server) localAuthRoutes() {
	s.mux.HandleFunc("POST /api/v1/auth/local/login", s.handleLocalLogin)
	s.mux.HandleFunc("POST /api/v1/auth/local/recovery", s.handleLocalRecovery)
	s.mux.Handle("POST /api/v1/me/password", s.authenticated(s.handleChangeMyPassword))
	s.mux.Handle("POST /api/v1/admin/users/local", s.authenticated(s.handleAdminCreateOrSetLocalUser))
	s.mux.Handle("POST /api/v1/admin/users/{id}/unlock", s.authenticated(s.handleAdminUnlockUser))
}

func (s *Server) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	if !s.singleTenant {
		writeError(w, r, http.StatusNotFound, "local password login is only enabled on private installs")
		return
	}
	if !s.checkAttemptBudget(w, r, "local-login:"+clientIP(r), 5*time.Minute, 30) {
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || req.Password == "" {
		writeError(w, r, http.StatusBadRequest, "email and password are required")
		return
	}

	v := auth.NewLocalVerifier(s.db, nil)
	principal, err := v.Verify(r.Context(), email, req.Password)
	if err != nil {
		if tenant, tErr := s.db.SoleTenant(r.Context()); tErr == nil {
			rec := signInRecord{TenantID: tenant.ID, Email: email, Method: store.AuthMethodLocal,
				Result: store.SignInFailure, Reason: "wrong email or password"}
			if errors.Is(err, auth.ErrLockedOut) {
				rec.Result, rec.Reason = store.SignInLocked, "account locked after repeated failures"
			}
			if u, uErr := s.db.UserByEmail(r.Context(), tenant.ID, email); uErr == nil {
				rec.UserID = &u.ID
			}
			s.recordSignIn(r, rec)
		}
		if errors.Is(err, auth.ErrLockedOut) {
			if tenant, tErr := s.db.SoleTenant(r.Context()); tErr == nil && s.notify != nil {
				s.notify.Emit(r.Context(), tenant.ID, notify.PatchSignInFlood, notify.Payload{
					Title: "Repeated failed sign-in attempts locked an account",
					Body:  "Local account " + email + " reached the failed-attempt lockout threshold.",
					Link:  "/members",
				})
			}
			writeError(w, r, http.StatusTooManyRequests, "account temporarily locked; try again later or ask an administrator to unlock it")
			return
		}
		writeError(w, r, http.StatusUnauthorized, "invalid email or password")
		return
	}

	user, err := s.db.UserByEmail(r.Context(), principal.TenantID, principal.Email)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	session, ok := s.issueSession(w, r, user, store.SessionOptions{AuthMethod: store.AuthMethodLocal}, false)
	if !ok {
		return
	}
	s.auditOn(r, principal, "auth.local_login", "user", user.ID.String(), map[string]any{"email": user.Email})
	s.noteRecentResetSignIn(r, user)
	s.writeSignedIn(w, r, user, session, http.StatusCreated)
}

func (s *Server) handleLocalRecovery(w http.ResponseWriter, r *http.Request) {
	if !s.singleTenant {
		writeError(w, r, http.StatusNotFound, "local password login is only enabled on private installs")
		return
	}
	if !s.checkAttemptBudget(w, r, "local-recovery:"+clientIP(r), 15*time.Minute, 8) {
		return
	}
	var req struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || strings.TrimSpace(req.Code) == "" {
		writeError(w, r, http.StatusBadRequest, "email and code are required")
		return
	}
	tenant, err := s.db.SoleTenant(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid email or recovery code")
		return
	}
	v := auth.NewLocalVerifier(s.db, nil)
	principal, err := v.VerifyRecoveryCode(r.Context(), tenant.ID, email, strings.TrimSpace(req.Code))
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid email or recovery code")
		return
	}
	user, err := s.db.UserByEmail(r.Context(), principal.TenantID, principal.Email)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	session, ok := s.issueSession(w, r, user, store.SessionOptions{AuthMethod: store.AuthMethodLocal}, false)
	if !ok {
		return
	}
	s.auditOn(r, principal, "auth.local_recovery", "user", user.ID.String(), map[string]any{"email": user.Email})
	s.writeSignedIn(w, r, user, session, http.StatusCreated)
}

// noteRecentResetSignIn tells the tenant the first time an account signs in
// within seven days of an operator password reset (G-70).
func (s *Server) noteRecentResetSignIn(r *http.Request, user store.User) {
	if s.notify == nil {
		return
	}
	var fresh bool
	err := s.db.InTenant(r.Context(), user.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists (
				select 1 from audit_log a
				where a.action = 'user.admin_password_reset'
				  and lower(a.actor_email) = lower($1)
				  and a.occurred_at > now() - interval '7 days'
				  and not exists (
				    select 1 from notifications n
				    where n.kind = 'patch.recent_reset_approved'
				      and n.created_at > a.occurred_at
				  )
			)`, user.Email).Scan(&fresh)
	})
	if err != nil || !fresh {
		return
	}
	s.notify.Emit(r.Context(), user.TenantID, notify.PatchRecentResetApproved, notify.Payload{
		Title: "A recently reset account signed in",
		Body:  user.Email + " signed in within seven days of an operator password reset.",
		Link:  "/members",
	})
}

func (s *Server) handleChangeMyPassword(w http.ResponseWriter, r *http.Request) {
	if !s.singleTenant {
		writeError(w, r, http.StatusNotFound, "local passwords are only enabled on private installs")
		return
	}
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.NewPassword) < minLocalPasswordLen {
		writeError(w, r, http.StatusBadRequest, "password must be at least 12 characters")
		return
	}
	// The current-password check is a guess oracle for anyone holding the
	// session, so it is metered per user on a fail-closed budget, counted
	// before the compare.
	if !s.checkAttemptBudget(w, r, "me-password:"+p.UserID.String(), changePasswordWindow, changePasswordMax) {
		return
	}
	hasher := auth.NewPasswordHasher()
	lu, findErr := s.db.FindLocalUserByEmail(r.Context(), p.TenantID, p.Email)
	if findErr != nil && !errors.Is(findErr, pgx.ErrNoRows) {
		s.fail(w, r, findErr)
		return
	}
	if findErr == nil && len(lu.PasswordHash) > 0 {
		if req.CurrentPassword == "" || hasher.Compare(string(lu.PasswordHash), req.CurrentPassword) != nil {
			writeError(w, r, http.StatusUnauthorized, "current password is incorrect")
			return
		}
	} else {
		// No local password yet (an SSO user adding one). There is no
		// current password to prove, so the session must prove a fresh
		// second factor instead -- and it must be a person's console
		// session, not a token acting for them.
		if p.SessionID == uuid.Nil {
			writeError(w, r, http.StatusForbidden, "sign in to the console to set a password")
			return
		}
		if !s.requireStepUp(w, r, p, "password.set") {
			return
		}
	}
	hash, err := hasher.Hash(req.NewPassword)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.UpdatePasswordHash(r.Context(), p.TenantID, p.UserID, hash); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "user.password_changed", "user", p.UserID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]bool{"updated": true})
}

func (s *Server) handleAdminCreateOrSetLocalUser(w http.ResponseWriter, r *http.Request) {
	if !s.singleTenant {
		writeError(w, r, http.StatusNotFound, "local accounts are only enabled on private installs")
		return
	}
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Password    string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || len(req.Password) < minLocalPasswordLen {
		writeError(w, r, http.StatusBadRequest, "email and a password of at least 12 characters are required")
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = "analyst"
	}
	hash, err := auth.NewPasswordHasher().Hash(req.Password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	user, err := s.db.UserByEmail(r.Context(), p.TenantID, email)
	if err != nil {
		created, cErr := s.db.CreateUser(r.Context(), store.User{
			TenantID:    p.TenantID,
			Email:       email,
			DisplayName: strings.TrimSpace(req.DisplayName),
			Role:        role,
		})
		if cErr != nil {
			s.fail(w, r, cErr)
			return
		}
		user = created
	}
	if err := s.db.UpdatePasswordHash(r.Context(), p.TenantID, user.ID, hash); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.db.ClearLockout(r.Context(), p.TenantID, user.ID)
	s.auditOn(r, p, "user.local_password_set", "user", user.ID.String(), map[string]any{"email": user.Email})
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"id":    user.ID,
		"email": user.Email,
		"role":  user.Role,
	})
}

func (s *Server) handleAdminUnlockUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid user id")
		return
	}
	if err := s.db.ClearLockout(r.Context(), p.TenantID, id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "user.unlocked", "user", id.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]bool{"unlocked": true})
}
