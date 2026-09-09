package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dlp/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]string{"status": "ok"})
}

// handleReadyz reports whether this instance can serve. Liveness and readiness
// are separate: a database blip should drain traffic, not restart the process.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if err := s.db.AppPool().Ping(r.Context()); err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleGetTenant(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	t, err := s.db.GetTenant(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"id": t.ID, "slug": t.Slug, "name": t.Name, "edition": t.Edition,
	})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	users, err := s.db.ListUsers(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	devices, err := s.db.ListDevices(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	policies, err := s.db.ListPolicies(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"policies": policies})
}

// handleVerifyAudit recomputes the caller's audit chain. Auditors ask for this;
// exposing it as an endpoint means they can run it themselves rather than
// taking our word for it.
func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !p.IsAdmin() && p.Role != "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}

	checked, err := s.db.VerifyAuditChain(r.Context(), p.TenantID)
	if err != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{
			"verified": false, "rows_checked": checked, "detail": err.Error(),
		})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"verified": true, "rows_checked": checked})
}

// fail maps store errors to responses without telling the caller which of the
// two possibilities occurred: under RLS, "belongs to another tenant" and "does
// not exist" are the same answer, and that is the correct thing to report.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	s.log.Error("request failed",
		"err", err, "path", r.URL.Path, "request_id", RequestIDFrom(r.Context()))
	writeError(w, r, http.StatusInternalServerError, "internal error")
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	writeJSON(w, r, status, map[string]any{
		"error":      msg,
		"request_id": RequestIDFrom(r.Context()),
	})
}
