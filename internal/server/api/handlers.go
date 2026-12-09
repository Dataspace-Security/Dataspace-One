package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

// handleGetTenant and handleListUsers moved to users.go, alongside the
// userRow DTO both that file and dsar.go now share.

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// The tenant structure as filter dimensions (0533).
	org, ok := orgFilter(w, r)
	if !ok {
		return
	}
	devices, err := s.db.ListDevices(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"devices": filterDevicesByOrg(devices, org)})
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
	p, ok := s.requireAuditor(w, r)
	if !ok {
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
	// Text the database cannot store -- a NUL byte, which PostgreSQL refuses in
	// any text value -- is the caller's input, not a server fault. It used to
	// come back as a 500 "internal error" from every endpoint that searches or
	// stores free text.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "22021" || pgErr.Code == "22P05") {
		writeError(w, r, http.StatusBadRequest, "the text contains a character that cannot be stored")
		return
	}
	s.log.Error("request failed",
		"err", err, "path", r.URL.Path, "request_id", RequestIDFrom(r.Context()))
	writeError(w, r, http.StatusInternalServerError, "internal error")
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	// The answers are per-person and per-tenant: nothing between here and the
	// person may keep a copy, and a browser must not guess it is something
	// else. Left to a handler that already chose a policy.
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-store")
	}
	h.Set("X-Content-Type-Options", "nosniff")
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
