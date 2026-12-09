package api

import (
	"net/http"
)

// Routes for the platform gaps closed together (PRD 15, 16, 20): LDAP
// sign-in, the sign-in history, just-in-time access, tenant structure,
// quotas and branding, OAuth clients, event streaming and integration
// health. Each handler's file says what its rules are.
func (s *Server) platformGapRoutes() {
	// Identity (PRD 16).
	s.mux.Handle("GET /api/v1/identity/ldap", s.authenticated(s.handleGetLDAPSignIn))
	s.mux.Handle("PUT /api/v1/identity/ldap", s.authenticated(s.handlePutLDAPSignIn))
	s.mux.Handle("DELETE /api/v1/identity/ldap", s.authenticated(s.handleDeleteLDAPSignIn))
	s.mux.Handle("POST /api/v1/identity/ldap/test", s.authenticated(s.handleTestLDAPSignIn))
	s.mux.HandleFunc("POST /api/v1/auth/ldap/login", s.handleLDAPLogin)
	s.mux.Handle("GET /api/v1/signins", s.authenticated(s.handleListSignIns))
	s.mux.Handle("GET /api/v1/me/signins", s.authenticated(s.handleListMySignIns))
	s.mux.Handle("POST /api/v1/jit/requests", s.authenticated(s.handleRequestJIT))
	s.mux.Handle("GET /api/v1/jit", s.authenticated(s.handleListJIT))
	s.mux.Handle("POST /api/v1/jit/grants/{id}/revoke", s.authenticated(s.handleRevokeJIT))

	// Tenant structure, quotas and branding (PRD 15).
	s.mux.Handle("GET /api/v1/org-units", s.authenticated(s.handleListOrgUnits))
	s.mux.Handle("POST /api/v1/org-units", s.authenticated(s.handleCreateOrgUnit))
	s.mux.Handle("POST /api/v1/org-units/assign-devices", s.authenticated(s.handleAssignDevicesOrg))
	s.mux.Handle("PUT /api/v1/org-units/{id}", s.authenticated(s.handleUpdateOrgUnit))
	s.mux.Handle("DELETE /api/v1/org-units/{id}", s.authenticated(s.handleDeleteOrgUnit))
	s.mux.Handle("PUT /api/v1/users/{id}/org", s.authenticated(s.handleAssignUserOrg))
	s.mux.Handle("GET /api/v1/quotas", s.authenticated(s.handleGetQuotas))
	s.mux.Handle("PUT /api/v1/quotas", s.authenticated(s.handlePutQuotas))
	s.mux.HandleFunc("PUT /api/v1/platform/tenants/{slug}/quotas", s.handlePlatformPutQuotas)
	s.mux.Handle("GET /api/v1/branding", s.authenticated(s.handleGetBranding))
	s.mux.Handle("PUT /api/v1/branding", s.authenticated(s.handlePutBranding))
	s.mux.Handle("GET /api/v1/branding/logo", s.authenticated(s.handleBrandingLogo))
	s.mux.Handle("PUT /api/v1/branding/logo", s.authenticated(s.handlePutBrandingLogo))
	s.mux.Handle("DELETE /api/v1/branding/logo", s.authenticated(s.handleDeleteBrandingLogo))

	// Platform integrations (PRD 20).
	s.mux.Handle("GET /api/v1/oauth/clients", s.authenticated(s.handleListOAuthClients))
	s.mux.Handle("POST /api/v1/oauth/clients", s.authenticated(s.handleCreateOAuthClient))
	s.mux.Handle("POST /api/v1/oauth/clients/{id}/rotate", s.authenticated(s.handleRotateOAuthClient))
	s.mux.Handle("POST /api/v1/oauth/clients/{id}/revoke", s.authenticated(s.handleRevokeOAuthClient))
	s.mux.HandleFunc("POST /api/v1/oauth/token", s.handleOAuthToken)
	s.mux.Handle("GET /api/v1/stream/consumers", s.authenticated(s.handleListStreamConsumers))
	s.mux.Handle("POST /api/v1/stream/consumers", s.authenticated(s.handleCreateStreamConsumer))
	s.mux.Handle("PUT /api/v1/stream/consumers/{id}/enabled", s.authenticated(s.handleSetStreamConsumerEnabled))
	s.mux.Handle("DELETE /api/v1/stream/consumers/{id}", s.authenticated(s.handleDeleteStreamConsumer))
	s.mux.Handle("GET /api/v1/stream/consumers/{id}/sse", s.authenticated(s.handleStreamSSE))
	s.mux.Handle("GET /api/v1/stream/consumers/{id}/events", s.authenticated(s.handleStreamEvents))
	s.mux.Handle("POST /api/v1/stream/consumers/{id}/ack", s.authenticated(s.handleStreamAck))
	s.mux.Handle("GET /api/v1/integrations/health", s.authenticated(s.handleIntegrationHealth))
}

// handleIntegrationHealth lists every integration the workspace has
// connected with its last success and last failure (store.ListIntegrationHealth).
// Owners, admins and auditors: the rows name endpoints and error text.
func (s *Server) handleIntegrationHealth(w http.ResponseWriter, r *http.Request) {
	p, ok := streamReader(w, r)
	if !ok {
		return
	}
	rows, err := s.db.ListIntegrationHealth(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	counts := map[string]int{"ok": 0, "failing": 0, "idle": 0, "disabled": 0}
	for _, h := range rows {
		counts[h.State]++
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"integrations": rows, "counts": counts})
}
