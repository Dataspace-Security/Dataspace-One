package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	samlsp "github.com/dataspace-security/dssone/internal/server/saml"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// SAML 2.0 sign-in, per workspace, beside OIDC (internal/server/saml).
//
//	GET    /api/v1/auth/saml/start?tenant=&redirect_to=   redirect to the IdP
//	POST   /api/v1/auth/saml/{slug}/acs                   the IdP posts back here
//	GET    /api/v1/auth/saml/{slug}/metadata              this SP's metadata
//	GET    /api/v1/auth/saml/config                       owner/admin
//	PUT    /api/v1/auth/saml/config                       owner, SSO plan
//	DELETE /api/v1/auth/saml/config                       owner
//
// Who may come in follows the workspace's OIDC rules: the allowed domains,
// whether an unknown person is created on first sign-in, and the role they
// get -- here also from their IdP groups, through the mapping the workspace
// set.

// samlRequestCookie carries the AuthnRequest id from start to the ACS. The
// IdP posts back cross-site, so on https it is SameSite=None (Lax would not
// be sent with that POST); it is httpOnly, scoped to the SAML paths, and
// only names a ceremony the database will honour once.
const samlRequestCookie = "dlp_saml"

func (s *Server) setSAMLCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	c := &http.Cookie{
		Name: samlRequestCookie, Value: value, Path: samlsp.PathPrefix, MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r),
	}
	if c.Secure {
		c.SameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, c)
}

func (s *Server) handleSAMLStart(w http.ResponseWriter, r *http.Request) {
	if !s.checkOIDCRateLimit(w, r, "saml-start:", oidcStartRateLimitWindow, oidcStartRateLimitMax) {
		return
	}
	if !s.samlSP.Ready() {
		s.failSignIn(w, r, "SAML sign-in is not available on this deployment.")
		return
	}
	slug := s.signInSlug(r.Context(), r.URL.Query().Get("tenant"))
	if slug == "" {
		s.failSignIn(w, r, "Enter your organisation to continue.")
		return
	}
	res, err := s.samlSP.Start(r.Context(), slug, r.URL.Query().Get("redirect_to"))
	if err != nil {
		if errors.Is(err, samlsp.ErrNotConfigured) {
			s.failSignIn(w, r, "SAML single sign-on is not set up for that organisation.")
			return
		}
		s.log.Error("could not start SAML sign-in", "err", err, "tenant", slug)
		s.failSignIn(w, r, "SAML sign-in could not be started. Try again, or contact your administrator.")
		return
	}
	s.setSAMLCookie(w, r, res.RequestID, int(samlsp.RequestLifetime.Seconds()))
	http.Redirect(w, r, res.RedirectURL, http.StatusFound)
}

// maxSAMLResponseBytes bounds the ACS form. A signed, encrypted assertion
// with a long group list is tens of kilobytes.
const maxSAMLResponseBytes = 512 << 10

func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	if !s.checkOIDCRateLimit(w, r, "saml-acs:", oidcCallbackRateLimitWindow, oidcCallbackRateLimitMax) {
		return
	}
	requestID := ""
	if c, err := r.Cookie(samlRequestCookie); err == nil {
		requestID = c.Value
	}
	// Whatever happens, the request id is spent. Cleared before anything is
	// written: a Set-Cookie added after the redirect would never be sent.
	s.setSAMLCookie(w, r, "", -1)

	if !s.samlSP.Ready() {
		s.failSignIn(w, r, "SAML sign-in is not available on this deployment.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLResponseBytes)
	if err := r.ParseForm(); err != nil {
		s.failSignIn(w, r, "Sign-in could not be completed.")
		return
	}
	slug := r.PathValue("slug")
	identity, err := s.samlSP.Complete(r.Context(), slug, requestID, r.PostForm.Get("SAMLResponse"))
	if err != nil {
		s.log.Warn("SAML sign-in failed", "err", err, "tenant", slug, "request_id", RequestIDFrom(r.Context()))
		s.failSignIn(w, r, "Sign-in could not be completed.")
		return
	}

	cfg, err := s.db.SAMLConfigByTenant(r.Context(), identity.TenantID)
	if err != nil {
		s.failSignIn(w, r, "Sign-in could not be completed.")
		return
	}
	user, err := s.db.UserByEmail(r.Context(), identity.TenantID, identity.Email)
	switch {
	case err == nil && user.Disabled:
		s.failSignIn(w, r, "You do not have access to this console. Ask an administrator to add your account.")
		return
	case err == nil:
	case !cfg.ProvisionUsers:
		s.log.Warn("no console account for a verified SAML identity", "email", identity.Email, "tenant", identity.TenantID)
		s.failSignIn(w, r, "You do not have access to this console. Ask an administrator to add your account.")
		return
	default:
		// Created on first sign-in, as OIDC does when the workspace turned
		// provisioning on; the role from the person's IdP groups through the
		// mapping, else the default.
		role := samlsp.GroupRole(identity.Groups, cfg.GroupRoles)
		if role == "" {
			role = cfg.DefaultRole
		}
		user, err = s.db.CreateUser(r.Context(), store.User{
			TenantID: identity.TenantID, Email: identity.Email,
			DisplayName: firstNonEmptyString(identity.Name, identity.Email), Role: role,
		})
		if err != nil {
			s.log.Error("could not provision a SAML user", "err", err, "tenant", identity.TenantID)
			s.failSignIn(w, r, "Sign-in could not be completed.")
			return
		}
		s.auditAsPlatform(r, identity.TenantID, "user.provision", map[string]any{
			"email": user.Email, "role": role, "via": "saml", "groups": identity.Groups,
		})
	}

	if _, ok := s.issueSession(w, r, user, store.SessionOptions{
		AuthMethod: store.AuthMethodSAML,
		MFAMethod:  s.idpMFAMethod(r, user.TenantID, identity.MFA),
	}, true); !ok {
		return
	}
	s.log.Info("signed in via saml", "email", user.Email, "tenant", user.TenantID, "role", user.Role,
		"idp_mfa", identity.MFA)
	http.Redirect(w, r, identity.RedirectTo, http.StatusFound)
}

func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	body, err := s.samlSP.Metadata(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "SAML is not configured for that organisation")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

// --- Configuration -------------------------------------------------------------

type samlConfigRequest struct {
	MetadataXML     string            `json:"metadata_xml"`
	MetadataURL     string            `json:"metadata_url"`
	Enabled         *bool             `json:"enabled"`
	EmailAttribute  string            `json:"email_attribute"`
	GroupsAttribute string            `json:"groups_attribute"`
	GroupRoles      map[string]string `json:"group_roles"`
	AllowedDomains  []string          `json:"allowed_domains"`
	ProvisionUsers  bool              `json:"provision_users"`
	DefaultRole     string            `json:"default_role"`
}

type samlConfigResponse struct {
	Configured       bool              `json:"configured"`
	Enabled          bool              `json:"enabled"`
	IdPEntityID      string            `json:"idp_entity_id,omitempty"`
	IdPSSOURL        string            `json:"idp_sso_url,omitempty"`
	MetadataURL      string            `json:"metadata_url,omitempty"`
	IdPCertExpiresAt *time.Time        `json:"idp_cert_expires_at,omitempty"`
	EmailAttribute   string            `json:"email_attribute"`
	GroupsAttribute  string            `json:"groups_attribute"`
	GroupRoles       map[string]string `json:"group_roles"`
	AllowedDomains   []string          `json:"allowed_domains"`
	ProvisionUsers   bool              `json:"provision_users"`
	DefaultRole      string            `json:"default_role"`
	SPEntityID       string            `json:"sp_entity_id"`
	SPACSURL         string            `json:"sp_acs_url"`
	SPMetadataURL    string            `json:"sp_metadata_url"`
	// Available is false on a deployment without a key encryption key or a
	// public address, where SAML cannot be set up at all.
	Available bool `json:"available"`
	// RecoveryCode is the owner recovery code a save mints, as the OIDC save
	// does; present only in the response to that save, shown once.
	RecoveryCode string `json:"recovery_code,omitempty"`
}

func (s *Server) samlConfigView(slug string, cfg *store.SAMLConfig) samlConfigResponse {
	out := samlConfigResponse{
		GroupRoles: map[string]string{}, AllowedDomains: []string{}, DefaultRole: "analyst",
		Available: s.samlSP.Ready(),
	}
	if s.samlSP.Ready() {
		out.SPEntityID, out.SPMetadataURL = s.samlSP.EntityID(slug), s.samlSP.EntityID(slug)
		out.SPACSURL = s.samlSP.ACSURL(slug)
	}
	if cfg == nil {
		return out
	}
	sum := samlsp.Summarise(cfg.IdPMetadata)
	out.Configured, out.Enabled = true, cfg.Enabled
	out.IdPEntityID, out.IdPSSOURL, out.IdPCertExpiresAt = sum.EntityID, sum.SSOURL, sum.CertExpiresAt
	out.MetadataURL = cfg.MetadataURL
	out.EmailAttribute, out.GroupsAttribute = cfg.EmailAttribute, cfg.GroupsAttribute
	if cfg.GroupRoles != nil {
		out.GroupRoles = cfg.GroupRoles
	}
	if cfg.AllowedDomains != nil {
		out.AllowedDomains = cfg.AllowedDomains
	}
	out.ProvisionUsers, out.DefaultRole = cfg.ProvisionUsers, cfg.DefaultRole
	return out
}

func (s *Server) handleGetSAMLConfig(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	slug, err := s.workspaceSlug(r, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cfg, err := s.db.SAMLConfigByTenant(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoSAMLConfig) {
		writeJSON(w, r, http.StatusOK, s.samlConfigView(slug, nil))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, s.samlConfigView(slug, &cfg))
}

// validateSAMLRoles applies the OIDC default-role rule to the default and
// to every group mapping: a built-in role, and owner only from an owner.
func validateSAMLRoles(callerRole string, req samlConfigRequest) error {
	if err := validateOIDCConfigSettings(callerRole, oidcConfigRequest{DefaultRole: req.DefaultRole}); err != nil {
		return err
	}
	for group, role := range req.GroupRoles {
		if strings.TrimSpace(group) == "" {
			return fmt.Errorf("a group mapping has no group name")
		}
		if !rbac.IsBuiltIn(role) {
			return fmt.Errorf("group %q maps to %q, which is not a built-in role", group, role)
		}
		if role == "owner" && callerRole != "owner" {
			return fmt.Errorf("only the workspace owner can map a group to owner")
		}
	}
	return nil
}

func (s *Server) handlePutSAMLConfig(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !s.requireFeature(w, r, p, billing.FeatureSSO) {
		return
	}
	// Owner-only, as the OIDC save: the same IdP-swap escalation. An admin
	// who points SAML at an IdP they control and asserts the owner's email
	// mints an owner session. The break-glass session is the owner's, so it
	// stays through the gate and its step-up exemption.
	if p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only the workspace owner can do this")
		return
	}
	if !s.samlSP.Ready() {
		writeError(w, r, http.StatusServiceUnavailable,
			"SAML needs a key encryption key and the console's public address (-base-url)")
		return
	}
	var req samlConfigRequest
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := validateSAMLRoles(p.Role, req); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	// Saving the sign-in configuration rotates the break-glass code and
	// closes any email-code fallback, and the response can hand the owner a
	// freshly-minted one back -- an act an administrator must not be able to
	// do unattended, so it owes the step-up like the other sign-in settings
	// saves (identity.go).
	if !s.signingSaveStepUp(w, r, p, "saml.configure") {
		return
	}
	slug, err := s.workspaceSlug(r, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	existing, err := s.db.SAMLConfigByTenant(r.Context(), p.TenantID)
	hasExisting := err == nil
	if err != nil && !errors.Is(err, store.ErrNoSAMLConfig) {
		s.fail(w, r, err)
		return
	}

	metadata, metadataURL := strings.TrimSpace(req.MetadataXML), strings.TrimSpace(req.MetadataURL)
	switch {
	case metadata != "":
	case metadataURL != "":
		client := &http.Client{
			Transport: &http.Transport{DialContext: s.siemReach.DialContext(10 * time.Second)},
			Timeout:   20 * time.Second,
		}
		body, err := samlsp.FetchMetadata(r.Context(), client, metadataURL)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		metadata = string(body)
	case hasExisting:
		metadata, metadataURL = existing.IdPMetadata, existing.MetadataURL
	default:
		writeError(w, r, http.StatusBadRequest, "paste the identity provider's metadata XML or give its https metadata URL")
		return
	}
	ed, err := samlsp.ParseIdPMetadata([]byte(metadata))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	cfg := store.SAMLConfig{
		TenantID: p.TenantID, Enabled: req.Enabled == nil || *req.Enabled,
		IdPMetadata: metadata, MetadataURL: metadataURL, IdPEntityID: ed.EntityID,
		EmailAttribute: strings.TrimSpace(req.EmailAttribute), GroupsAttribute: strings.TrimSpace(req.GroupsAttribute),
		GroupRoles: req.GroupRoles, AllowedDomains: req.AllowedDomains,
		ProvisionUsers: req.ProvisionUsers, DefaultRole: req.DefaultRole,
	}
	if hasExisting {
		cfg.SPKey, cfg.SPCert = existing.SPKey, existing.SPCert
	} else {
		cfg.SPKey, cfg.SPCert, err = s.samlSP.NewSPKeyPair(r.Context(), slug)
		if err != nil {
			s.fail(w, r, err)
			return
		}
	}
	// Before 0116 the code lived with OIDC, so a SAML-only workspace had
	// none. Every save mints a fresh owner recovery code. The save is
	// owner-only, so the saver is the owner who proved the step-up above
	// (or the break-glass session), and the code is handed back to them:
	// it is the owner's break-glass credential, the one way in that skips
	// the IP allow-list.
	//
	// Minted first, then the configuration, the code and the fallback close
	// (a save is what ends a break-glass email fallback) commit in one
	// transaction, as the OIDC save does.
	recovery, err := mintRecoveryCode()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.PutSAMLConfigWithRecoveryCode(r.Context(), cfg, p.UserID, hashRecoveryCode(recovery)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "saml.configure", "tenant", p.TenantID.String(), map[string]any{
		"idp_entity_id": ed.EntityID, "enabled": cfg.Enabled, "provision_users": cfg.ProvisionUsers,
		"default_role": cfg.DefaultRole, "group_roles": cfg.GroupRoles, "recovery_code_rotated": true,
	})
	saved, err := s.db.SAMLConfigByTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.samlConfigView(slug, &saved)
	view.RecoveryCode = recovery
	writeJSON(w, r, http.StatusOK, view)
}

func (s *Server) handleDeleteSAMLConfig(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	// Owner-only, as saving is: an admin who cannot set the workspace's IdP
	// must not be able to take it away from everyone, the owner included.
	if p.Role != "owner" {
		s.auditOn(r, p, "authz.denied", "saml.remove", p.TenantID.String(), nil)
		writeError(w, r, http.StatusForbidden, "only the workspace owner can do this")
		return
	}
	// Removing the sign-in configuration is the weakening direction of the
	// same act: it takes the IdP away and, with it, the break-glass code the
	// last save stored. It owes the step-up, as saving does.
	if !s.signingSaveStepUp(w, r, p, "saml.remove") {
		return
	}
	removed, err := s.db.DeleteSAMLConfig(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if removed {
		s.auditOn(r, p, "saml.remove", "tenant", p.TenantID.String(), nil)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"removed": removed})
}
