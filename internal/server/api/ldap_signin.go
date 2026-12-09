package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/ldapauth"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// LDAP / Active Directory sign-in (PRD 16, 0530).
//
//	GET    /api/v1/identity/ldap        the workspace's configuration (owner, admin); never the bind password
//	PUT    /api/v1/identity/ldap        set it (owner)
//	DELETE /api/v1/identity/ldap        remove it (owner)
//	POST   /api/v1/identity/ldap/test   bind as the service account with the saved (or posted) settings (owner)
//	POST   /api/v1/auth/ldap/login      {workspace, username, password} -> a session
//
// The sign-in is search-then-bind (internal/server/ldapauth). Around it,
// the same rules as every other sign-in path:
//
//   - per-address and per-username attempt budgets before the directory is
//     asked anything, so the endpoint is not a way to lock directory
//     accounts out by proxy;
//   - the console account's lockout (account_lockouts) is checked before a
//     session is minted and counts every wrong password, whichever name
//     (UPN, sAMAccountName, mail) was typed;
//   - the session is born without a second factor, so the workspace's MFA
//     rule applies on top exactly as it does after a password: the console
//     gate asks for the factor before anything else is reachable;
//   - a new person is created only when the workspace turned provisioning
//     on, at the role their directory groups map to (an Owner/Admin mapping
//     waits for a second person when the workspace asks, ssoProvisionRole),
//     and their department is taken from the directory;
//   - the connection goes through the deployment's reach policy, so a
//     multi-tenant deployment cannot be pointed at its own network.

type ldapConfigBody struct {
	Enabled             bool              `json:"enabled"`
	URL                 string            `json:"url"`
	StartTLS            bool              `json:"start_tls"`
	CAPEM               string            `json:"ca_pem"`
	BindDN              string            `json:"bind_dn"`
	BindPassword        string            `json:"bind_password"`
	BaseDN              string            `json:"base_dn"`
	LoginAttributes     []string          `json:"login_attributes"`
	GroupRoles          map[string]string `json:"group_roles"`
	DefaultRole         string            `json:"default_role"`
	ProvisionUsers      bool              `json:"provision_users"`
	DepartmentAttribute string            `json:"department_attribute"`
}

type ldapConfigView struct {
	store.LDAPSignInConfig
	Configured  bool `json:"configured"`
	HasPassword bool `json:"has_password"`
}

func (s *Server) ldapAuthenticator() *ldapauth.Authenticator {
	return &ldapauth.Authenticator{Dialer: s.siemReach.Dialer(15 * time.Second)}
}

func ldapConfigOf(c store.LDAPSignInConfig, password string) ldapauth.Config {
	return ldapauth.Config{
		URL: c.URL, StartTLS: c.StartTLS, CAPEM: c.CAPEM, BindDN: c.BindDN, BindPassword: password,
		BaseDN: c.BaseDN, LoginAttributes: c.LoginAttributes, DepartmentAttribute: c.DepartmentAttribute,
	}
}

func (s *Server) handleGetLDAPSignIn(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	c, err := s.db.LDAPSignIn(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoLDAPSignIn) {
		writeJSON(w, r, http.StatusOK, ldapConfigView{LDAPSignInConfig: store.LDAPSignInConfig{
			LoginAttributes: []string{"upn", "sam", "mail"}, GroupRoles: map[string]string{},
			DefaultRole: "analyst", DepartmentAttribute: "department",
		}})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, ldapConfigView{LDAPSignInConfig: c, Configured: true, HasPassword: len(c.BindPasswordSealed) > 0})
}

// validateLDAPBody checks the settings and folds them into a row.
func validateLDAPBody(b ldapConfigBody) (store.LDAPSignInConfig, error) {
	c := store.LDAPSignInConfig{
		Enabled: b.Enabled, URL: strings.TrimSpace(b.URL), StartTLS: b.StartTLS, CAPEM: strings.TrimSpace(b.CAPEM),
		BindDN: strings.TrimSpace(b.BindDN), BaseDN: strings.TrimSpace(b.BaseDN),
		LoginAttributes: b.LoginAttributes, DefaultRole: b.DefaultRole, ProvisionUsers: b.ProvisionUsers,
		DepartmentAttribute: strings.TrimSpace(b.DepartmentAttribute), GroupRoles: map[string]string{},
	}
	if len(c.LoginAttributes) == 0 {
		c.LoginAttributes = []string{"upn", "sam", "mail"}
	}
	if c.DefaultRole == "" {
		c.DefaultRole = "analyst"
	}
	if c.DepartmentAttribute == "" {
		c.DepartmentAttribute = "department"
	}
	if c.DefaultRole != "admin" && c.DefaultRole != "analyst" && c.DefaultRole != "auditor" {
		return c, errors.New("the default role must be admin, analyst or auditor")
	}
	if err := ldapConfigOf(c, "x").Validate(); err != nil {
		return c, err
	}
	if len(b.GroupRoles) > 200 {
		return c, errors.New("at most 200 group mappings")
	}
	for g, role := range b.GroupRoles {
		g = strings.TrimSpace(g)
		if g == "" || len(g) > 500 {
			return c, errors.New("a group mapping has no group name, or a very long one")
		}
		if role != "admin" && role != "analyst" && role != "auditor" {
			return c, fmt.Errorf("group %q maps to %q; a directory group maps to admin, analyst or auditor (owners are made on the Members page)", g, role)
		}
		c.GroupRoles[g] = role
	}
	return c, nil
}

func (s *Server) handlePutLDAPSignIn(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "this deployment has no key to seal the service account's password with")
		return
	}
	var body ldapConfigBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	c, err := validateLDAPBody(body)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	c.TenantID = p.TenantID
	if body.BindPassword != "" {
		if len(body.BindPassword) > 1024 {
			writeError(w, r, http.StatusBadRequest, "the bind password is too long")
			return
		}
		sealed, err := s.sealer.Seal(r.Context(), []byte(body.BindPassword))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		c.BindPasswordSealed = sealed
	}
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.PutLDAPSignInTx(ctx, tx, c, p.UserID); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "identity.ldap.set", "tenant", p.TenantID.String(), map[string]any{
			"enabled": c.Enabled, "url": c.URL, "start_tls": c.StartTLS, "bind_dn": c.BindDN,
			"base_dn": c.BaseDN, "login_attributes": c.LoginAttributes, "group_roles": c.GroupRoles,
			"default_role": c.DefaultRole, "provision_users": c.ProvisionUsers,
			"password_changed": body.BindPassword != "",
		})
	})
	if err != nil {
		if strings.HasPrefix(err.Error(), "store: a bind password") {
			writeError(w, r, http.StatusBadRequest, "the service account's password is required the first time")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.handleGetLDAPSignIn(w, r)
}

func (s *Server) handleDeleteLDAPSignIn(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.DeleteLDAPSignInTx(ctx, tx); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "identity.ldap.remove", "tenant", p.TenantID.String(), nil)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "LDAP sign-in is not set up")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTestLDAPSignIn binds as the service account: the saved settings, or
// the posted ones (with the saved password when none is posted).
func (s *Server) handleTestLDAPSignIn(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	saved, err := s.db.LDAPSignIn(r.Context(), p.TenantID)
	if err != nil && !errors.Is(err, store.ErrNoLDAPSignIn) {
		s.fail(w, r, err)
		return
	}
	var body ldapConfigBody
	_ = decodeJSON(w, r, &body)
	c := saved
	if strings.TrimSpace(body.URL) != "" {
		if c, err = validateLDAPBody(body); err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
	}
	password := body.BindPassword
	if password == "" && len(saved.BindPasswordSealed) > 0 && s.sealer != nil {
		pw, err := s.sealer.Open(r.Context(), saved.BindPasswordSealed)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		password = string(pw)
	}
	if c.URL == "" || password == "" {
		writeError(w, r, http.StatusBadRequest, "nothing to test: save the settings, or send them with the service account's password")
		return
	}
	if err := s.ldapAuthenticator().Check(r.Context(), ldapConfigOf(c, password)); err != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": strings.TrimPrefix(err.Error(), "ldapauth: ")})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true})
}

type ldapLoginBody struct {
	Workspace string `json:"workspace"`
	Username  string `json:"username"`
	Password  string `json:"password"`
}

const ldapLoginRefused = "invalid username or password"

func (s *Server) handleLDAPLogin(w http.ResponseWriter, r *http.Request) {
	if !s.checkAttemptBudget(w, r, "ldap-login:"+clientIP(r), 5*time.Minute, 30) {
		return
	}
	var body ldapLoginBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	username, ok := ldapauth.CleanUsername(body.Username)
	if !ok || body.Password == "" {
		writeError(w, r, http.StatusBadRequest, "username and password are required")
		return
	}
	slug := s.signInSlug(r.Context(), body.Workspace)
	if slug == "" {
		writeError(w, r, http.StatusBadRequest, "which organisation? enter its name")
		return
	}
	// One budget per typed name too, so spreading guesses over addresses
	// does not get past the address budget against one account.
	if !s.checkAttemptBudget(w, r, "ldap-user:"+slug+":"+strings.ToLower(username), 15*time.Minute, 20) {
		return
	}
	tenantID, err := s.db.TenantIDBySlug(r.Context(), slug)
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, ldapLoginRefused)
		return
	}
	cfg, err := s.db.LDAPSignIn(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoLDAPSignIn) || err == nil && !cfg.Enabled {
		writeError(w, r, http.StatusNotFound, "directory (LDAP) sign-in is not turned on for this organisation")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "directory sign-in is not available on this deployment")
		return
	}
	pw, err := s.sealer.Open(r.Context(), cfg.BindPasswordSealed)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rec := signInRecord{TenantID: tenantID, Email: username, Method: store.AuthMethodLDAP, Result: store.SignInFailure}

	// A typed address names a console account before the directory is
	// asked: a locked one is refused without spending a directory bind.
	if strings.Contains(username, "@") {
		if u, err := s.db.UserByEmail(r.Context(), tenantID, username); err == nil {
			if locked, _, err := s.db.IsLockedOut(r.Context(), tenantID, u.ID); err == nil && locked {
				rec.UserID, rec.Email, rec.Result, rec.Reason = &u.ID, u.Email, store.SignInLocked, "account locked after repeated failures"
				s.recordSignIn(r, rec)
				writeError(w, r, http.StatusTooManyRequests, "account temporarily locked; try again later or ask an administrator to unlock it")
				return
			}
		}
	}

	id, err := s.ldapAuthenticator().Authenticate(r.Context(), ldapConfigOf(cfg, string(pw)), username, body.Password)
	switch {
	case errors.Is(err, ldapauth.ErrInvalidCredentials):
		_ = s.db.NoteLDAPResult(r.Context(), tenantID, time.Now(), "")
		rec.Reason = "wrong username or password"
		if id.Email != "" {
			rec.Email = id.Email
			if u, uErr := s.db.UserByEmail(r.Context(), tenantID, id.Email); uErr == nil {
				rec.UserID = &u.ID
				if lock, lErr := s.db.RecordFailedLogin(r.Context(), tenantID, u.ID); lErr == nil && lock.LockedUntil.After(time.Now()) {
					rec.Result, rec.Reason = store.SignInLocked, "wrong password; the account is now locked"
				}
			}
		}
		s.recordSignIn(r, rec)
		writeError(w, r, http.StatusUnauthorized, ldapLoginRefused)
		return
	case errors.Is(err, ldapauth.ErrNoEmail):
		rec.Reason = "the directory has no email address for this account"
		s.recordSignIn(r, rec)
		writeError(w, r, http.StatusForbidden, "your directory account has no email address, so it cannot be matched to a console account; ask your administrator")
		return
	case err != nil:
		s.log.Warn("ldap sign-in: directory unavailable", "tenant", tenantID, "err", err)
		_ = s.db.NoteLDAPResult(r.Context(), tenantID, time.Now(), strings.TrimPrefix(err.Error(), "ldapauth: "))
		rec.Reason = "directory unavailable"
		s.recordSignIn(r, rec)
		writeError(w, r, http.StatusServiceUnavailable, "the directory could not be reached; try again, or sign in another way")
		return
	}
	_ = s.db.NoteLDAPResult(r.Context(), tenantID, time.Now(), "")

	wanted := ldapauth.GroupRole(id.Groups, cfg.GroupRoles)
	if wanted == "" {
		wanted = cfg.DefaultRole
	}
	user, err := s.db.UserByEmail(r.Context(), tenantID, id.Email)
	switch {
	case err == nil && user.Disabled:
		rec.UserID, rec.Email, rec.Result, rec.Reason = &user.ID, user.Email, store.SignInRefused, "account disabled"
		s.recordSignIn(r, rec)
		writeError(w, r, http.StatusForbidden, "You do not have access to this console. Ask an administrator to add your account.")
		return
	case err == nil:
		if locked, _, lErr := s.db.IsLockedOut(r.Context(), tenantID, user.ID); lErr == nil && locked {
			rec.UserID, rec.Email, rec.Result, rec.Reason = &user.ID, user.Email, store.SignInLocked, "account locked after repeated failures"
			s.recordSignIn(r, rec)
			writeError(w, r, http.StatusTooManyRequests, "account temporarily locked; try again later or ask an administrator to unlock it")
			return
		}
		s.refileHeldElevation(r.Context(), user, wanted, "ldap", "", "the workspace's LDAP group mapping, at a later sign-in", nil)
	case !errors.Is(err, pgx.ErrNoRows):
		s.fail(w, r, err)
		return
	case !cfg.ProvisionUsers:
		rec.Email, rec.Result, rec.Reason = id.Email, store.SignInRefused, "no console account"
		s.recordSignIn(r, rec)
		writeError(w, r, http.StatusForbidden, "You do not have access to this console. Ask an administrator to add your account.")
		return
	default:
		role, err := s.ssoProvisionRole(r.Context(), tenantID, wanted)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		user, err = s.db.CreateUser(r.Context(), store.User{
			TenantID: tenantID, Email: id.Email, DisplayName: firstNonEmptyString(id.Name, id.Email), Role: role,
		})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.auditAsPlatform(r, tenantID, "user.provision", map[string]any{
			"email": user.Email, "role": role, "wanted_role": wanted, "via": "ldap",
		})
		s.afterSSOProvision(r.Context(), user, wanted, "ldap", "the workspace's LDAP group mapping")
	}
	if err := s.db.ClearLockout(r.Context(), tenantID, user.ID); err != nil {
		s.log.Warn("ldap sign-in: could not clear the lockout counter", "err", err)
	}
	if id.Department != "" {
		if err := s.db.SetUserDepartmentByName(r.Context(), tenantID, user.ID, id.Department); err != nil {
			s.log.Warn("ldap sign-in: could not set the department", "err", err)
		}
	}

	session, ok := s.issueSession(w, r, user, store.SessionOptions{AuthMethod: store.AuthMethodLDAP}, false)
	if !ok {
		return
	}
	s.auditOn(r, tenancy.Principal{TenantID: tenantID, UserID: user.ID, Email: user.Email, Role: user.Role},
		"auth.ldap_login", "user", user.ID.String(), map[string]any{
			"email": user.Email, "matched_groups": matchedGroups(id.Groups, cfg.GroupRoles),
		})
	s.writeSignedIn(w, r, user, session, http.StatusCreated)
}

// matchedGroups is the mapped groups the person is in, for the audit row:
// why they got the role, without the whole directory membership.
func matchedGroups(groups []string, mapping map[string]string) []string {
	out := []string{}
	for g := range mapping {
		if slices.Contains(groups, strings.ToLower(strings.TrimSpace(g))) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}
