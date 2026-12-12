package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PRD 45: MSSP and MSP partners.
//
// Partner side (a session in the partner's own workspace):
//
//	GET    /api/v1/partner                          this person's partner role
//	GET    /api/v1/partner/customers                customers they reach, each one's numbers
//	POST   /api/v1/partner/customers                provision a customer (partner admin)
//	POST   /api/v1/partner/links                    redeem a customer's link code (partner admin)
//	POST   /api/v1/partner/customers/{id}/enter     act in a customer (MFA on this session)
//	GET    /api/v1/partner/staff                    staff and their reach (workspace admin)
//	PUT    /api/v1/partner/staff/{user}             set a staff member's role and reach
//	DELETE /api/v1/partner/staff/{user}             take it away
//
// Customer side (the customer's own owners and admins, never a partner user):
//
//	GET    /api/v1/partner-access                   partners linked, revoked ones too
//	POST   /api/v1/partner-access/codes             a one-time link code for a partner
//	PUT    /api/v1/partner-access/{partner}         change the most a partner may do
//	DELETE /api/v1/partner-access/{partner}         revoke a partner, at once
//
// Platform: POST /api/v1/platform/tenants/{slug}/partner marks a workspace a
// partner ({"partner": true|false}).

// partnerStaffOr403 is the principal in a partner workspace with their staff
// role; a workspace that is not a partner, or a person without a role, is
// refused.
func (s *Server) partnerStaffOr403(w http.ResponseWriter, r *http.Request) (tenancy.Principal, string, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return p, "", false
	}
	if ok, err := s.db.IsPartner(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return p, "", false
	} else if !ok {
		writeError(w, r, http.StatusForbidden, "this workspace is not a partner")
		return p, "", false
	}
	role, err := s.db.PartnerStaffRole(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return p, "", false
	}
	if role == "" {
		writeError(w, r, http.StatusForbidden, "you have no partner role in this workspace")
		return p, "", false
	}
	return p, role, true
}

func (s *Server) handlePartnerSelf(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	isPartner, err := s.db.IsPartner(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	role := ""
	if isPartner {
		if role, err = s.db.PartnerStaffRole(r.Context(), p.TenantID, p.UserID); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"partner": isPartner, "role": role})
}

func (s *Server) handlePartnerCustomers(w http.ResponseWriter, r *http.Request) {
	p, role, ok := s.partnerStaffOr403(w, r)
	if !ok {
		return
	}
	var scope *uuid.UUID
	if role != store.PartnerAdmin {
		scope = &p.UserID
	}
	links, err := s.db.PartnerCustomers(r.Context(), p.TenantID, scope)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now()
	out := make([]map[string]any, 0, len(links))
	for _, l := range links {
		row := map[string]any{"id": l.CustomerID, "name": l.CustomerName, "slug": l.CustomerSlug, "organization": l.Organization,
			"max_role": l.MaxRole, "linked_at": l.LinkedAt, "how": l.How,
			"acts_as": store.PartnerCustomerRole(role, l.MaxRole)}
		// Each customer's numbers come from inside that customer's tenant.
		if ru, err := s.db.PartnerCustomerRollup(r.Context(), l.CustomerID, now); err == nil {
			row["devices"] = ru.Devices
			row["reporting"] = ru.Reporting
			row["open_incidents"] = ru.OpenIncidents
			row["overdue_incidents"] = ru.OverdueIncidents
			row["patch_compliance_percent"] = ru.PatchCompliancePercent
			row["patch_endpoints"] = ru.PatchEndpoints
		} else {
			s.log.Warn("partner rollup: a customer could not be read", "customer", l.CustomerID, "err", err)
			row["unavailable"] = true
		}
		out = append(out, row)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"customers": out})
}

func (s *Server) handlePartnerProvision(w http.ResponseWriter, r *http.Request) {
	p, role, ok := s.partnerStaffOr403(w, r)
	if !ok {
		return
	}
	if role != store.PartnerAdmin {
		writeError(w, r, http.StatusForbidden, "only a partner admin provisions customers")
		return
	}
	var in struct{ Slug, Name string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Slug, in.Name = strings.TrimSpace(strings.ToLower(in.Slug)), strings.TrimSpace(in.Name)
	if in.Slug == "" || in.Name == "" || len(in.Slug) > 63 || len(in.Name) > 200 {
		writeError(w, r, http.StatusBadRequest, "slug and name are required")
		return
	}
	t, err := s.db.ProvisionCustomer(r.Context(), p.TenantID, in.Slug, in.Name, p.Email, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrSlugTaken):
		writeError(w, r, http.StatusConflict, "a workspace with that slug already exists")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.customer.provision", "tenant", t.ID.String(), map[string]any{"slug": t.Slug, "name": t.Name})
	s.auditAsPartner(r, t.ID, p, "partner.linked", map[string]any{"how": "provisioned", "max_role": "admin"})
	writeJSON(w, r, http.StatusCreated, map[string]any{"id": t.ID, "slug": t.Slug, "name": t.Name})
}

func (s *Server) handlePartnerRedeem(w http.ResponseWriter, r *http.Request) {
	p, role, ok := s.partnerStaffOr403(w, r)
	if !ok {
		return
	}
	if role != store.PartnerAdmin {
		writeError(w, r, http.StatusForbidden, "only a partner admin links customers")
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	link, err := s.db.RedeemPartnerLinkCode(r.Context(), p.TenantID, in.Code, p.Email, time.Now().UTC())
	if errors.Is(err, store.ErrLinkCodeInvalid) {
		writeError(w, r, http.StatusBadRequest, "the code is not valid, was used, or has expired")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.customer.link", "tenant", link.CustomerID.String(), map[string]any{"customer": link.CustomerSlug, "max_role": link.MaxRole})
	s.auditAsPartner(r, link.CustomerID, p, "partner.linked", map[string]any{"how": "code", "max_role": link.MaxRole})
	writeJSON(w, r, http.StatusOK, link)
}

// handlePartnerEnter opens a customer's console as this staff member's
// partner user there. The session in the partner workspace must have proven
// a second factor: partner access reaches many customers at once.
func (s *Server) handlePartnerEnter(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.partnerStaffOr403(w, r)
	if !ok {
		return
	}
	if p.ServiceAccountTokenID != uuid.Nil || p.SessionID == uuid.Nil {
		writeError(w, r, http.StatusForbidden, "entering a customer needs a signed-in person, not an API key")
		return
	}
	if p.MFAAt == nil {
		writeError(w, r, http.StatusForbidden, "entering a customer needs a second factor on this session; sign in with MFA first")
		return
	}
	customerID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed customer id")
		return
	}
	entry, err := s.db.EnterCustomer(r.Context(), p.TenantID, p.UserID, customerID)
	switch {
	case errors.Is(err, store.ErrNoPartnerLink), errors.Is(err, store.ErrPartnerScope), errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusForbidden, "you do not reach that customer")
		return
	case errors.Is(err, store.ErrPartnerEmailClash):
		writeError(w, r, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	if msg, refused := s.signInRefused(r.Context(), customerID, entry.Role); refused {
		writeError(w, r, http.StatusForbidden, msg)
		return
	}
	now := time.Now()
	session, token, err := s.db.CreateSessionWith(r.Context(), customerID, entry.User.ID, r.UserAgent(), clientIP(r), now,
		store.SessionOptions{AuthMethod: p.AuthMethod, MFAMethod: p.MFAMethod})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.enter", "tenant", customerID.String(), map[string]any{"customer": entry.Customer.Slug, "role": entry.Role})
	arrived := tenancy.Principal{UserID: entry.User.ID, TenantID: customerID, Email: entry.User.Email,
		Role: entry.Role, SessionID: session.ID}
	s.auditOn(r, arrived, "partner.entered", "user", entry.User.ID.String(), map[string]any{
		"staff_email": p.Email, "partner_tenant": p.TenantID.String(), "role": entry.Role,
	})
	if err := s.db.RevokeSession(r.Context(), p.TenantID, p.SessionID, now); err != nil {
		s.log.Warn("could not end the partner session being left", "err", err)
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: token, Path: "/", Expires: session.ExpiresAt, // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsHTTPS(r)})
	writeJSON(w, r, http.StatusOK, sessionResponse{
		UserID: entry.User.ID.String(), TenantID: customerID.String(), Email: entry.User.Email,
		Role: entry.Role, ExpiresAt: session.ExpiresAt,
	})
}

func (s *Server) handlePartnerStaffList(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if isP, err := s.db.IsPartner(r.Context(), p.TenantID); err != nil || !isP {
		writeError(w, r, http.StatusForbidden, "this workspace is not a partner")
		return
	}
	staff, err := s.db.ListPartnerStaff(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if staff == nil {
		staff = []store.PartnerStaff{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"staff": staff})
}

func (s *Server) handlePartnerStaffPut(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed user id")
		return
	}
	var in struct {
		Role         string      `json:"role"`
		AllCustomers bool        `json:"all_customers"`
		Customers    []uuid.UUID `json:"customers"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	err = s.db.PutPartnerStaff(r.Context(), p.TenantID, userID, in.Role, in.AllCustomers, in.Customers, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrNotPartner):
		writeError(w, r, http.StatusBadRequest, "not a partner workspace, or not an active person in it")
		return
	case err != nil && strings.HasPrefix(err.Error(), "store: unknown"):
		writeError(w, r, http.StatusBadRequest, "role must be partner_admin, partner_analyst or partner_readonly")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.staff.set", "user", userID.String(), map[string]any{
		"role": in.Role, "all_customers": in.AllCustomers, "customers": len(in.Customers),
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"user_id": userID, "role": in.Role})
}

func (s *Server) handlePartnerStaffDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed user id")
		return
	}
	if err := s.db.RemovePartnerStaff(r.Context(), p.TenantID, userID, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.staff.remove", "user", userID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"removed": true})
}

// customerAdminOr403 is the customer's own owner or admin. A partner user is
// refused even as an admin: partner access is the customer's to decide, and a
// partner must not raise its own limit or undo a revocation.
func (s *Server) customerAdminOr403(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return p, false
	}
	isPartnerUser, err := s.db.IsPartnerUser(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return p, false
	}
	if isPartnerUser || p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "partner access is managed by the customer's own administrators")
		return p, false
	}
	return p, true
}

func (s *Server) handlePartnerAccessList(w http.ResponseWriter, r *http.Request) {
	p, ok := s.customerAdminOr403(w, r)
	if !ok {
		return
	}
	links, err := s.db.CustomerPartners(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if links == nil {
		links = []store.PartnerLink{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"partners": links})
}

func (s *Server) handlePartnerAccessCode(w http.ResponseWriter, r *http.Request) {
	p, ok := s.customerAdminOr403(w, r)
	if !ok {
		return
	}
	var in struct {
		MaxRole string `json:"max_role"`
		Hours   int    `json:"hours"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if in.MaxRole == "" {
		in.MaxRole = "analyst"
	}
	code, exp, err := s.db.CreatePartnerLinkCode(r.Context(), p.TenantID, in.MaxRole, p.Email,
		time.Duration(in.Hours)*time.Hour, time.Now().UTC())
	if err != nil {
		if strings.HasPrefix(err.Error(), "store: max role") {
			writeError(w, r, http.StatusBadRequest, "max_role must be admin, analyst or auditor")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.code.create", "tenant", p.TenantID.String(), map[string]any{"max_role": in.MaxRole, "expires_at": exp})
	writeJSON(w, r, http.StatusCreated, map[string]any{"code": code, "expires_at": exp, "max_role": in.MaxRole})
}

func (s *Server) handlePartnerAccessSetRole(w http.ResponseWriter, r *http.Request) {
	p, ok := s.customerAdminOr403(w, r)
	if !ok {
		return
	}
	partnerID, err := uuid.Parse(r.PathValue("partner"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed partner id")
		return
	}
	var in struct {
		MaxRole string `json:"max_role"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	err = s.db.SetPartnerMaxRole(r.Context(), p.TenantID, partnerID, in.MaxRole, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrNoPartnerLink):
		writeError(w, r, http.StatusNotFound, "that partner has no active access")
		return
	case err != nil && strings.HasPrefix(err.Error(), "store: max role"):
		writeError(w, r, http.StatusBadRequest, "max_role must be admin, analyst or auditor")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.max_role", "tenant", partnerID.String(), map[string]any{"max_role": in.MaxRole})
	writeJSON(w, r, http.StatusOK, map[string]any{"max_role": in.MaxRole})
}

func (s *Server) handlePartnerAccessRevoke(w http.ResponseWriter, r *http.Request) {
	p, ok := s.customerAdminOr403(w, r)
	if !ok {
		return
	}
	partnerID, err := uuid.Parse(r.PathValue("partner"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed partner id")
		return
	}
	if err := s.db.RevokePartner(r.Context(), p.TenantID, partnerID, p.Email, time.Now().UTC()); errors.Is(err, store.ErrNoPartnerLink) {
		writeError(w, r, http.StatusNotFound, "that partner has no active access")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.revoke", "tenant", partnerID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true})
}

// handlePlatformSetPartner marks or unmarks a workspace as a partner.
func (s *Server) handlePlatformSetPartner(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	var in struct {
		Partner bool `json:"partner"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	acct, err := s.db.TenantAccountBySlug(r.Context(), r.PathValue("slug"))
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such workspace")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.SetPartner(r.Context(), acct.ID, in.Partner, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"partner": in.Partner}
	s.auditAsPlatform(r, acct.ID, "partner.set", detail)
	s.auditPlatformAct(r, "platform.partner.set", "tenant", acct.ID.String(), &acct.ID, detail)
	writeJSON(w, r, http.StatusOK, map[string]any{"slug": acct.Slug, "partner": in.Partner})
}

// auditAsPartner records a partner act in the customer's own trail, naming
// the partner and the person: the customer reads "linked by Acme MSSP
// (jane@acme.example)" in their log, not only in the partner's.
func (s *Server) auditAsPartner(r *http.Request, customerID uuid.UUID, p tenancy.Principal, action string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["partner_tenant"] = p.TenantID.String()
	detail["partner_staff"] = p.Email
	s.auditAsPlatform(r, customerID, action, detail)
}

// partnerRefused is what a partner user may not do in a customer's
// workspace, whatever role the customer allows: acts that create access or
// credentials which would outlive the partner's own (invitations, API keys,
// service accounts, sign-in and identity settings, recovery codes, a factor
// of its own), change who holds which role (its own included -- that would
// lift it past the customer's limit mid-session), or reach the customer's
// control over partner and vendor access. Reads are never refused here.
func partnerRefused(method, path string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	for _, prefix := range []string{
		"/api/v1/invitations",
		"/api/v1/service-accounts",
		"/api/v1/api-keys",
		"/api/v1/auth/oidc/",
		"/api/v1/auth/saml/config",
		"/api/v1/security/",
		"/api/v1/me/recovery-codes",
		"/api/v1/me/mfa/totp/enroll",
		"/api/v1/me/mfa/totp/confirm",
		"/api/v1/me/passkeys/register/",
		"/api/v1/support-access",
		"/api/v1/partner-access",
		"/api/v1/partner/",
		"/api/v1/organization",
		"/api/v1/users/",
		"/api/v1/rbac/",
		"/api/v1/privileged-users",
		"/api/v1/break-glass",
		"/scim/",
	} {
		if strings.HasPrefix(path, prefix) || path == strings.TrimSuffix(prefix, "/") {
			return true
		}
	}
	return false
}
