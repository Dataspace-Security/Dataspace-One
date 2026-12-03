package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// gaps-p3: request settings and expiry (GA10), verified email domains and
// sign-in discovery (GA1, GA8), the inbox's filters and per-category counts
// (GA4), and the onboarding checklist aligned to the welcome page (GA2).

// --- Request settings (GA10) -----------------------------------------------

type approvalSettingsJSON struct {
	store.ApprovalSettings
	// CanDecide is whether the caller may decide requests now: their role
	// holds approval.decide and, for a built-in role, the settings name it.
	CanDecide bool `json:"can_decide"`
	// AllowedRoles are the roles the settings may name.
	AllowedRoles []string `json:"allowed_roles"`
}

// deciderAllowed reports whether settings let a principal with this role
// decide. Only the built-in roles are narrowed; a custom role is governed by
// its own permission set alone.
func deciderAllowed(set store.ApprovalSettings, role string) bool {
	if !slices.Contains(store.ApprovalDeciderRoles, role) {
		return true
	}
	return slices.Contains(set.DeciderRoles, role)
}

// handleGetApprovalSettings reads the request settings. Any role: they say
// how long a request waits, which the queue and My activity both show.
func (s *Server) handleGetApprovalSettings(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	set, err := s.db.ApprovalSettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	perms, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, approvalSettingsJSON{
		ApprovalSettings: set,
		CanDecide:        perms.Has(rbac.ApprovalDecide) && deciderAllowed(set, p.Role),
		AllowedRoles:     store.ApprovalDeciderRoles,
	})
}

// handlePutApprovalSettings saves them. Gated like the change-approval
// settings (approval.configure) and audited with before and after.
func (s *Server) handlePutApprovalSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalConfigure)
	if !ok {
		return
	}
	var req struct {
		ExpiryHours  int      `json:"expiry_hours"`
		DeciderRoles []string `json:"decider_roles"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.ExpiryHours < 1 || req.ExpiryHours > store.MaxApprovalExpiryHours {
		writeError(w, r, http.StatusBadRequest,
			fmt.Sprintf("requests can wait between 1 and %d hours", store.MaxApprovalExpiryHours))
		return
	}
	roles := []string{}
	for _, role := range store.ApprovalDeciderRoles { // canonical order, de-duplicated
		if slices.Contains(req.DeciderRoles, role) {
			roles = append(roles, role)
		}
	}
	for _, role := range req.DeciderRoles {
		if !slices.Contains(store.ApprovalDeciderRoles, role) {
			writeError(w, r, http.StatusBadRequest, "decider roles must be owner, admin or analyst")
			return
		}
	}
	if len(roles) == 0 {
		writeError(w, r, http.StatusBadRequest, "at least one role must be able to decide requests")
		return
	}
	before, err := s.db.ApprovalSettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	next := store.ApprovalSettings{ExpiryHours: req.ExpiryHours, DeciderRoles: roles}
	if err := s.db.SetApprovalSettings(r.Context(), p.TenantID, next, p.UserID, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "approval.settings", "tenant", p.TenantID.String(), map[string]any{
		"from": map[string]any{"expiry_hours": before.ExpiryHours, "decider_roles": before.DeciderRoles},
		"to":   map[string]any{"expiry_hours": next.ExpiryHours, "decider_roles": next.DeciderRoles},
	})
	s.handleGetApprovalSettings(w, r)
}

// deciderRefused answers 403 when the request settings take deciding away
// from the caller's built-in role, and reports whether it did.
func (s *Server) deciderRefused(w http.ResponseWriter, r *http.Request, p tenancy.Principal) bool {
	set, err := s.db.ApprovalSettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if !deciderAllowed(set, p.Role) {
		writeError(w, r, http.StatusForbidden, "your role can't decide requests in this workspace's request settings")
		return true
	}
	return false
}

// --- Verified email domains (GA1) ------------------------------------------

// domainTXTPrefix starts the TXT record a workspace publishes at its domain.
const domainTXTPrefix = "dssone-verification="

type domainJSON struct {
	store.TenantDomain
	// Record is the TXT record to publish, exactly: name and value.
	RecordName  string `json:"record_name"`
	RecordValue string `json:"record_value"`
}

func showDomain(d store.TenantDomain) domainJSON {
	return domainJSON{TenantDomain: d, RecordName: d.Domain, RecordValue: domainTXTPrefix + d.Token}
}

// normaliseEmailDomain checks one domain the way corporate domains are
// checked -- lower-cased, a real domain, not a consumer mail domain -- and
// refuses a wildcard, which DNS cannot prove.
func normaliseEmailDomain(raw string) (string, error) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	raw = strings.TrimPrefix(raw, "@")
	if strings.Contains(raw, "*") {
		return "", errors.New("verify the domain itself, without a wildcard")
	}
	out, err := normaliseCorporateDomains([]string{raw})
	if err != nil {
		return "", err
	}
	if len(out) != 1 {
		return "", errors.New("enter one domain, like company.com")
	}
	return out[0], nil
}

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	ds, err := s.db.ListTenantDomains(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]domainJSON, 0, len(ds))
	for _, d := range ds {
		out = append(out, showDomain(d))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"domains": out})
}

// handleAddDomain adds a domain to verify and returns the TXT record to
// publish. Owner or admin; audited.
func (s *Server) handleAddDomain(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		Domain string `json:"domain"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	domain, err := normaliseEmailDomain(req.Domain)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.db.AddTenantDomain(r.Context(), p.TenantID, domain, hex.EncodeToString(raw[:]), p.UserID)
	if errors.Is(err, store.ErrDomainExists) {
		writeError(w, r, http.StatusConflict, "that domain is already added")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "domain.add", "tenant_domain", d.ID.String(), map[string]any{"domain": d.Domain})
	writeJSON(w, r, http.StatusCreated, showDomain(d))
}

// domainLookupTimeout bounds one TXT lookup: a person is waiting on Verify.
const domainLookupTimeout = 8 * time.Second

// checkDomainTXT looks up the domain's TXT records and reports whether one is
// exactly the verification record, or why not in words the console shows.
func (s *Server) checkDomainTXT(ctx context.Context, d store.TenantDomain) (bool, string) {
	lookup := s.lookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	ctx, cancel := context.WithTimeout(ctx, domainLookupTimeout)
	defer cancel()
	records, err := lookup(ctx, d.Domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return false, "No TXT records were found at " + d.Domain + " yet. DNS changes can take up to an hour to appear."
		}
		return false, "The DNS lookup for " + d.Domain + " did not answer. Try again in a few minutes."
	}
	want := domainTXTPrefix + d.Token
	sawOther := false
	for _, rec := range records {
		rec = strings.TrimSpace(rec)
		if rec == want {
			return true, ""
		}
		if strings.HasPrefix(rec, domainTXTPrefix) {
			sawOther = true
		}
	}
	if sawOther {
		return false, "A DSS ONE verification record is at " + d.Domain + ", but its value does not match this one. Copy the value again."
	}
	return false, fmt.Sprintf("%d TXT record(s) at %s, none of them the verification record yet.", len(records), d.Domain)
}

// handleVerifyDomain checks the TXT record now. On success the domain is
// verified and added to the corporate domains, so people with addresses there
// count as corporate. Owner or admin; every check is audited, found or not.
func (s *Server) handleVerifyDomain(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed domain id")
		return
	}
	d, err := s.db.GetTenantDomain(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrDomainNotFound) {
		writeError(w, r, http.StatusNotFound, "no such domain")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	found, why := s.checkDomainTXT(r.Context(), d)
	now := time.Now().UTC()
	checked, err := s.db.RecordDomainCheck(r.Context(), p.TenantID, id, found, why, p.UserID, now)
	if errors.Is(err, store.ErrDomainTaken) {
		s.auditOn(r, p, "domain.verify", "tenant_domain", id.String(), map[string]any{
			"domain": d.Domain, "verified": false, "reason": "verified by another workspace"})
		writeError(w, r, http.StatusConflict, "that domain is already verified by another workspace")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"domain": d.Domain, "verified": found}
	if !found {
		detail["reason"] = why
	}
	if found {
		added, err := s.addCorporateDomain(r.Context(), p, d.Domain, now)
		if err != nil {
			s.log.Warn("domain verified but not added to corporate domains", "domain", d.Domain, "err", err)
		}
		detail["added_to_corporate_domains"] = added
	}
	s.auditOn(r, p, "domain.verify", "tenant_domain", id.String(), detail)
	writeJSON(w, r, http.StatusOK, showDomain(checked))
}

// addCorporateDomain adds a verified domain to the corporate domains unless
// it is already covered there. Reports whether it changed the list.
func (s *Server) addCorporateDomain(ctx context.Context, p tenancy.Principal, domain string, now time.Time) (bool, error) {
	settings, err := s.db.AccountSettings(ctx, p.TenantID)
	if err != nil {
		return false, err
	}
	if slices.Contains(settings.CorporateDomains, domain) {
		return false, nil
	}
	next, err := normaliseCorporateDomains(append(append([]string(nil), settings.CorporateDomains...), domain))
	if err != nil {
		return false, err
	}
	by := p.UserID
	if err := s.db.SetCorporateDomains(ctx, p.TenantID, next, &by, now); err != nil {
		return false, err
	}
	return true, nil
}

// netbiosShape is a Windows NetBIOS domain name: 1-15 characters, none of
// \ / : * ? " < > | or a space (0241 checks the same).
var netbiosShape = regexp.MustCompile(`^[^\\/:*?"<>| ]{1,15}$`)

// handleSetDomainNetBIOS maps a verified domain to the Windows NetBIOS
// domain its people sign in under, or unmaps it with "". The mapping is what
// lets a policy naming jdoe@corp.example match CORP\jdoe on a Windows
// endpoint, in scopes and in exception carve-outs alike (policy.Identity
// Matches) -- so mapping the wrong domain widens who a carve-out waives a
// block for. Owner or admin, behind step-up, audited with before and after.
// Bundles carry the mapping from the next publish.
//
// PUT /api/v1/domains/{id}/netbios  {"netbios_name": "CORP"}
func (s *Server) handleSetDomainNetBIOS(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed domain id")
		return
	}
	var req struct {
		NetBIOSName string `json:"netbios_name"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	name := strings.ToUpper(strings.TrimSpace(req.NetBIOSName))
	if name != "" && !netbiosShape.MatchString(name) {
		writeError(w, r, http.StatusBadRequest, `a NetBIOS domain is 1 to 15 characters, with no spaces or \ / : * ? " < > |`)
		return
	}
	d, err := s.db.GetTenantDomain(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrDomainNotFound) {
		writeError(w, r, http.StatusNotFound, "no such domain")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if name != "" && d.VerifiedAt == nil {
		writeError(w, r, http.StatusConflict, "verify the domain before mapping a Windows domain to it")
		return
	}
	if strings.EqualFold(name, d.NetBIOSName) {
		writeJSON(w, r, http.StatusOK, showDomain(d))
		return
	}
	if !s.requireStepUp(w, r, p, "domain.netbios") {
		return
	}
	saved, err := s.db.SetDomainNetBIOS(r.Context(), p.TenantID, id, name)
	switch {
	case errors.Is(err, store.ErrNetBIOSTaken):
		writeError(w, r, http.StatusConflict, "that Windows domain is already mapped to another of this workspace's domains")
		return
	case errors.Is(err, store.ErrDomainNotFound):
		writeError(w, r, http.StatusNotFound, "no such domain")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditChange(r, p, "domain.netbios", "tenant_domain", id.String(), map[string]any{"domain": d.Domain},
		map[string]any{"netbios_name": d.NetBIOSName}, map[string]any{"netbios_name": saved.NetBIOSName})
	writeJSON(w, r, http.StatusOK, showDomain(saved))
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed domain id")
		return
	}
	// An optional {"reason": "..."} body says why, for the audit entry. No
	// body is the same as no reason.
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "a reason is limited to 500 characters")
		return
	}
	d, err := s.db.DeleteTenantDomain(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrDomainNotFound) {
		writeError(w, r, http.StatusNotFound, "no such domain")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{"domain": d.Domain, "was_verified": d.VerifiedAt != nil}
	if reason != "" {
		detail["reason"] = reason
	}
	s.auditOn(r, p, "domain.remove", "tenant_domain", id.String(), detail)
	w.WriteHeader(http.StatusNoContent)
}

// --- Sign-in discovery (GA8) ------------------------------------------------

// Discovery is rate limited per client address on top of the sign-in limits
// the methods it leads to already have: it answers "which workspace signs in
// acme.in", and a scraper walking a list of domains should run out of tries.
const (
	discoveryRateLimitWindow = 5 * time.Minute
	discoveryRateLimitMax    = 30
)

// emailDomain is the domain of an address, lower-cased, or "" when the input
// is not an address. Only the domain is ever used: the part before the @
// never reaches a query, so the answer cannot depend on whether that person
// has an account.
func emailDomain(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" || len(raw) > 320 {
		return ""
	}
	a, err := mail.ParseAddress(raw)
	if err != nil {
		return ""
	}
	at := strings.LastIndexByte(a.Address, '@')
	if at <= 0 || at == len(a.Address)-1 {
		return ""
	}
	return a.Address[at+1:]
}

// discoverTenant resolves ?email= on the methods endpoint to the workspace
// that verified its domain. It reports the slug ("" when none) and whether
// it already answered (rate limited).
func (s *Server) discoverTenant(w http.ResponseWriter, r *http.Request, email string) (slug, domain string, answered bool) {
	attempts, err := s.db.RecordLoginAttempt(r.Context(), "auth-discover:"+clientIP(r), discoveryRateLimitWindow, time.Now())
	if err != nil {
		s.log.Warn("discovery rate limit check failed; allowing the request", "err", err)
	} else if attempts > discoveryRateLimitMax {
		w.Header().Set("Retry-After", fmt.Sprint(int(discoveryRateLimitWindow.Seconds())))
		writeError(w, r, http.StatusTooManyRequests, "Too many sign-in attempts. Please wait a few minutes and try again.")
		return "", "", true
	}
	domain = emailDomain(email)
	if domain == "" {
		return "", "", false
	}
	slug, ok, err := s.db.TenantSlugForVerifiedDomain(r.Context(), domain)
	if err != nil {
		s.log.Warn("domain discovery failed", "err", err)
		return "", domain, false
	}
	if !ok {
		return "", domain, false
	}
	return slug, domain, false
}

// --- The inbox (GA4) --------------------------------------------------------

// notificationCategories are the inbox tabs and the kinds each holds. A kind
// in none of them is System's.
var notificationCategories = map[string][]string{
	"incidents": {"incident.overdue", "incident.secret_match", "incident.high", "incident.critical", "incident.assigned"},
	"requests":  {"approval.requested", "breakglass.requested", "change_approval.requested"},
	"fleet": {"device.coverage_gap", "device.isolated", "agent.tamper", "rollout.halted",
		"fim.changes", "remote.unattended", "patch.kev", "rollout.waiting"},
	"system": {"enforcement.disabled", "weekly.summary", "breakglass.activated", "breakglass.ended",
		"adaptive.strict_repeat", "siem.delivery", "member.joined"},
}

// notificationCategory is the inbox tab a kind belongs to.
func notificationCategory(kind string) string {
	for c, kinds := range notificationCategories {
		if slices.Contains(kinds, kind) {
			return c
		}
	}
	return "system"
}

// unreadByCategory folds unread counts per kind into the tabs, over all
// time, so a tab's count never depends on how many rows were loaded.
func unreadByCategory(byKind map[string]int) map[string]int {
	out := map[string]int{"all": 0, "incidents": 0, "requests": 0, "fleet": 0, "system": 0}
	for k, n := range byKind {
		out[notificationCategory(k)] += n
		out["all"] += n
	}
	return out
}

// notificationFilterOf reads the inbox's query: kind (repeatable or
// comma-separated), category, since and before (RFC 3339). It answers 400
// itself for a malformed time or category.
func notificationFilterOf(w http.ResponseWriter, r *http.Request, unreadOnly bool, limit int) (store.NotificationFilter, bool) {
	q := r.URL.Query()
	f := store.NotificationFilter{UnreadOnly: unreadOnly, Limit: limit}
	for _, v := range q["kind"] {
		for _, k := range strings.Split(v, ",") {
			if k = strings.TrimSpace(k); k != "" {
				f.Kinds = append(f.Kinds, k)
			}
		}
	}
	if c := strings.TrimSpace(q.Get("category")); c != "" && c != "all" {
		if c == "system" {
			// System is everything not in another tab (notificationCategory),
			// so it lists the complement of the other tabs' kinds: a kind no
			// tab names is listed where unreadByCategory counts it.
			for tab, kinds := range notificationCategories {
				if tab != "system" {
					f.ExcludeKinds = append(f.ExcludeKinds, kinds...)
				}
			}
		} else {
			kinds, ok := notificationCategories[c]
			if !ok {
				writeError(w, r, http.StatusBadRequest, "category must be incidents, requests, fleet or system")
				return f, false
			}
			f.Kinds = append(f.Kinds, kinds...)
		}
	}
	for name, dst := range map[string]**time.Time{"since": &f.Since, "before": &f.Before} {
		if v := strings.TrimSpace(q.Get(name)); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, name+" must be an RFC 3339 time")
				return f, false
			}
			*dst = &t
		}
	}
	return f, true
}

// --- Onboarding (GA1, GA2) --------------------------------------------------

// Step ids the welcome page added.
const (
	stepVerifyDomain = "verify_domain"
	stepAlertsRouted = "alerts_routed"
)

// checklistSteps orders the steps as the welcome page's six rows -- verify
// the domain, invite the team, add a device, turn on a policy, connect a SIEM
// (optional), choose who gets alerts -- followed by the two facts the page
// shows inside other rows: the first event (under "Add a device") and the
// enforcement mode (the "When you're ready" timeline). Those two are optional
// here, so Complete is exactly the five required rows being done.
func checklistSteps(steps []onboardingStep, domain, alerts onboardingStep) []onboardingStep {
	byID := map[string]onboardingStep{}
	for _, st := range steps {
		byID[st.ID] = st
	}
	first := byID[stepFirstEvent]
	first.Optional = true
	out := []onboardingStep{domain, byID[stepInviteTeam], byID[stepInstallAgent], byID[stepPublishBundle],
		byID[stepSIEMOrTicketing], alerts, first, byID[stepEnforcementMode]}
	return out
}

// verifyDomainStep is the domain row from the verified-domain summary.
func verifyDomainStep(count int, first string, at *time.Time) onboardingStep {
	st := onboardingStep{ID: stepVerifyDomain, Done: count > 0}
	switch {
	case count == 0:
		st.Detail = "No email domain is verified yet."
	case count == 1:
		st.Detail = fmt.Sprintf("%s verified with a DNS TXT record on %s. People with %s addresses count as corporate.",
			first, at.UTC().Format("2 Jan 2006"), first)
	default:
		st.Detail = fmt.Sprintf("%s and %d more verified with DNS TXT records. People with those addresses count as corporate.",
			first, count-1)
	}
	return st
}

// alertsStep is the "who gets alerts" row from the workspace routes.
func alertsStep(enabledRoutes int) onboardingStep {
	st := onboardingStep{ID: stepAlertsRouted, Done: enabledRoutes > 0}
	if st.Done {
		st.Detail = fmt.Sprintf("%s on: alerts reach your team there as well as by email.",
			plural(enabledRoutes, "workspace route is", "workspace routes are"))
	} else {
		st.Detail = "No workspace route yet: alerts go only to each person's own email and this console."
	}
	return st
}

// --- Member joined (GA3) ----------------------------------------------------

// roleWords is a built-in role as the console names it.
var roleWords = map[string]string{
	"owner": "Owner", "admin": "Admin", "analyst": "Security analyst",
	"auditor": "Auditor", "employee": "Employee",
}

// notifyMemberJoined tells the workspace's owners and admins that someone
// accepted an invitation, with the role the invitation gave them. Not the
// person who joined: they know.
func (s *Server) notifyMemberJoined(ctx context.Context, joined store.User) {
	if s.notify == nil {
		return
	}
	users, err := s.db.ListUsers(ctx, joined.TenantID)
	if err != nil {
		s.log.Warn("member joined notice: list users", "err", err)
		return
	}
	role := roleWords[joined.Role]
	if role == "" {
		role = joined.Role
	}
	p := notify.Payload{
		Title: joined.Email + " joined as " + role,
		Body:  "accepted invite",
		Link:  "/members",
	}
	for _, u := range users {
		if u.Disabled || u.ID == joined.ID || (u.Role != "owner" && u.Role != "admin") {
			continue
		}
		id := u.ID
		p.Recipient = &id
		s.notify.Emit(ctx, joined.TenantID, notify.MemberJoined, p)
	}
}
