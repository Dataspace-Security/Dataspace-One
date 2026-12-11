package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Identity and console security: the workspace's sign-in rules.
//
//	GET  /api/v1/security/identity         owner/admin: MFA policy, idle timeout, IP allow-list
//	PUT  /api/v1/security/identity         owner/admin; refuses a list that excludes the saver;
//	                                       step-up when the save weakens sign-in (signInWeakened)
//	GET  /api/v1/security/mfa-coverage     owner/admin: who holds a second factor
//	DELETE /api/v1/users/{id}/mfa          owner/admin, step-up: remove a member's factors
//	POST /api/v1/account/ip-allowlist/clear  platform token: the operator's break-glass
//
// Enforcement is in authenticate (middleware.go): the allow-list is checked
// on every console and API request -- never the agent listener, which is a
// different server -- and a session that owes a second factor reaches only
// the enrolment and verification endpoints (mfaExempt).

// writeErrorCode is writeError with a machine-readable code the console acts
// on (mfa_required, step_up_required, ip_not_allowed, ...) and any extra
// fields that code carries.
func writeErrorCode(w http.ResponseWriter, r *http.Request, status int, code, msg string, extra map[string]any) {
	body := map[string]any{
		"error":      msg,
		"code":       code,
		"request_id": RequestIDFrom(r.Context()),
	}
	for k, v := range extra {
		body[k] = v
	}
	writeJSON(w, r, status, body)
}

// --- IP allow-list -------------------------------------------------------------

// maxAllowlistEntries matches the table's CHECK.
const maxAllowlistEntries = 200

// normalizeAllowlist parses what an administrator typed: CIDRs, or bare
// addresses taken as a /32 or /128. Each is stored in its canonical masked
// form ("10.1.2.3/8" is 10.0.0.0/8), duplicates dropped, order kept.
func normalizeAllowlist(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		var prefix netip.Prefix
		if p, err := netip.ParsePrefix(item); err == nil {
			prefix = p.Masked()
		} else if a, err := netip.ParseAddr(item); err == nil {
			a = a.Unmap().WithZone("")
			prefix = netip.PrefixFrom(a, a.BitLen())
		} else {
			return nil, fmt.Errorf("%q is not an IP address or CIDR range", item)
		}
		if prefix.Bits() == 0 {
			// 0.0.0.0/0 is "everyone", which is what an empty list already
			// says, and one typed by mistake reads as a restriction it is not.
			return nil, fmt.Errorf("%q allows every address; leave the list empty instead", item)
		}
		s := prefix.String()
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) > maxAllowlistEntries {
		return nil, fmt.Errorf("at most %d entries", maxAllowlistEntries)
	}
	return out, nil
}

// ipAllowed reports whether ip falls in the list. An empty list allows
// everyone; an address that does not parse is allowed by nothing.
func ipAllowed(list []string, ip string) bool {
	if len(list) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, entry := range list {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			continue
		}
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// refuseIP answers a request from outside the workspace's allow-list.
func (s *Server) refuseIP(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) {
	s.log.Warn("request refused by the workspace IP allow-list",
		"tenant", tenantID, "ip", clientIP(r), "path", r.URL.Path,
		"request_id", RequestIDFrom(r.Context()))
	writeErrorCode(w, r, http.StatusForbidden, "ip_not_allowed",
		"Your network address is not on this workspace's allow-list.", nil)
}

// bearerIPAllowed is the allow-list check for a bearer credential, whose
// tenant's settings did not come with the lookup the way a session's do.
// A read failure allows the request rather than taking the API down, the
// same choice the account-state check makes; it is logged.
func (s *Server) bearerIPAllowed(ctx context.Context, tenantID uuid.UUID, ip string) bool {
	settings, err := s.db.IdentitySettingsFor(ctx, tenantID)
	if err != nil {
		s.log.Warn("identity settings unavailable; allowing the request", "err", err, "tenant", tenantID)
		return true
	}
	return ipAllowed(settings.IPAllowlist, ip)
}

// signInIPRefused is the allow-list check at sign-in, before a cookie is
// minted, so a person outside the list is told why instead of being signed
// in and refused on the next request. Audited: a refused sign-in from an
// unexpected network is what an owner wants to see.
func (s *Server) signInIPRefused(r *http.Request, tenantID, userID uuid.UUID, email string) bool {
	settings, err := s.db.IdentitySettingsFor(r.Context(), tenantID)
	if err != nil || ipAllowed(settings.IPAllowlist, clientIP(r)) {
		return false
	}
	s.auditOn(r, tenancy.Principal{UserID: userID, TenantID: tenantID, Email: email},
		"auth.ip_refused", "user", userID.String(), map[string]any{"ip": clientIP(r)})
	return true
}

const signInIPRefusedMessage = "Your network address is not on this workspace's allow-list. Sign in from your organisation's network, or ask an administrator."

// --- Second-factor requirement --------------------------------------------------

// mfaExempt is what a session that still owes a second factor may reach:
// who it is, the way out, and the enrolment and verification endpoints
// themselves. Everything else answers 403 mfa_required.
func mfaExempt(method, path string) bool {
	switch {
	case path == "/api/v1/session" && (method == http.MethodGet || method == http.MethodDelete):
		return true
	case underPath(path, "/api/v1/me/mfa"):
		return true
	case method == http.MethodPost && (path == "/api/v1/me/passkeys/register/begin" ||
		path == "/api/v1/me/passkeys/register/finish"):
		return true
	case method == http.MethodGet && path == "/api/v1/account":
		// The console reads the account's standing on boot; it holds
		// nothing the gate is protecting.
		return true
	}
	return false
}

// mfaState is the session's second-factor standing, as the console reads it.
type mfaState struct {
	Required  bool   `json:"required"`
	Satisfied bool   `json:"satisfied"`
	Method    string `json:"method,omitempty"`
	TOTP      bool   `json:"totp"`
	Passkeys  int    `json:"passkeys"`
	Policy    string `json:"policy"`
}

// mfaStateFor works the standing out for one user and session.
func (s *Server) mfaStateFor(ctx context.Context, tenantID, userID uuid.UUID, role string, mfaAt *time.Time, method string) (mfaState, error) {
	settings, err := s.db.IdentitySettingsFor(ctx, tenantID)
	if err != nil {
		return mfaState{}, err
	}
	factors, err := s.db.FactorsFor(ctx, tenantID, userID)
	if err != nil {
		return mfaState{}, err
	}
	st := mfaState{
		Required: store.MFARequiredFor(settings.MFARequired, role) || factors.Any(),
		TOTP:     factors.TOTP, Passkeys: factors.Passkeys, Policy: settings.MFARequired,
	}
	if mfaAt != nil {
		st.Method = method
	}
	st.Satisfied = !st.Required || mfaAt != nil
	return st, nil
}

// --- Settings -------------------------------------------------------------------

type identitySettingsResponse struct {
	store.IdentitySettings
	YourIP string `json:"your_ip"`
	// UntrustedForwardedPeer is set when the request carried X-Forwarded-For
	// but its peer is not a configured -trusted-proxies range: the server is
	// seeing the load balancer's address, not the users' behind it, so the
	// allow-list on this page is being managed against the proxy's address.
	// The console shows a warning banner while it is set. Absent (rather
	// than false) when the peer is trusted or the request is direct.
	UntrustedForwardedPeer bool `json:"untrusted_forwarded_peer,omitempty"`
}

// untrustedForwardedPeer reports whether this request reached the server with
// an X-Forwarded-For value whose peer is not a configured trusted proxy --
// the configuration the IP allow-list's save path has to flag, for the reason
// the response field's comment gives.
func (s *Server) untrustedForwardedPeer(r *http.Request) bool {
	return forwardedPresent(r, s.trustedProxies)
}

func (s *Server) handleGetIdentitySettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	settings, err := s.db.IdentitySettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, identitySettingsResponse{
		IdentitySettings:       settings,
		YourIP:                 clientIP(r),
		UntrustedForwardedPeer: s.untrustedForwardedPeer(r),
	})
}

type identitySettingsRequest struct {
	MFARequired        string   `json:"mfa_required"`
	AcceptIdPMFA       *bool    `json:"accept_idp_mfa"`
	IdleTimeoutMinutes int      `json:"idle_timeout_minutes"`
	IPAllowlist        []string `json:"ip_allowlist"`
	// SsoRequired, when set, makes SSO the only regular sign-in: the emailed
	// one-time code is refused for members (otp.go's ssoRequiredRefused).
	// The owner recovery code and a break-glass fallback window stay open on
	// purpose.
	SsoRequired *bool `json:"sso_required"`
	// BreakglassTwoPerson, when set, makes a break-glass activation wait for a
	// second, different, step-up-proven owner or admin to approve it before
	// anyone is elevated (0131's two-person rule; api/breakglass.go).
	BreakglassTwoPerson *bool `json:"breakglass_two_person"`
	// BreakglassMaxMinutes is the workspace's break-glass time-box: the longest
	// a grant may last here, on both the direct and the two-person path (0131,
	// 30..120, only ever shorter than 0084's two-hour ceiling).
	BreakglassMaxMinutes int `json:"breakglass_max_minutes"`
}

// handlePutIdentitySettings saves the workspace's sign-in rules.
//
// The one rule that keeps an owner from locking the workspace out of
// itself: a list that does not contain the address the save came from is
// refused (400 ip_not_in_allowlist). The other ways back in, should the
// network change under a saved list, are the owner recovery code -- a
// break-glass session is not held to the list, whichever SSO the workspace
// uses (recoverycode.go) -- and the platform operator's
// POST /api/v1/account/ip-allowlist/clear.
//
// One more refusal, for the deployment behind a load balancer that the
// server has not been told to trust (untrustedForwardedPeer): the address
// on hand is the balancer's, not the users' behind it. While such a peer
// presents a forwarded header, any non-empty list is refused outright
// (400 untrusted_forwarded_peer) -- a saved list would admit or block the
// balancer, and through it everyone, and the self-lockout check above had
// already passed against the balancer's own address. Only clearing the
// list (empty) saves, with the flag in the response so the console can say
// the list is being managed against the proxy's address, not the users'.
func (s *Server) handlePutIdentitySettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req identitySettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	before, err := s.db.IdentitySettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	next := before
	switch req.MFARequired {
	case "":
	case store.MFAPolicyOff, store.MFAPolicyAdmins, store.MFAPolicyAll:
		next.MFARequired = req.MFARequired
	default:
		writeError(w, r, http.StatusBadRequest, "mfa_required must be off, admins or all")
		return
	}
	if req.AcceptIdPMFA != nil {
		next.AcceptIdPMFA = *req.AcceptIdPMFA
	}
	if req.IdleTimeoutMinutes != 0 {
		if req.IdleTimeoutMinutes < store.MinIdleTimeoutMinutes || req.IdleTimeoutMinutes > store.MaxIdleTimeoutMinutes {
			writeError(w, r, http.StatusBadRequest, fmt.Sprintf("idle_timeout_minutes must be between %d and %d", store.MinIdleTimeoutMinutes, store.MaxIdleTimeoutMinutes))
			return
		}
		next.IdleTimeoutMinutes = req.IdleTimeoutMinutes
	}
	if req.SsoRequired != nil {
		// Turning the rule ON with no identity provider configured would
		// leave members no regular way in: the email code is refused and
		// there is no SSO to fall back to. The owner recovery code and the
		// break-glass window stay open, but that is a back door, not a
		// sign-in path, so the save is refused and says what is missing.
		// Turning it OFF is never refused: a mis-configuration is always
		// reversible that way.
		if *req.SsoRequired {
			_, oidcErr := s.db.OIDCConfigByTenant(r.Context(), p.TenantID)
			_, samlErr := s.db.SAMLConfigByTenant(r.Context(), p.TenantID)
			if errors.Is(oidcErr, store.ErrNoOIDCConfig) && errors.Is(samlErr, store.ErrNoSAMLConfig) {
				writeErrorCode(w, r, http.StatusBadRequest, "sso_required_no_idp",
					"Single sign-on is not configured for this workspace: there is no "+
						"identity provider to require. Configure one (OIDC or SAML) first.",
					map[string]any{"sso_required": true})
				return
			}
			if oidcErr != nil && !errors.Is(oidcErr, store.ErrNoOIDCConfig) ||
				samlErr != nil && !errors.Is(samlErr, store.ErrNoSAMLConfig) {
				s.fail(w, r, fmt.Errorf("read identity provider configuration: %v / %v", oidcErr, samlErr))
				return
			}
		}
		next.SSORequired = *req.SsoRequired
	}
	if req.BreakglassTwoPerson != nil {
		next.BreakglassTwoPerson = *req.BreakglassTwoPerson
	}
	if req.BreakglassMaxMinutes != 0 {
		if req.BreakglassMaxMinutes < 30 || req.BreakglassMaxMinutes > 120 {
			writeError(w, r, http.StatusBadRequest, "breakglass_max_minutes must be between 30 and 120")
			return
		}
		next.BreakglassMaxMinutes = req.BreakglassMaxMinutes
	}
	untrustedPeer := s.untrustedForwardedPeer(r)
	if req.IPAllowlist != nil {
		list, err := normalizeAllowlist(req.IPAllowlist)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "ip_allowlist: "+err.Error())
			return
		}
		if untrustedPeer && len(list) > 0 {
			// Any non-empty list is governed by the balancer's address,
			// not the users' behind it -- including one that happens to
			// admit the balancer. The refusal names the flag that fixes
			// it instead of asking for an address that is not on hand.
			writeErrorCode(w, r, http.StatusBadRequest, "untrusted_forwarded_peer",
				"You are seeing the load balancer's address ("+clientIP(r)+"), not the "+
					"client's: X-Forwarded-For is present but the peer is not in "+
					"-trusted-proxies, so any allow-list saved here would admit or "+
					"block everyone behind the proxy. Configure -trusted-proxies to "+
					"the proxy's addresses, then save the list.",
				map[string]any{"your_ip": clientIP(r), "untrusted_forwarded_peer": true})
			return
		}
		if !ipAllowed(list, clientIP(r)) {
			writeErrorCode(w, r, http.StatusBadRequest, "ip_not_in_allowlist",
				"Your current address ("+clientIP(r)+") is not in that list, so saving it would sign you out. Add it first.",
				map[string]any{"your_ip": clientIP(r)})
			return
		}
		next.IPAllowlist = list
	}
	// Loosening who may sign in, or what they must prove, is asked for
	// again; tightening never is. The same exemption as the other sign-in
	// saves: a break-glass session is the owner's way back in and has no
	// second factor to give (signingSaveStepUp).
	if signInWeakened(before, next) && !s.signingSaveStepUp(w, r, p, "identity.settings_weaken") {
		return
	}

	if err := s.db.PutIdentitySettings(r.Context(), p.TenantID, p.UserID, next); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "identity.settings", "tenant", p.TenantID.String(), map[string]any{
		"before": map[string]any{
			"mfa_required": before.MFARequired, "accept_idp_mfa": before.AcceptIdPMFA,
			"idle_timeout_minutes": before.IdleTimeoutMinutes, "ip_allowlist": before.IPAllowlist,
			"sso_required":           before.SSORequired,
			"breakglass_two_person":  before.BreakglassTwoPerson,
			"breakglass_max_minutes": before.BreakglassMaxMinutes,
		},
		"after": map[string]any{
			"mfa_required": next.MFARequired, "accept_idp_mfa": next.AcceptIdPMFA,
			"idle_timeout_minutes": next.IdleTimeoutMinutes, "ip_allowlist": next.IPAllowlist,
			"sso_required":           next.SSORequired,
			"breakglass_two_person":  next.BreakglassTwoPerson,
			"breakglass_max_minutes": next.BreakglassMaxMinutes,
		},
	})
	saved, err := s.db.IdentitySettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, identitySettingsResponse{
		IdentitySettings:       saved,
		YourIP:                 clientIP(r),
		UntrustedForwardedPeer: untrustedPeer,
	})
}

// mfaPolicyRank orders the mfa_required values from asking nobody to
// asking everyone.
func mfaPolicyRank(policy string) int {
	switch policy {
	case store.MFAPolicyAll:
		return 2
	case store.MFAPolicyAdmins:
		return 1
	}
	return 0
}

// signInWeakened reports whether saving next over before loosens sign-in or
// the break-glass controls the owner set on the same page:
//
//   - mfa_required asks fewer roles for a second factor (all -> admins,
//     admins -> off, all -> off);
//   - accept_idp_mfa goes from false to true, so an identity provider's say-so
//     stands in for our own second factor;
//   - the IP allow-list lets in an address it did not (allowListWidened);
//   - the idle timeout gets longer, so an unattended session stays signed
//     in for longer before it has to sign in again;
//   - sso_required goes from true to false: the emailed one-time code,
//     which was refused, becomes usable again -- the third sign-in path
//     that bypasses the identity provider and its MFA (ssoRequiredRefused
//     in otp.go). Turning it on tightens sign-in and asks for nothing;
//   - breakglass_two_person goes from true to false: a break-glass
//     elevation, which waited for a second person, takes effect at once
//     again (0131's two-person rule; api/breakglass.go). Turning it on
//     tightens and asks for nothing;
//   - breakglass_max_minutes gets longer: a longer elevation window
//     (0131's time-box; only ever shortening, so a lower value asks for
//     nothing).
func signInWeakened(before, next store.IdentitySettings) bool {
	return mfaPolicyRank(next.MFARequired) < mfaPolicyRank(before.MFARequired) ||
		(next.AcceptIdPMFA && !before.AcceptIdPMFA) ||
		allowListWidened(before.IPAllowlist, next.IPAllowlist) ||
		next.IdleTimeoutMinutes > before.IdleTimeoutMinutes ||
		(before.SSORequired && !next.SSORequired) ||
		(before.BreakglassTwoPerson && !next.BreakglassTwoPerson) ||
		next.BreakglassMaxMinutes > before.BreakglassMaxMinutes
}

// allowListWidened reports whether next admits an address before did not.
// An empty list admits everyone (ipAllowed), so clearing a list is the
// widest change there is, and any list saved over an empty one narrows it.
// Otherwise every entry of next must fall inside one entry of before --
// removing entries, or replacing a range with a sub-range, narrows. The
// check is per entry, so a range rebuilt from smaller ones that together
// cover it (two /25s for a /24) reads as widening and asks for step-up:
// the cautious side to be wrong on.
func allowListWidened(before, next []string) bool {
	if len(before) == 0 {
		return false
	}
	if len(next) == 0 {
		return true
	}
	for _, entry := range next {
		n, err := netip.ParsePrefix(entry)
		if err != nil {
			return true
		}
		covered := false
		for _, have := range before {
			b, err := netip.ParsePrefix(have)
			if err != nil {
				continue
			}
			if b.Addr().Is4() == n.Addr().Is4() && b.Bits() <= n.Bits() && b.Contains(n.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return true
		}
	}
	return false
}

func (s *Server) handleMFACoverage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	rows, err := s.db.MFACoverage(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"users": rows})
}

// handleResetUserMFA removes a member's second factors and ends their
// sessions, for a lost phone or security key: their next sign-in walks them
// through enrolling again. Step-up, and the owner rule members.go keeps --
// an admin does not act on an owner.
func (s *Server) handleResetUserMFA(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	m, ok := s.targetMember(w, r, p)
	if !ok {
		return
	}
	// members.go's rule: nobody acts on their own account here. Your own
	// factors are removed under Sign-in & SSO (DELETE /me/mfa/totp and the
	// passkey delete), where removing the last one while the workspace
	// requires a factor is refused; this endpoint has no such check.
	if m.ID == p.UserID {
		writeError(w, r, http.StatusBadRequest, "you cannot reset your own second factors here; change them under Sign-in & SSO")
		return
	}
	if m.Role == "owner" && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can reset an owner's second factors")
		return
	}
	if !s.requireStepUp(w, r, p, "mfa.reset") {
		return
	}
	ended, err := s.db.ResetUserMFA(r.Context(), p.TenantID, m.ID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mfa.reset", "user", m.ID.String(), map[string]any{
		"email": m.Email, "sessions_ended": ended,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"reset": true, "sessions_ended": ended})
}

// handlePlatformClearIPAllowlist: POST /api/v1/account/ip-allowlist/clear
// {tenant}. The platform operator's break-glass for a workspace whose own
// list shut its owners out (an office moved, a VPN changed): the list is
// emptied, and the workspace's audit log says the platform did it.
func (s *Server) handlePlatformClearIPAllowlist(w http.ResponseWriter, r *http.Request) {
	s.platformOp(w, r, "identity.ip_allowlist_clear", func(ctx context.Context, req platformRequest) (uuid.UUID, error) {
		return s.db.ClearIPAllowlist(ctx, req.Tenant)
	})
}

// --- Sessions: the owner's view ---------------------------------------------------

type tenantSessionEntry struct {
	sessionListEntry
	UserID     string `json:"user_id"`
	Email      string `json:"email"`
	AuthMethod string `json:"auth_method,omitempty"`
}

// listTenantSessions answers GET /api/v1/sessions?all=1: every live session
// in the workspace, for owners and admins.
func (s *Server) listTenantSessions(w http.ResponseWriter, r *http.Request, p tenancy.Principal) {
	if !p.IsAdmin() {
		writeError(w, r, http.StatusForbidden, "only owners and admins can see everyone's sessions")
		return
	}
	sessions, err := s.db.ListTenantSessions(r.Context(), p.TenantID, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]tenantSessionEntry, len(sessions))
	for i, sess := range sessions {
		out[i] = tenantSessionEntry{
			sessionListEntry: sessionListEntry{
				ID: sess.ID.String(), CreatedAt: sess.CreatedAt, ExpiresAt: sess.ExpiresAt,
				LastSeenAt: sess.LastSeenAt, UserAgent: sess.UserAgent, IP: sess.IP,
				Current: sess.ID == p.SessionID,
			},
			UserID: sess.UserID.String(), Email: sess.Email, AuthMethod: sess.AuthMethod,
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"sessions": out})
}

// revokeAnySession is the owner's and admin's revoke: any session in the
// workspace, an owner's only by an owner.
func (s *Server) revokeAnySession(w http.ResponseWriter, r *http.Request, p tenancy.Principal, id uuid.UUID) {
	userID, email, err := s.db.RevokeTenantSession(r.Context(), p.TenantID, id, p.Role == "owner", time.Now())
	switch {
	case err == nil:
	case errors.Is(err, store.ErrSessionInvalid):
		writeError(w, r, http.StatusNotFound, "session not found")
		return
	case errors.Is(err, store.ErrOwnerSession):
		writeError(w, r, http.StatusForbidden, "only an owner can end an owner's session")
		return
	default:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "session.revoke", "session", id.String(), map[string]any{
		"user_id": userID.String(), "email": email, "by_admin": userID != p.UserID,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true})
}

// workspaceSlug is the tenant's slug, which names its SAML endpoints.
func (s *Server) workspaceSlug(r *http.Request, tenantID uuid.UUID) (string, error) {
	a, err := s.db.TenantAccount(r.Context(), tenantID)
	if err != nil {
		return "", err
	}
	return a.Slug, nil
}

// identityRoutes registers everything in identity.go, mfa.go and saml.go.
func (s *Server) identityRoutes() {
	s.mux.Handle("GET /api/v1/security/identity", s.authenticated(s.handleGetIdentitySettings))
	s.mux.Handle("PUT /api/v1/security/identity", s.authenticated(s.handlePutIdentitySettings))
	s.mux.Handle("GET /api/v1/security/mfa-coverage", s.authenticated(s.handleMFACoverage))
	s.mux.Handle("GET /api/v1/security/recovery-code", s.authenticated(s.handleGetRecoveryCode))
	s.mux.Handle("POST /api/v1/security/recovery-code", s.authenticated(s.handleMintRecoveryCode))
	s.mux.Handle("DELETE /api/v1/users/{id}/mfa", s.authenticated(s.handleResetUserMFA))
	s.mux.HandleFunc("POST /api/v1/account/ip-allowlist/clear", s.handlePlatformClearIPAllowlist)

	s.mux.Handle("GET /api/v1/me/mfa", s.authenticated(s.handleGetMyMFA))
	s.mux.Handle("POST /api/v1/me/mfa/totp/enroll", s.authenticated(s.handleEnrollTOTP))
	s.mux.Handle("POST /api/v1/me/mfa/totp/confirm", s.authenticated(s.handleConfirmTOTP))
	s.mux.Handle("POST /api/v1/me/recovery-codes", s.authenticated(s.handleMintUserRecoveryCodes))
	s.mux.Handle("DELETE /api/v1/me/mfa/totp", s.authenticated(s.handleDeleteTOTP))
	s.mux.Handle("POST /api/v1/me/mfa/verify", s.authenticated(s.handleVerifyMFA))
	s.mux.Handle("POST /api/v1/me/mfa/passkey/begin", s.authenticated(s.handleBeginPasskeyVerify))
	s.mux.Handle("POST /api/v1/me/mfa/passkey/finish", s.authenticated(s.handleFinishPasskeyVerify))
	s.mux.Handle("POST /api/v1/me/passkeys/register/begin", s.authenticated(s.handleBeginPasskeyRegistration))
	s.mux.Handle("POST /api/v1/me/passkeys/register/finish", s.authenticated(s.handleFinishPasskeyRegistration))
	s.mux.Handle("DELETE /api/v1/me/passkeys/{id}", s.authenticated(s.handleDeletePasskey))
	s.mux.HandleFunc("POST /api/v1/auth/passkey/begin", s.handleBeginPasskeySignIn)
	s.mux.HandleFunc("POST /api/v1/auth/passkey/finish", s.handleFinishPasskeySignIn)

	s.mux.HandleFunc("GET /api/v1/auth/saml/start", s.handleSAMLStart)
	s.mux.HandleFunc("POST /api/v1/auth/saml/{slug}/acs", s.handleSAMLACS)
	s.mux.HandleFunc("GET /api/v1/auth/saml/{slug}/metadata", s.handleSAMLMetadata)
	s.mux.Handle("GET /api/v1/auth/saml/config", s.authenticated(s.handleGetSAMLConfig))
	s.mux.Handle("PUT /api/v1/auth/saml/config", s.authenticated(s.handlePutSAMLConfig))
	s.mux.Handle("DELETE /api/v1/auth/saml/config", s.authenticated(s.handleDeleteSAMLConfig))
}
