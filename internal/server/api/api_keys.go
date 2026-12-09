package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// apiKeyScopes is the whole vocabulary a key can be scoped to, in the order
// the console lists them. Small on purpose: each names one surface of the
// API a script plausibly needs on its own, and nothing finer. A scope only
// ever narrows what the service account's role already allows -- see
// requiredScope.
var apiKeyScopes = []string{
	"events:read",
	"incidents:read",
	"incidents:write",
	"devices:read",
	"policies:read",
	"policies:write",
	// scim is user provisioning from an identity provider (scim.go).
	"scim",
	// patch:intake is a connected acquisition host pushing signed patch
	// bundles (POST /api/v1/patch/bundles, patch.go) and nothing else.
	"patch:intake",
	// siem:inbound is a SIEM or SOAR posting back to one endpoint
	// (POST /api/v1/siem-inbound/{name}, siem_inbound.go): incident updates,
	// alerts, isolate/release and indicators, each still checked against the
	// key's role.
	siemInboundScope,
	// stream:read pulls an event stream (stream.go, PRD 20): its SSE, its
	// JSON pages and its acknowledgements, nothing else. A stream can carry
	// the audit log, so the account behind it is Admin-level (apiKeyRole).
	streamReadScope,
}

const streamReadScope = "stream:read"

// scopeProtectionDisable is the one capability that lets a service-account
// token take protection off the fleet: engage the emergency stop, switch
// tamper protection off, or reveal a device's uninstall code. A console
// session does those only behind step-up; a token has no second factor to
// give, so it reaches them only when it is an owner-role token minted
// carrying this scope (handleCreateServiceAccountToken: the owner, behind
// step-up) -- never by role alone, and never on an admin-role token
// (requireProtectionStepUp).
//
// Not in apiKeyScopes: an API key's account is admin or analyst (apiKeyRole),
// and this scope means nothing below owner.
const scopeProtectionDisable = "protection:disable"

// validServiceAccountTokenScope reports whether a token minted on a service
// account directly may carry sc: any API-key scope, or the protection one.
func validServiceAccountTokenScope(sc string) bool {
	return sc == scopeProtectionDisable || slices.Contains(apiKeyScopes, sc)
}

// isUninstallCodePath matches POST /api/v1/devices/{id}/uninstall-code.
func isUninstallCodePath(path string) bool {
	rest, ok := strings.CutPrefix(path, "/api/v1/devices/")
	if !ok {
		return false
	}
	id, tail, ok := strings.Cut(rest, "/")
	return ok && id != "" && tail == "uninstall-code"
}

// requiredScope maps a request to the scope a scoped token must hold to
// make it. The second result is false when no scope covers the request at
// all, which for a scoped token means 403: a key scoped to anything is
// scoped away from everything else, including the tenant, user, session and
// audit endpoints that no script-shaped scope names.
//
// Prefix matching is on the path segment, so /api/v1/devices covers
// /api/v1/devices/{id}/retire but not /api/v1/device-groups. Read scopes
// cover only safe methods: a GET-only surface such as events has no write
// scope, and a scoped token sending a POST there is refused rather than
// waved through on the strength of a read scope.
func requiredScope(method, path string) (string, bool) {
	read := method == http.MethodGet || method == http.MethodHead
	under := func(prefix string) bool {
		return path == prefix || strings.HasPrefix(path, prefix+"/")
	}
	switch {
	case path == "/api/v1/enforcement", path == "/api/v1/security/agent", isUninstallCodePath(path):
		// The emergency stop, the tamper switch and the uninstall code. The
		// scope lets a token reach these paths at all; the handler still
		// insists the token be owner-role and hold it (requireProtectionStepUp).
		return scopeProtectionDisable, true
	case under("/api/v1/siem-inbound"):
		return siemInboundScope, method == http.MethodPost
	case under("/api/v1/stream/consumers"):
		// Reading a consumer and acknowledging it; creating, pausing and
		// deleting consumers is the console's.
		return streamReadScope, read || (method == http.MethodPost && strings.HasSuffix(path, "/ack"))
	case under("/api/v1/events"):
		return "events:read", read
	case under("/api/v1/incidents"):
		if read {
			return "incidents:read", true
		}
		return "incidents:write", true
	case under("/api/v1/devices"):
		return "devices:read", read
	case under("/scim/v2"):
		return "scim", true
	case path == "/api/v1/patch/bundles", path == "/api/v1/patch/kev", path == "/api/v1/patch/held":
		// Signed bundles and the CISA KEV feed arrive the same way.
		return "patch:intake", method == http.MethodPost
	case under("/api/v1/policies"), under("/api/v1/bundles"), under("/api/v1/device-control"):
		if read {
			return "policies:read", true
		}
		return "policies:write", true
	}
	return "", false
}

// siemInboundScopeAlone refuses siem:inbound beside any other scope. It
// needs an Admin-level account (apiKeyRole), and a role is per account, so a
// mixed key would carry that level onto the other scopes' paths.
func siemInboundScopeAlone(scopes []string) string {
	if slices.Contains(scopes, siemInboundScope) && len(scopes) > 1 {
		return "siem:inbound cannot be combined with other scopes; mint a separate key"
	}
	return ""
}

// scopeAllows reports whether a token holding `scopes` may make the request.
// No scopes is a legacy token: everything its role allows.
func scopeAllows(scopes []string, method, path string) bool {
	if len(scopes) == 0 {
		return true
	}
	need, ok := requiredScope(method, path)
	return ok && slices.Contains(scopes, need)
}

// apiKeyRole is the role the service account behind a key gets. Scopes
// subtract from a role, never add to it, so the role has to be the smallest
// one that can do everything the scopes name: policies:write is an
// administrative act (handleCreatePolicy is requireAdmin) and needs admin;
// every other scope is within what an analyst may do.
func apiKeyRole(scopes []string) string {
	// Provisioning users is an administrative act, like writing policy, and
	// so is submitting patch bundles for intake (owner/admin only).
	if slices.Contains(scopes, "policies:write") || slices.Contains(scopes, "scim") || slices.Contains(scopes, "patch:intake") ||
		slices.Contains(scopes, siemInboundScope) || slices.Contains(scopes, streamReadScope) {
		return "admin"
	}
	return "analyst"
}

// apiKeyAccountEmail folds a key name into the per-tenant-unique email the
// users table identifies an account by. A fixed reserved-looking domain so
// the account can never collide with a human's, and so it reads as what it
// is on the Settings page's service-account list.
func apiKeyAccountEmail(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String() + "@api-keys.invalid"
}

type createAPIKeyRequest struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
	// ExpiresInDays is 0 for "never", which only an owner may ask for, and
	// at most 400 otherwise -- the same ceiling maxServiceAccountTokenLifetime
	// gives every other service-account token.
	ExpiresInDays int `json:"expires_in_days"`
}

type apiKeyRow struct {
	ID               uuid.UUID  `json:"id"`
	Name             string     `json:"name"`
	Prefix           string     `json:"prefix"`
	Scopes           []string   `json:"scopes"`
	Role             string     `json:"role"`
	ServiceAccountID uuid.UUID  `json:"service_account_id"`
	LastUsedAt       *time.Time `json:"last_used_at"`
	ExpiresAt        *time.Time `json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at"`
	CreatedBy        *uuid.UUID `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	Usable           bool       `json:"usable"`
}

func toAPIKeyRow(k store.APIKey, now time.Time) apiKeyRow {
	scopes := k.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return apiKeyRow{
		ID: k.ID, Name: k.Name, Prefix: k.Prefix, Scopes: scopes, Role: k.Role,
		ServiceAccountID: k.ServiceAccountID, LastUsedAt: k.LastUsedAt, ExpiresAt: k.ExpiresAt,
		RevokedAt: k.RevokedAt, CreatedBy: k.CreatedBy, CreatedAt: k.CreatedAt, Usable: k.Usable(now),
	}
}

// handleCreateAPIKey mints a scoped key: one service account per key name
// (created on first use, reused after), one token with the scopes asked
// for, and the plaintext returned here and never again.
func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}

	var req createAPIKeyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, r, http.StatusBadRequest, "name is required")
		return
	}
	if len(req.Name) > 80 {
		writeError(w, r, http.StatusBadRequest, "name is longer than 80 characters")
		return
	}
	if len(req.Scopes) == 0 {
		writeError(w, r, http.StatusBadRequest, "at least one scope is required")
		return
	}
	scopes := make([]string, 0, len(req.Scopes))
	for _, sc := range req.Scopes {
		if !slices.Contains(apiKeyScopes, sc) {
			writeError(w, r, http.StatusBadRequest, "unknown scope "+sc)
			return
		}
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	if msg := siemInboundScopeAlone(scopes); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}

	var expiresAt *time.Time
	switch {
	case req.ExpiresInDays < 0:
		writeError(w, r, http.StatusBadRequest, "expires_in_days must not be negative")
		return
	case req.ExpiresInDays == 0:
		if p.Role != "owner" {
			writeError(w, r, http.StatusForbidden, "only an owner can mint a key that never expires")
			return
		}
	case time.Duration(req.ExpiresInDays)*24*time.Hour > maxServiceAccountTokenLifetime:
		writeError(w, r, http.StatusBadRequest, "expires_in_days exceeds the 400 day maximum")
		return
	default:
		t := time.Now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}

	// M1: these scopes need an Admin-level account behind the key. Creating
	// one is an Admin grant, and waits for a second person when the
	// workspace asks for one; a key on an account that already exists at
	// that level is not a new grant and is minted as before. The token is
	// shown only to whoever mints it, so the approval creates the account
	// and the key is minted by asking again.
	if role := apiKeyRole(scopes); adminRole(role) && !replaying(r.Context()) {
		if s.holdAPIKeyAccount(w, r, p, req.Name, role) {
			return
		}
	}

	account, err := s.db.EnsureAPIKeyAccount(r.Context(), p.TenantID, req.Name, apiKeyAccountEmail(req.Name), apiKeyRole(scopes))
	if err != nil {
		if errors.Is(err, store.ErrAPIKeyAccountMismatch) {
			writeError(w, r, http.StatusConflict, "that name already belongs to a service account with a different access level or one that is disabled; pick another name")
			return
		}
		s.fail(w, r, err)
		return
	}

	plaintext, hash, err := pki.NewServiceAccountToken()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := strings.TrimPrefix(plaintext, pki.ServiceAccountTokenPrefix)
	prefix := body[:min(8, len(body))]

	// The minted credential and the audit row that records it commit in one
	// transaction, so a lost audit insert cannot leave a live token with no
	// record of who created it.
	var key store.APIKey
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		k, err := s.db.CreateAPIKeyTx(ctx, tx, p.TenantID, account.ID, hash, req.Name, prefix, scopes, expiresAt, &p.UserID)
		if err != nil {
			return err
		}
		key = k
		detail := map[string]any{
			"name":               key.Name,
			"scopes":             scopes,
			"prefix":             prefix,
			"service_account_id": account.ID.String(),
			"token":              pki.RedactToken(plaintext, pki.ServiceAccountTokenPrefix),
		}
		if expiresAt != nil {
			detail["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
		} else {
			detail["expires_at"] = nil
		}
		return s.auditInTx(ctx, tx, p, "api_key.create", "service_account_token", key.ID.String(), detail)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	key.Role = account.Role

	writeJSON(w, r, http.StatusCreated, map[string]any{
		// Returned here and never again, the same rule every other bearer
		// credential this server mints follows.
		"token": plaintext,
		"key":   toAPIKeyRow(key, time.Now()),
	})
}

// handleListAPIKeys is admin-only, unlike the service-account list it is
// built on: a key's prefix is enough to match it against a credential in a
// script, which is more than a role name is.
func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	keys, err := s.db.ListAPIKeys(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now()
	out := make([]apiKeyRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, toAPIKeyRow(k, now))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"keys": out, "scopes": apiKeyScopes})
}

// handleRevokeAPIKey takes one key out of use immediately. Scripts using it
// fail at once -- the console says exactly that before asking.
func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed key id")
		return
	}
	key, err := s.db.GetAPIKey(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The revocation and its audit row commit in one transaction: a lost
	// audit insert must not leave a disabled credential with no record of
	// who revoked it.
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.RevokeServiceAccountTokenTx(ctx, tx, id, time.Now()); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "api_key.revoke", "service_account_token", id.String(), map[string]any{
			"name": key.Name, "prefix": key.Prefix, "scopes": key.Scopes,
		})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true})
}

// handleAPIKeyLimits reports the throttle every authenticated call is
// subject to, from checkAPIRateLimit's own configuration.
//
// `observed` is null, and honestly so: the limiter keys its fixed-window
// counter on the calling principal (one bucket per user or key, see
// checkAPIRateLimit), and it exposes no read of a bucket without also
// counting a request against it. A per-workspace running total would be
// a new counter, not a view of this one, so the page shows the ceiling
// and says the live figure is not kept rather than showing the admin's
// own bucket as if it were the tenant's.
func (s *Server) handleAPIKeyLimits(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"requests": map[string]any{
			"limit":          s.apiRateLimitMaxFor(),
			"window_seconds": int(s.apiRateLimitWindowFor().Seconds()),
			"scope":          "per_caller",
			"observed":       nil,
			"note":           "The budget is per key or user, not per workspace, and the limiter keeps no readable running total.",
		},
	})
}

// holdAPIKeyAccount answers 202 when the key needs an Admin-level account
// that does not exist yet and the workspace wants a second person for
// Admin grants. It returns true when it has answered.
func (s *Server) holdAPIKeyAccount(w http.ResponseWriter, r *http.Request, p tenancy.Principal, name, role string) bool {
	held, err := s.adminGrantHeld(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if !held {
		return false
	}
	if _, found, err := s.db.ServiceAccountRoleByEmail(r.Context(), p.TenantID, apiKeyAccountEmail(name)); err != nil {
		s.fail(w, r, err)
		return true
	} else if found {
		// Already there: at this level the key is minted on it, at another
		// EnsureAPIKeyAccount refuses it, exactly as before.
		return false
	}
	body, _ := json.Marshal(map[string]string{"name": name, "role": role})
	summary := fmt.Sprintf("create the %s-level account behind API key %q", roleTitleBare(role), name)
	id, _, err := s.requestPlainReplay(r.Context(), p, replayParams{
		Route: "api_key.account", Plain: body, Summary: summary, Role: role,
	}, changeReason(r, summary))
	if err != nil {
		s.changeError(w, r, err)
		return true
	}
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"approval_id": id, "status": store.ChangeStatusPending, "action": store.ChangeActionRoleGrantAdmin,
		"message": "A key with these scopes acts as an Admin, and creating that Admin-level account needs another member of this workspace to approve it. " +
			"Nothing was created. Once they approve it in Change approvals, create the key again to get its token.",
	})
	return true
}
