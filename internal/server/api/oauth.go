package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// OAuth 2.0 client credentials for API clients (PRD 20, 0535), alongside
// API keys.
//
//	GET  /api/v1/oauth/clients               (owner, admin)
//	POST /api/v1/oauth/clients               {name, scopes, token_ttl_seconds} -> the client and its secret, once
//	POST /api/v1/oauth/clients/{id}/rotate   {grace_hours: 0-24} -> a new secret; the old one works for the grace
//	POST /api/v1/oauth/clients/{id}/revoke   the client and every live access token it minted
//	POST /api/v1/oauth/token                 RFC 6749 4.4: grant_type=client_credentials, client
//	                                         authentication by HTTP Basic or client_id/client_secret
//	                                         in the form, optional scope (a subset of the client's)
//
// A client's scopes are the API-key scopes (apiKeyScopes) and mean the same
// thing: they narrow what the client's service account may do, never widen
// it, and the account's role is the smallest one the scopes need
// (apiKeyRole) -- an Admin-level one waits for a second person exactly as an
// API key's does (holdAPIKeyAccount). An access token is an ordinary
// service-account token on that account that expires in minutes, so the
// bearer path, scope check, usage count, IP allow-list, API quota and
// revocation are the ones API keys already go through.

// oauthSecretPrefix marks a client secret for secret scanners, distinct
// from the access tokens it is exchanged for.
const oauthSecretPrefix = "dsdlp_ocs_"

const (
	oauthDefaultTTL = 15 * time.Minute
	oauthMaxGrace   = 24 * time.Hour
)

func newOAuthClientID() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "dsoc_" + string(b), nil
}

type createOAuthClientBody struct {
	Name            string   `json:"name"`
	Scopes          []string `json:"scopes"`
	TokenTTLSeconds int      `json:"token_ttl_seconds"`
}

func (s *Server) handleListOAuthClients(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	cs, err := s.db.ListOAuthClients(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"clients": cs, "scopes": apiKeyScopes, "token_path": "/api/v1/oauth/token"})
}

func (s *Server) handleCreateOAuthClient(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var b createOAuthClientBody
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 80 {
		writeError(w, r, http.StatusBadRequest, "a name of 1-80 characters is required")
		return
	}
	if len(b.Scopes) == 0 {
		writeError(w, r, http.StatusBadRequest, "at least one scope is required")
		return
	}
	var scopes []string
	for _, sc := range b.Scopes {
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
	ttl := b.TokenTTLSeconds
	if ttl == 0 {
		ttl = int(oauthDefaultTTL / time.Second)
	}
	if ttl < 60 || ttl > 3600 {
		writeError(w, r, http.StatusBadRequest, "token_ttl_seconds must be 60-3600: access tokens are short-lived by design")
		return
	}
	role := apiKeyRole(scopes)
	if adminRole(role) && !replaying(r.Context()) {
		if s.holdAPIKeyAccount(w, r, p, b.Name, role) {
			return
		}
	}
	account, err := s.db.EnsureAPIKeyAccount(r.Context(), p.TenantID, b.Name, apiKeyAccountEmail(b.Name), role)
	if errors.Is(err, store.ErrAPIKeyAccountMismatch) {
		writeError(w, r, http.StatusConflict, "that name already belongs to a service account with a different access level or one that is disabled; pick another name")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	clientID, err := newOAuthClientID()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	secret, hash, err := pki.NewToken(oauthSecretPrefix)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var c store.OAuthClient
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		by := p.UserID
		var err error
		c, err = s.db.CreateOAuthClientTx(ctx, tx, store.OAuthClient{
			TenantID: p.TenantID, ClientID: clientID, Name: b.Name, ServiceAccountID: account.ID,
			Scopes: scopes, TokenTTLSeconds: ttl, CreatedBy: &by,
		}, hash)
		if err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "oauth_client.create", "oauth_client", c.ID.String(), map[string]any{
			"client_id": clientID, "name": b.Name, "scopes": scopes, "role": role,
			"token_ttl_seconds": ttl, "service_account_id": account.ID.String(),
			"secret": pki.RedactToken(secret, oauthSecretPrefix),
		})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c.Role = role
	writeJSON(w, r, http.StatusCreated, map[string]any{
		// Shown here and never again, like every other secret this server mints.
		"client": c, "client_secret": secret,
	})
}

func (s *Server) handleRotateOAuthClient(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed client id")
		return
	}
	var b struct {
		GraceHours int `json:"grace_hours"`
	}
	_ = decodeJSON(w, r, &b)
	if b.GraceHours < 0 || time.Duration(b.GraceHours)*time.Hour > oauthMaxGrace {
		writeError(w, r, http.StatusBadRequest, "grace_hours must be 0-24")
		return
	}
	secret, hash, err := pki.NewToken(oauthSecretPrefix)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now()
	var grace *time.Time
	if b.GraceHours > 0 {
		t := now.Add(time.Duration(b.GraceHours) * time.Hour)
		grace = &t
	}
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.RotateOAuthClientSecretTx(ctx, tx, id, hash, grace, now); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "oauth_client.rotate", "oauth_client", id.String(), map[string]any{
			"grace_hours": b.GraceHours, "secret": pki.RedactToken(secret, oauthSecretPrefix),
		})
	})
	if errors.Is(err, store.ErrOAuthClientNotFound) {
		writeError(w, r, http.StatusNotFound, "no such live client")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"client_secret": secret, "previous_secret_valid_until": grace})
}

func (s *Server) handleRevokeOAuthClient(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed client id")
		return
	}
	var ended int
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if ended, err = s.db.RevokeOAuthClientTx(ctx, tx, id, time.Now()); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "oauth_client.revoke", "oauth_client", id.String(), map[string]any{
			"access_tokens_ended": ended,
		})
	})
	if errors.Is(err, store.ErrOAuthClientNotFound) {
		writeError(w, r, http.StatusNotFound, "no such live client")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true, "access_tokens_ended": ended})
}

// oauthError answers in RFC 6749 5.2's shape.
func oauthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="dssone"`)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if !s.checkAttemptBudget(w, r, "oauth-token:"+clientIP(r), time.Minute, 120) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "the body must be application/x-www-form-urlencoded")
		return
	}
	if r.PostForm.Get("grant_type") != "client_credentials" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "only client_credentials is supported")
		return
	}
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	id, secret = strings.TrimSpace(id), strings.TrimSpace(secret)
	if id == "" || secret == "" {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication is required")
		return
	}
	if !s.checkAttemptBudget(w, r, "oauth-client:"+id, time.Minute, 60) {
		return
	}
	now := time.Now()
	c, err := s.db.AuthenticateOAuthClient(r.Context(), id, pki.HashToken(secret), now)
	if errors.Is(err, store.ErrOAuthClientInvalid) {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "unknown client, revoked client or wrong secret")
		return
	}
	if err != nil {
		s.log.Error("oauth token: client lookup", "err", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "try again")
		return
	}
	// The same IP allow-list as every bearer credential of the workspace.
	if !s.bearerIPAllowed(r.Context(), c.TenantID, clientIP(r)) {
		oauthError(w, http.StatusForbidden, "access_denied", "this address is not on the workspace's allow-list")
		return
	}
	scopes := c.Scopes
	if want := strings.Fields(r.PostForm.Get("scope")); len(want) > 0 {
		scopes = nil
		for _, sc := range want {
			if !slices.Contains(c.Scopes, sc) {
				oauthError(w, http.StatusBadRequest, "invalid_scope", "the client is not registered for "+sc)
				return
			}
			if !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
	}
	plaintext, hash, err := pki.NewServiceAccountToken()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "try again")
		return
	}
	body := strings.TrimPrefix(plaintext, pki.ServiceAccountTokenPrefix)
	expires := now.Add(time.Duration(c.TokenTTLSeconds) * time.Second)
	err = s.db.InTenant(r.Context(), c.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := s.db.MintOAuthAccessTokenTx(ctx, tx, c, hash, body[:8], scopes, expires, now); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{
			"client_id": c.ClientID, "scopes": scopes, "expires_at": expires, "ip": clientIP(r),
			"token": pki.RedactToken(plaintext, pki.ServiceAccountTokenPrefix),
		})
		sa := c.ServiceAccountID
		_, err = s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
			TenantID: c.TenantID, ActorID: &sa, ActorEmail: "oauth:" + c.ClientID,
			Action: "oauth.token", TargetType: "oauth_client", TargetID: c.ID.String(), Detail: detail,
		})
		return err
	})
	if err != nil {
		s.log.Error("oauth token: mint", "err", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "try again")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": plaintext, "token_type": "Bearer",
		"expires_in": c.TokenTTLSeconds, "scope": strings.Join(scopes, " "),
	})
}
