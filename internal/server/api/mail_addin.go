package api

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/mailcheck"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	outlookaddin "github.com/dataspace-security/dssone/web/outlook-addin"
)

// The DSS ONE Outlook add-in: the endpoint it posts messages to, the token
// it authenticates with, and the files it is served from.
//
//	POST   /api/v1/mail/check               the add-in's on-send check (add-in token)
//	GET    /api/v1/mail/addin               the tenant's token, as the console shows it
//	POST   /api/v1/mail/addin/token         issue (or rotate) the token; returns it once, with the manifest
//	DELETE /api/v1/mail/addin/token         revoke it
//	GET    /api/v1/mail/addin/assets/{name} the add-in's pages, script and icons (public)
//
// The token is scoped to /api/v1/mail/check and nothing else: it is checked
// here, by its own prefix and table, and never by the console's authenticate,
// so it cannot reach any other route. It is not a secret from the tenant's
// own staff -- it is in the manifest every mailbox loads -- and what it can do
// is bounded accordingly: submit a message for checking, which records at
// most an event in the tenant's own console, and learn the verdict for it.
// The mailbox a check names is the caller's word, so that event never names
// it as its user (internal/server/mailcheck), and each token's checks are
// rate limited (checkMailRateLimit).

// MailAddinTokenPrefix marks an add-in token, scanner-detectable and distinct
// from every other credential the server mints.
const MailAddinTokenPrefix = "dsdlp_mail_"

// tokenParam is what a served add-in file accepts as ?k=: an add-in token's
// shape and nothing else, so it can be written into a script safely.
var tokenParam = regexp.MustCompile(`^dsdlp_mail_[A-Z2-7]{16,64}$`)

func (s *Server) mailRoutes() {
	s.mux.HandleFunc("POST /api/v1/mail/check", s.handleMailCheck)
	s.mux.HandleFunc("OPTIONS /api/v1/mail/check", s.handleMailCheckPreflight)
	s.mux.HandleFunc("GET /api/v1/mail/addin/assets/{name...}", s.handleMailAddinAsset)
	s.mux.Handle("GET /api/v1/mail/addin", s.authenticated(s.handleGetMailAddin))
	s.mux.Handle("POST /api/v1/mail/addin/token", s.authenticated(s.handleIssueMailAddinToken))
	s.mux.Handle("DELETE /api/v1/mail/addin/token", s.authenticated(s.handleRevokeMailAddinToken))
}

// mailCORS allows the add-in's JavaScript-only runtime (classic Outlook on
// Windows), which is not served from this origin, to post. Bearer-token
// only: no cookie is ever accepted on this route, so a permissive origin
// lends nothing to a page that is not the add-in.
func mailCORS(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
	h.Set("Access-Control-Max-Age", "600")
}

func (s *Server) handleMailCheckPreflight(w http.ResponseWriter, r *http.Request) {
	mailCORS(w)
	w.WriteHeader(http.StatusNoContent)
}

// handleMailCheck is the add-in's on-send check. See internal/server/mailcheck.
func (s *Server) handleMailCheck(w http.ResponseWriter, r *http.Request) {
	mailCORS(w)
	if s.mail == nil {
		writeError(w, r, http.StatusServiceUnavailable, "the mail add-in is not available on this server")
		return
	}
	token, ok := bearerToken(r)
	if !ok || !strings.HasPrefix(token, MailAddinTokenPrefix) {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	who, err := s.db.LookupMailAddinToken(r.Context(), pki.HashToken(token))
	if err != nil {
		if !errors.Is(err, store.ErrNoMailAddinToken) {
			s.log.Warn("mail add-in token lookup failed", "err", err, "request_id", RequestIDFrom(r.Context()))
		}
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	go s.db.TouchMailAddinToken(context.WithoutCancel(r.Context()), who.TenantID, who.TokenID, time.Now())
	if !s.checkMailRateLimit(w, r, who.TokenID, who.TenantID) {
		return
	}

	var req mailcheck.Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, mailcheck.MaxRequestBytes)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	out, err := s.mail.Check(r.Context(), who, req)
	switch {
	case errors.Is(err, mailcheck.ErrInvalid):
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, mailcheck.ErrTooMany):
		w.Header().Set("Retry-After", "2")
		writeError(w, r, http.StatusTooManyRequests, "too many checks in flight")
		return
	case err != nil && out.Verdict == "":
		s.fail(w, r, err)
		return
	case err != nil:
		// Decided, but not recorded: the answer stands and the gap is logged.
		s.log.Warn("mail check could not be recorded", "err", err, "tenant", who.TenantID,
			"request_id", RequestIDFrom(r.Context()))
	}
	writeJSON(w, r, http.StatusOK, out)
}

// mailAddinView is the console's view of the tenant's add-in.
type mailAddinView struct {
	// Token is the live token, or null when none is issued.
	Token *store.MailAddinToken `json:"token"`
	// Origin is where the add-in is served from and posts to: the console's
	// public origin (-base-url). Empty when the server has none configured,
	// in which case no manifest can be made.
	Origin string `json:"origin"`
}

func (s *Server) handleGetMailAddin(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	tok, err := s.db.CurrentMailAddinToken(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, mailAddinView{Token: tok, Origin: s.mailOrigin()})
}

// handleIssueMailAddinToken issues the tenant's add-in token, revoking the one
// it replaces. The token is in the answer once, filled into the manifest an
// administrator deploys; it is not stored and cannot be read back. Rotating
// means deploying the new manifest: the old one stops checking mail (and
// fails open) the moment this returns.
func (s *Server) handleIssueMailAddinToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	origin := s.mailOrigin()
	if origin == "" {
		writeError(w, r, http.StatusConflict,
			"this server has no public address (-base-url), so an add-in manifest cannot point at it")
		return
	}
	plaintext, hash, err := pki.NewToken(MailAddinTokenPrefix)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	hint := strings.TrimPrefix(plaintext, MailAddinTokenPrefix)[:6]
	by := p.UserID
	tok, err := s.db.IssueMailAddinToken(r.Context(), p.TenantID, &by, hash, hint)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mail_addin.token_issue", "mail_addin_token", tok.ID.String(), map[string]any{
		"hint": hint,
	})
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"token":    tok,
		"secret":   plaintext,
		"manifest": MailAddinManifest(origin, plaintext),
	})
}

func (s *Server) handleRevokeMailAddinToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	by := p.UserID
	revoked, err := s.db.RevokeMailAddinToken(r.Context(), p.TenantID, &by)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !revoked {
		writeError(w, r, http.StatusNotFound, "no add-in token is issued")
		return
	}
	s.auditOn(r, p, "mail_addin.token_revoke", "tenant", p.TenantID.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

// mailOrigin is the console's bare public origin, or "".
func (s *Server) mailOrigin() string {
	u, err := url.Parse(strings.TrimSpace(s.consoleBase))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// MailAddinManifest fills the manifest template for one origin and token.
// Both are checked shapes -- an origin from configuration, a token this
// server minted -- so the substitution cannot put markup into the XML.
func MailAddinManifest(origin, token string) string {
	return strings.NewReplacer("{{ORIGIN}}", origin, "{{TOKEN}}", token).Replace(outlookaddin.Manifest)
}

// handleMailAddinAsset serves the add-in's files. Public, like any web page:
// they hold no tenant data. The token an add-in page is loaded with (?k=)
// is written into the script it loads, and into the page's own reference
// to that script, so the on-send handler can authenticate; anything that
// is not shaped like a token is dropped, never written.
func (s *Server) handleMailAddinAsset(w http.ResponseWriter, r *http.Request) {
	name := path.Clean("/" + r.PathValue("name"))[1:]
	if path.Ext(name) == ".png" {
		// The icons sit in assets/ beside the pages.
		name = "assets/" + path.Base(name)
	}
	body, err := fs.ReadFile(outlookaddin.Files, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	k := r.URL.Query().Get("k")
	if !tokenParam.MatchString(k) {
		k = ""
	}
	ext := path.Ext(name)
	switch ext {
	case ".html":
		body = []byte(strings.ReplaceAll(string(body), "{{K}}", k))
	case ".js":
		if name == "launchevent.js" {
			cfg, _ := json.Marshal(map[string]string{"token": k, "origin": s.mailOrigin()})
			body = append([]byte("var DSSONE_CONFIG = "+string(cfg)+";\n"), body...)
		}
	}
	ctype := mime.TypeByExtension(ext)
	if ext == ".js" {
		ctype = "text/javascript; charset=utf-8"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// A page carrying a token is not cached by anything in between.
	w.Header().Set("Cache-Control", "no-store")
	// The JavaScript-only runtime loads the script from Outlook, not from
	// this origin.
	if ext == ".js" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	_, _ = w.Write(body) // #nosec G705 -- a static add-in asset served with a fixed content type and nosniff
}
