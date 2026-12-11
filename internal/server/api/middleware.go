package api

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/telemetry"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

type requestIDKey struct{}

// BackgroundHeader marks a console request made with nobody at the
// keyboard -- a poll -- so it does not slide the idle timeout.
const BackgroundHeader = "X-DSS-Background"

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-Id")
		if id == "" {
			id = store.NewID().String()
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))
	})
}

func RequestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				log.Error("panic serving request",
					"panic", v,
					"method", r.Method,
					"path", r.URL.Path,
					"request_id", RequestIDFrom(r.Context()))
				telemetry.CapturePanic(v, r.Pattern, RequestIDFrom(r.Context()))
				writeError(w, r, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// hsts sets the Strict-Transport-Security header when maxAge is greater than
// zero. A value of zero or less disables the header, which is the right
// behaviour for a deployment that terminates TLS upstream.
func hsts(next http.Handler, maxAge int) http.Handler {
	if maxAge <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age="+strconv.Itoa(maxAge))
		next.ServeHTTP(w, r)
	})
}

// authenticated wraps a handler so it only runs with a valid principal.
//
// Two credentials are accepted and they have different threat models:
//
//   - A session cookie, used by the console. Sent automatically by the browser,
//     so it needs CSRF protection on anything that changes state.
//   - A bearer token, used by scripts and integrations. Never sent
//     automatically, so no CSRF check applies.
//
// This is the only place a tenant enters a console request. A failure is a 401
// and the handler never runs; there is no anonymous path that reaches the store.
func (s *Server) authenticate(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if session, ok := s.sessionFromRequest(r); ok {
			if !sameOriginRequest(r) {
				// A state-changing request carrying an ambient cookie from
				// somewhere else on the web. Refuse before the handler runs.
				s.log.Warn("cross-origin request rejected",
					"path", r.URL.Path, "origin", r.Header.Get("Origin"))
				writeError(w, r, http.StatusForbidden, "cross-origin request refused")
				return
			}

			// The workspace's IP allow-list, from the same lookup. A session
			// minted with the SSO recovery code is the break-glass path and
			// is not held to it: it is how an owner gets back in when the
			// network moved under a saved list.
			if !session.BreakGlass && !ipAllowed(session.IPAllowlist, clientIP(r)) {
				s.refuseIP(w, r, session.TenantID)
				return
			}

			// Activity is recorded so the console can show a session list,
			// and slides the idle timeout -- unless the console marked the
			// request as background (a poll with nobody at the keyboard), in
			// which case the idle clock keeps running. See LookupSession.
			touch := s.db.TouchSession
			if r.Header.Get(BackgroundHeader) == "1" {
				touch = s.db.TouchSessionSeen
			}
			go func(ctx context.Context) {
				if err := touch(ctx, session.TenantID, session.SessionID, time.Now()); err != nil {
					// Not the request's failure, but a session whose activity
					// is not recorded idles out under its user, so it is
					// logged -- at most once a minute, with how many were
					// not, so a store outage does not flood the log.
					if ok, dropped := s.touchFailures.allow(time.Now()); ok {
						s.log.Warn("could not record session activity", "err", err,
							"tenant", session.TenantID, "suppressed_since_last", dropped)
					}
				}
			}(context.WithoutCancel(r.Context()))

			principal := tenancy.Principal{
				UserID: session.UserID, TenantID: session.TenantID,
				Email: session.Email, Role: session.Role,
				MayViewEvidence:  session.MayViewEvidence,
				SessionID:        session.SessionID,
				SessionExpiresAt: session.ExpiresAt,
				BreakGlass:       session.BreakGlass,
				Partner:          session.Partner,
				AuthMethod:       session.AuthMethod,
				MFAAt:            session.MFAAt,
				MFAMethod:        session.MFAMethod,
				MFARequired:      session.HasFactor || store.MFARequiredFor(session.MFAPolicy, session.Role),
				IdleTimeout:      session.IdleTimeout,
			}
			if !s.checkAPIRateLimit(w, r, principal) {
				return
			}
			// A session that owes a second factor reaches only enrolment,
			// verification and the way out until it has proven one.
			if !principal.MFASatisfied() && !mfaExempt(r.Method, r.URL.Path) {
				writeErrorCode(w, r, http.StatusForbidden, "mfa_required",
					"Confirm your second factor to continue.", nil)
				return
			}
			if principal.Partner && partnerRefused(r.Method, r.URL.Path) {
				writeError(w, r, http.StatusForbidden,
					"a partner cannot do this in a customer's workspace: it would outlive the partner's access")
				return
			}
			r = r.WithContext(withStepUpSlot(r.Context()))
			s.serveAuthenticated(w, r, principal, next)
			return
		}

		token, ok := bearerToken(r)
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "not signed in")
			return
		}

		// A service-account token is checked against the database directly,
		// the same way a session cookie is above and for the same reason:
		// it is a database-backed, individually revocable credential, not
		// something the pluggable TokenVerifier (dev shim today, an OIDC
		// bearer flow tomorrow) has any business deciding the validity of.
		// The prefix check is free and happens before any database round
		// trip, so a token clearly not ours does not cost a query.
		if strings.HasPrefix(token, pki.ServiceAccountTokenPrefix) {
			sa, err := s.db.LookupServiceAccountToken(r.Context(), pki.HashToken(token), time.Now())
			if err != nil {
				s.log.Debug("service account authentication failed",
					"err", err, "request_id", RequestIDFrom(r.Context()))
				writeError(w, r, http.StatusUnauthorized, "invalid credentials")
				return
			}
			// Count this key's call by how it was answered, whatever
			// answers it from here on: IP refusal, rate limit, scope, or
			// the handler (gaps_p9_apiusage.go, GC9).
			uw := &usageWriter{ResponseWriter: w, status: http.StatusOK}
			w = uw
			defer s.recordAPIKeyCall(r, sa.TenantID, sa.TokenID, uw)
			if !s.bearerIPAllowed(r.Context(), sa.TenantID, clientIP(r)) {
				s.refuseIP(w, r, sa.TenantID)
				return
			}
			go s.db.TouchServiceAccountToken(context.WithoutCancel(r.Context()), sa.TenantID, sa.TokenID, time.Now())

			principal := tenancy.Principal{
				UserID: sa.UserID, TenantID: sa.TenantID, Email: sa.Email,
				Role: sa.Role, MayViewEvidence: sa.MayViewEvidence,
				ServiceAccountTokenID: sa.TokenID,
				Scopes:                sa.Scopes,
			}
			if sa.MintedBy != nil {
				principal.TokenMintedBy = *sa.MintedBy
			}
			if !s.checkAPIRateLimit(w, r, principal) {
				return
			}
			// The workspace's daily API call quota (0534), on integration
			// traffic only: API keys and OAuth clients' access tokens.
			if !s.checkAPIQuota(w, r, sa.TenantID) {
				return
			}
			// A scoped key is refused here, before the handler, on the
			// method and path alone -- the handler's own role check still
			// runs after, so a scope never adds access, only removes it.
			// After the rate limit so a key probing for what it may reach
			// spends its own budget doing so. See requiredScope.
			if !scopeAllows(sa.Scopes, r.Method, r.URL.Path) {
				s.log.Debug("service account token refused by scope",
					"token_id", sa.TokenID, "method", r.Method, "path", r.URL.Path,
					"request_id", RequestIDFrom(r.Context()))
				writeError(w, r, http.StatusForbidden, "token scope does not allow this")
				return
			}
			s.serveAuthenticated(w, r, principal, next)
			return
		}

		principal, err := s.auth.Verify(r.Context(), token)
		if err != nil || !principal.Valid() {
			// Deliberately uninformative to the caller: distinguishing
			// "unknown token" from "disabled user" is a probing oracle.
			s.log.Debug("authentication failed",
				"err", err, "request_id", RequestIDFrom(r.Context()))
			writeError(w, r, http.StatusUnauthorized, "invalid credentials")
			return
		}
		if !s.bearerIPAllowed(r.Context(), principal.TenantID, clientIP(r)) {
			s.refuseIP(w, r, principal.TenantID)
			return
		}
		if !s.checkAPIRateLimit(w, r, principal) {
			return
		}

		// The account state (trial, dunning, suspension) is applied last,
		// once the principal is known -- see serveAuthenticated.
		s.serveAuthenticated(w, r, principal, next)
	})
}

// sameOriginRequest guards cookie-authenticated state changes.
//
// Safe methods are always allowed. For the rest, Sec-Fetch-Site is the modern
// answer and browsers set it themselves, so it cannot be forged by page script;
// Origin is the fallback for anything that does not send it. A request with
// neither header is not a browser, and a non-browser has no ambient cookie to
// abuse -- but it also cannot be distinguished from a stripped one, so it is
// refused rather than assumed friendly.
func sameOriginRequest(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}

	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "same-site", "cross-site":
		return false
	}

	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Host, r.Host)
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", false
	}
	scheme, token, found := strings.Cut(h, " ")
	if !found || !strings.EqualFold(scheme, "bearer") || token == "" {
		return "", false
	}
	return token, true
}
