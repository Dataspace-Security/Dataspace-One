// Package tenancy carries the authenticated principal, and with it the tenant,
// through a request.
//
// There is exactly one way a tenant enters this package: from an authenticated
// principal, via WithPrincipal, which only the authentication middleware calls.
// There is deliberately no constructor that takes a tenant id on its own, and no
// handler can name a tenant. If a customer id ever needs to appear in a URL, it
// is checked against the principal's tenant -- it never becomes the tenant.
package tenancy

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

var ErrNoPrincipal = errors.New("tenancy: request has no authenticated principal")

// Principal is the authenticated caller.
type Principal struct {
	UserID          uuid.UUID
	TenantID        uuid.UUID
	Email           string
	Role            string
	MayViewEvidence bool
	// SessionID is set when the caller authenticated with a console session
	// cookie, and is zero for a bearer credential. Sign-out needs it to revoke
	// the right session rather than every session the user has.
	SessionID uuid.UUID
	// SessionExpiresAt is when the console session named by SessionID ends,
	// and zero for a bearer credential. GET /api/v1/session reports it, so a
	// reloaded console is told the same expiry the sign-in response gave.
	SessionExpiresAt time.Time
	// ServiceAccountTokenID is set when the caller authenticated with a
	// service-account API token, and is zero otherwise. Revoking one token
	// among several a service account holds needs it, the same reason
	// SessionID exists.
	ServiceAccountTokenID uuid.UUID
	// Scopes are the API key's scopes when ServiceAccountTokenID is set
	// (nil for an unscoped key). Middleware already refuses a request no
	// scope covers; a handler that must insist on a scope (SCIM) reads it.
	Scopes []string
	// TokenMintedBy is the person who minted the service-account token, when
	// ServiceAccountTokenID is set and the minter is recorded; zero
	// otherwise. The two-person rule counts a request the token files as
	// that person's (changeapproval).
	TokenMintedBy uuid.UUID
	// BreakGlass is set when the session was issued through the SSO
	// recovery code rather than the identity provider. The one endpoint
	// that may only be called from such a session (the email-code fallback)
	// checks it; everything else treats the principal as the owner it is.
	BreakGlass bool
	// Partner is set for a partner user's session (store 0411): a partner's
	// staff member acting inside this customer. Acts that would outlive the
	// partner's access are refused to it (api.partnerRefused).
	Partner bool
	// ElevationGrantID is set for the duration of one request when the
	// caller holds an active time-boxed elevation grant (break_glass_grants,
	// FEAT-004). It is NOT the BreakGlass flag above: that one marks an SSO
	// recovery session. authz.go sets it from the elevation hook and auditOn
	// stamps it on every audit entry the request writes.
	ElevationGrantID uuid.UUID

	// The rest describe a console session's sign-in, and are zero for a
	// bearer credential. AuthMethod is how it was signed in; MFAAt and
	// MFAMethod the last second factor proven on it (step-up measures its
	// freshness against MFAAt); MFARequired whether this person must have
	// proven one before anything but enrolment works; IdleTimeout the
	// workspace's idle limit. See api/identity.go.
	AuthMethod  string
	MFAAt       *time.Time
	MFAMethod   string
	MFARequired bool
	IdleTimeout time.Duration
}

// MFASatisfied reports whether a second factor has been proven on the
// session, or none is needed.
func (p Principal) MFASatisfied() bool {
	return !p.MFARequired || p.MFAAt != nil
}

// Valid reports whether the principal can be used to scope a query. A principal
// missing either identifier is a bug in authentication, not a guest user.
func (p Principal) Valid() bool {
	return p.UserID != uuid.Nil && p.TenantID != uuid.Nil
}

// IsAdmin reports whether the principal may change configuration.
func (p Principal) IsAdmin() bool {
	return p.Role == "owner" || p.Role == "admin"
}

type contextKey struct{}

// WithPrincipal attaches an authenticated principal. Call this from
// authentication middleware and nowhere else.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

// FromContext returns the principal, or ErrNoPrincipal.
func FromContext(ctx context.Context) (Principal, error) {
	p, ok := ctx.Value(contextKey{}).(Principal)
	if !ok || !p.Valid() {
		return Principal{}, ErrNoPrincipal
	}
	return p, nil
}

// TenantID returns the tenant to scope queries to.
//
// The error return is what keeps this honest: there is no uuid.Nil fallback, so
// an unauthenticated path cannot quietly produce a query with no tenant. A
// caller that ignores the error still gets uuid.Nil, which store.InTenant
// rejects outright.
func TenantID(ctx context.Context) (uuid.UUID, error) {
	p, err := FromContext(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	return p.TenantID, nil
}
