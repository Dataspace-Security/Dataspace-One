// Package auth turns credentials into principals.
//
// M1 replaces this with OIDC against the tenant's identity provider for console
// sessions, and device-certificate authentication for agents. What exists here
// is a development shim, and it is written so that it cannot be switched on by
// accident.
package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// ErrUnauthenticated is returned for every failure. Callers must not
// distinguish causes to the client: "no such user" and "wrong token" are the
// same answer, or the endpoint becomes an account-enumeration oracle.
var ErrUnauthenticated = errors.New("auth: unauthenticated")

// Disabled rejects everything. It is the default, so a server started without
// an identity provider configured serves health checks and nothing else --
// rather than serving data to anyone who asks.
type Disabled struct{}

func (Disabled) Verify(context.Context, string) (tenancy.Principal, error) {
	return tenancy.Principal{}, ErrUnauthenticated
}

// DevVerifier maps a single shared token to a single principal, for local
// development against a real database.
//
// It exists because building the console is impractical without some way to
// authenticate, and it is deliberately awkward: one token, one user, no
// sessions, no refresh, and NewDevVerifier refuses to construct one without an
// explicit token of reasonable length.
type DevVerifier struct {
	token     string
	principal tenancy.Principal
}

// NewDevVerifier resolves tenantSlug/email to a principal and binds it to token.
func NewDevVerifier(ctx context.Context, db *store.DB, principalRef, token string) (*DevVerifier, error) {
	if len(token) < 16 {
		return nil, errors.New("auth: dev token must be at least 16 characters")
	}

	slug, email, ok := strings.Cut(principalRef, ":")
	if !ok || slug == "" || email == "" {
		return nil, fmt.Errorf("auth: dev principal %q must be tenant-slug:email", principalRef)
	}

	user, err := db.FindUser(ctx, slug, email)
	if err != nil {
		return nil, fmt.Errorf("auth: resolve dev principal: %w", err)
	}

	return &DevVerifier{
		token: token,
		principal: tenancy.Principal{
			UserID:          user.ID,
			TenantID:        user.TenantID,
			Email:           user.Email,
			Role:            user.Role,
			MayViewEvidence: user.MayViewEvidence,
		},
	}, nil
}

func (d *DevVerifier) Verify(_ context.Context, token string) (tenancy.Principal, error) {
	// Constant time, because this is still a shared secret comparison and the
	// habit is worth keeping even in a development path.
	if subtle.ConstantTimeCompare([]byte(token), []byte(d.token)) != 1 {
		return tenancy.Principal{}, ErrUnauthenticated
	}
	return d.principal, nil
}
