package main

import (
	"flag"
	"log/slog"
	"os"
	"time"

	"github.com/dataspace-security/dssone/internal/server/oidc"
	"github.com/dataspace-security/dssone/internal/server/pki"
)

// The shared "Sign in with Google" (docs/deploy/google-signin.md).
//
// The client id is a flag or DLP_GOOGLE_CLIENT_ID: it is public (Google puts
// it in every authorization URL). The secret is never a flag, because flags
// show in `ps`: it is DLP_GOOGLE_CLIENT_SECRET, or a file named by
// DLP_GOOGLE_CLIENT_SECRET_FILE (secretFrom). Either missing leaves the
// feature off: no button, and the sign-in routes answer 404.
type googleFlags struct {
	clientID string
	// issuer exists for end-to-end tests against a local fake provider. It
	// defaults to Google and a production deployment never sets it.
	issuer string
}

func registerGoogleFlags(f *flag.FlagSet, g *googleFlags) {
	f.StringVar(&g.clientID, "google-client-id", os.Getenv("DLP_GOOGLE_CLIENT_ID"),
		"OAuth client id for the shared \"Sign in with Google\" (or set DLP_GOOGLE_CLIENT_ID); the secret is "+
			"DLP_GOOGLE_CLIENT_SECRET or DLP_GOOGLE_CLIENT_SECRET_FILE, never a flag. Unset disables the feature")
	f.StringVar(&g.issuer, "google-issuer-for-testing", oidc.GoogleIssuer,
		"TEST ONLY: the OpenID issuer the shared Google sign-in trusts. Leave at the default in production")
}

// googleSignInFrom builds the shared Google sign-in, or nil (off) with the
// reason logged.
func googleSignInFrom(g googleFlags, sealer pki.Sealer, baseURL string, log *slog.Logger) (*oidc.Google, error) {
	secret, err := secretFrom("DLP_GOOGLE_CLIENT_SECRET")
	if err != nil {
		return nil, err
	}
	switch {
	case g.clientID == "" && secret == "":
		return nil, nil
	case g.clientID == "" || secret == "":
		log.Warn("sign in with google is off: both DLP_GOOGLE_CLIENT_ID and DLP_GOOGLE_CLIENT_SECRET are needed")
		return nil, nil
	case sealer == nil:
		log.Warn("sign in with google is off: DLP_CA_KEK is not set (it seals the sign-in state)")
		return nil, nil
	case baseURL == "":
		log.Warn("sign in with google is off: -base-url is not set (the redirect URI cannot be built)")
		return nil, nil
	}
	svc := oidc.NewGoogle(sealer, baseURL, oidc.GoogleConfig{
		ClientID: g.clientID, ClientSecret: secret, Issuer: g.issuer,
	}, time.Now)
	if svc == nil {
		return nil, nil
	}
	if svc.Issuer() != oidc.GoogleIssuer {
		log.Warn("sign in with google trusts a TEST issuer, not Google; never do this in production",
			"issuer", svc.Issuer())
	}
	log.Info("sign in with google available", "redirect_uri", svc.RedirectURI())
	return svc, nil
}
