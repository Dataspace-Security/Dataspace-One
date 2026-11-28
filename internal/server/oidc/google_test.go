package oidc_test

import (
	"crypto/rand"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/oidc"
	"github.com/dataspace-security/dssone/internal/server/pki"
)

func googleSealer(t *testing.T) pki.Sealer {
	t.Helper()
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	s, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewGoogleIsOffWithoutItsCredentials(t *testing.T) {
	sealer := googleSealer(t)
	for name, cfg := range map[string]oidc.GoogleConfig{
		"no id":     {ClientSecret: "s"},
		"no secret": {ClientID: "id"},
		"blank":     {ClientID: "  ", ClientSecret: " "},
	} {
		if g := oidc.NewGoogle(sealer, "https://dlp.example.com", cfg, nil); g != nil {
			t.Errorf("%s: NewGoogle = %v, want nil (feature off)", name, g)
		}
	}
	if g := oidc.NewGoogle(nil, "https://dlp.example.com", oidc.GoogleConfig{ClientID: "id", ClientSecret: "s"}, nil); g != nil {
		t.Error("no sealer: want the feature off")
	}
	if g := oidc.NewGoogle(sealer, "", oidc.GoogleConfig{ClientID: "id", ClientSecret: "s"}, nil); g != nil {
		t.Error("no base URL: want the feature off")
	}
	g := oidc.NewGoogle(sealer, "https://dlp.example.com/", oidc.GoogleConfig{ClientID: "id", ClientSecret: "s"}, nil)
	if g == nil || g.Issuer() != oidc.GoogleIssuer || g.RedirectURI() != "https://dlp.example.com/api/v1/auth/google/callback" {
		t.Fatalf("configured: %v", g)
	}
}

func TestGoogleStartIsAConformantRequest(t *testing.T) {
	idp := newTestIdP(t)
	g := oidc.NewGoogle(googleSealer(t), "https://dlp.example.com",
		oidc.GoogleConfig{ClientID: "shared", ClientSecret: "s", Issuer: idp.issuer()}, nil)
	res, err := g.Start(t.Context(), "https://evil.example/")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(res.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("client_id") != "shared" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("nonce") == "" || q.Get("state") == "" || q.Get("prompt") != "select_account" {
		t.Errorf("authorization request = %v", q)
	}
}

// Sealed with one key, the state cookie, the chooser cookie and a workspace
// OIDC state must never stand in for one another.
func TestGoogleCookiesCannotStandInForEachOther(t *testing.T) {
	idp := newTestIdP(t)
	sealer := googleSealer(t)
	now := time.Now()
	g := oidc.NewGoogle(sealer, "https://dlp.example.com",
		oidc.GoogleConfig{ClientID: "shared", ClientSecret: "s", Issuer: idp.issuer()}, func() time.Time { return now })

	choice, err := g.SealChoice(t.Context(), oidc.GoogleIdentity{Email: "a@b.example"}, []string{"t1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Complete(t.Context(), choice, "code", ""); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("a choice cookie used as state: err = %v, want rejected", err)
	}
	start, err := g.Start(t.Context(), "/")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.OpenChoice(t.Context(), start.SealedState); !errors.Is(err, oidc.ErrRejected) {
		t.Errorf("a state cookie used as a choice: err = %v, want rejected", err)
	}
	if c, err := g.OpenChoice(t.Context(), choice); err != nil || c.Email != "a@b.example" {
		t.Errorf("own choice: %v %v", c, err)
	}
	now = now.Add(oidc.GoogleChoiceLifetime + time.Second)
	if _, err := g.OpenChoice(t.Context(), choice); !errors.Is(err, oidc.ErrChoiceExpired) {
		t.Errorf("expired choice: err = %v", err)
	}
}
