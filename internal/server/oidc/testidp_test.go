package oidc_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// testIdP is a minimal but real OpenID Connect provider: a discovery document,
// a JWKS, and a token endpoint that mints signed ID tokens.
//
// Real rather than mocked, because the thing under test is signature and claim
// verification. A stub that returns a fixed struct would assert that our own
// stub works.
type testIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	keyID  string

	// Knobs the tests turn to produce a hostile or broken provider.
	audienceOverride  string
	issuerOverride    string
	nonceOverride     string
	signWithOtherKey  bool
	omitIDToken       bool
	emailVerified     *bool
	email             string
	subject           string
	expiredToken      bool
	requirePKCE       bool
	lastCodeVerifier  string
	lastCodeChallenge string
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	idp := &testIdP{
		key:         key,
		keyID:       "test-key-1",
		email:       "analyst@alpha.example",
		subject:     "idp-subject-001",
		requirePKCE: true,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", idp.discovery)
	mux.HandleFunc("/jwks", idp.jwks)
	mux.HandleFunc("/token", idp.token)
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		// The browser would land here. Tests capture the challenge and then
		// simulate the redirect back themselves.
		idp.lastCodeChallenge = r.URL.Query().Get("code_challenge")
		w.WriteHeader(http.StatusOK)
	})

	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (i *testIdP) issuer() string {
	if i.issuerOverride != "" {
		return i.issuerOverride
	}
	return i.server.URL
}

func (i *testIdP) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                i.issuer(),
		"authorization_endpoint":                i.server.URL + "/authorize",
		"token_endpoint":                        i.server.URL + "/token",
		"jwks_uri":                              i.server.URL + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
	})
}

func (i *testIdP) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{
			Key:       i.key.Public(),
			KeyID:     i.keyID,
			Algorithm: "RS256",
			Use:       "sig",
		}},
	})
}

func (i *testIdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	i.lastCodeVerifier = r.Form.Get("code_verifier")

	// A real provider binds the verifier to the challenge it stored. Checking
	// it here is what proves the client actually sent PKCE.
	if i.requirePKCE {
		if i.lastCodeVerifier == "" {
			http.Error(w, "missing code_verifier", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(i.lastCodeVerifier))
		if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != i.lastCodeChallenge {
			http.Error(w, "code_verifier does not match the challenge", http.StatusBadRequest)
			return
		}
	}

	clientID, _, ok := r.BasicAuth()
	if !ok {
		clientID = r.Form.Get("client_id")
	}

	response := map[string]any{
		"access_token": "test-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
	}
	if !i.omitIDToken {
		response["id_token"] = i.mintIDToken(clientID)
	}
	writeJSON(w, response)
}

func (i *testIdP) mintIDToken(clientID string) string {
	audience := clientID
	if i.audienceOverride != "" {
		audience = i.audienceOverride
	}

	now := time.Now()
	exp := now.Add(time.Hour)
	if i.expiredToken {
		exp = now.Add(-time.Hour)
	}

	claims := map[string]any{
		"iss":   i.issuer(),
		"sub":   i.subject,
		"aud":   audience,
		"exp":   exp.Unix(),
		"iat":   now.Add(-time.Minute).Unix(),
		"nonce": i.nonceOverride,
		"email": i.email,
		"name":  "Test Analyst",
	}
	if i.emailVerified != nil {
		claims["email_verified"] = *i.emailVerified
	}

	signingKey := i.key
	if i.signWithOtherKey {
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		signingKey = other
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: signingKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", i.keyID),
	)
	if err != nil {
		panic(err)
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	object, err := signer.Sign(payload)
	if err != nil {
		panic(err)
	}
	serialized, err := object.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return serialized
}

// setNonce makes the next minted token carry a nonce. Tests set it from the
// authorization URL the service produced.
func (i *testIdP) setNonce(nonce string) { i.nonceOverride = nonce }

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		panic(fmt.Sprintf("test idp: %v", err))
	}
}
