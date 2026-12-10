package kms

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// A stand-in Key Vault: "wraps" by XOR with a byte per version, which is
// enough to prove the value goes out and comes back through the right key
// version, and an Entra token endpoint that hands out one token.
func fakeAzure(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var tokens atomic.Int32
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("POST /tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_secret") != "s3cret" || r.Form.Get("scope") != "https://vault.azure.net/.default" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error_description":"bad client"}`))
			return
		}
		tokens.Add(1)
		_, _ = w.Write([]byte(`{"access_token":"az-token","expires_in":3600}`))
	})
	op := func(version byte, wrap bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer az-token" || r.URL.Query().Get("api-version") != "7.4" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var in azureKeyOp
			_ = json.NewDecoder(r.Body).Decode(&in)
			b, err := base64.RawURLEncoding.DecodeString(in.Value)
			if err != nil || in.Alg != "RSA-OAEP-256" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for i := range b {
				b[i] ^= version
			}
			_ = json.NewEncoder(w).Encode(azureKeyResult{
				Kid: srv.URL + "/keys/dek-kek/v" + string('0'+version), Value: base64.RawURLEncoding.EncodeToString(b)})
		}
	}
	mux.HandleFunc("POST /keys/dek-kek/wrapkey", op(2, true))
	mux.HandleFunc("POST /keys/dek-kek/v2/unwrapkey", op(2, false))
	mux.HandleFunc("POST /keys/dek-kek/v1/unwrapkey", op(1, false))
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &tokens
}

func TestAzureKeyVaultRoundTripAndVersionPinning(t *testing.T) {
	srv, tokens := fakeAzure(t)
	a, err := NewAzure(AzureConfig{VaultURL: srv.URL, Key: "dek-kek", TenantID: "tenant-1",
		ClientID: "app", ClientSecret: "s3cret", AuthorityHost: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Check(context.Background()); err != nil {
		t.Fatalf("check: %v", err)
	}
	wrapped, err := a.Wrap(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(wrapped), "azkv1.v2.") || strings.Contains(string(wrapped), "127.0.0.1") {
		t.Fatalf("wrapped = %s (must name the version, never a host)", wrapped)
	}
	if tokens.Load() != 1 {
		t.Fatalf("tokens fetched = %d, want 1 (cached)", tokens.Load())
	}
	// A value wrapped under an older version unwraps with that version.
	old := []byte("azkv1.v1." + base64.RawURLEncoding.EncodeToString([]byte{'a' ^ 1, 'b' ^ 1}))
	if got, err := a.Unwrap(context.Background(), old); err != nil || string(got) != "ab" {
		t.Fatalf("old version unwrap = %q %v", got, err)
	}
	// A tampered value cannot steer the request elsewhere.
	if _, err := a.Unwrap(context.Background(), []byte("azkv1.../../evil.x")); !errors.Is(err, ErrDenied) {
		t.Fatalf("tampered value = %v", err)
	}
}

func TestAzureBadSecretIsDeniedNotUnavailable(t *testing.T) {
	srv, _ := fakeAzure(t)
	a, err := NewAzure(AzureConfig{VaultURL: srv.URL, Key: "dek-kek", TenantID: "tenant-1",
		ClientID: "app", ClientSecret: "wrong", AuthorityHost: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Check(context.Background()); !errors.Is(err, ErrDenied) {
		t.Fatalf("bad secret = %v, want denied", err)
	}
	if _, err := NewAzure(AzureConfig{VaultURL: "http://vault.example", Key: "k", TokenFile: "/x"}); err == nil {
		t.Fatal("plain http to a non-loopback vault must be refused")
	}
}

func TestGCPServiceAccountJWTAndRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	const keyName = "projects/p/locations/global/keyRings/r/cryptoKeys/k"
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		parts := strings.Split(r.Form.Get("assertion"), ".")
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || len(parts) != 3 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if !strings.Contains(string(claims), `"scope":"https://www.googleapis.com/auth/cloudkms"`) ||
			!strings.Contains(string(claims), `"iss":"kms@p.iam.gserviceaccount.com"`) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"g-token","expires_in":3599}`))
	})
	mux.HandleFunc("POST /v1/"+keyName+":encrypt", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer g-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		_ = json.NewEncoder(w).Encode(map[string]string{"ciphertext": "CT:" + in["plaintext"]})
	})
	mux.HandleFunc("POST /v1/"+keyName+":decrypt", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		_ = json.NewEncoder(w).Encode(map[string]string{"plaintext": strings.TrimPrefix(in["ciphertext"], "CT:")})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	creds := filepath.Join(dir, "sa.json")
	raw, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "kms@p.iam.gserviceaccount.com",
		"private_key": pemKey, "private_key_id": "kid1", "token_uri": srv.URL + "/token"})
	if err := os.WriteFile(creds, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := NewGCP(GCPConfig{KeyName: keyName, CredentialsFile: creds, Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background()); err != nil {
		t.Fatalf("check: %v", err)
	}
	if _, err := NewGCP(GCPConfig{KeyName: "not/a/key", TokenFile: "/x"}); err == nil {
		t.Fatal("malformed key name accepted")
	}
	if _, err := g.Unwrap(context.Background(), []byte("vault:v1:xyz")); !errors.Is(err, ErrDenied) {
		t.Fatal("a value from another provider must be refused before any request")
	}
}
