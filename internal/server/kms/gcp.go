package kms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// GCPConfig describes one Google Cloud KMS symmetric key.
type GCPConfig struct {
	// KeyName is projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>.
	// A key created with protection level HSM is backed by Cloud HSM; the
	// API is the same.
	KeyName string
	// CredentialsFile is a service account key (JSON). Reread on every token
	// refresh, so a rotated key file is picked up without a restart.
	CredentialsFile string
	// TokenFile is a bearer token a sidecar keeps fresh (Workload Identity),
	// used instead of a service account key.
	TokenFile string
	// Endpoint overrides https://cloudkms.googleapis.com (tests, private
	// service connect).
	Endpoint string
	Timeout  time.Duration
	Metrics  *metrics.Registry
}

// GCP wraps data keys with Cloud KMS encrypt/decrypt.
type GCP struct {
	cfg      GCPConfig
	endpoint string
	rest     *restClient
}

var gcpKeyName = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+$`)

// gcpPrefix marks a value this provider wrapped. Cloud KMS ciphertext names
// its own key version inside, so nothing else needs storing.
const gcpPrefix = "gcpkms1."

// NewGCP builds a client. It does not reach the network; Check does.
func NewGCP(cfg GCPConfig) (*GCP, error) {
	if !gcpKeyName.MatchString(cfg.KeyName) {
		return nil, errors.New("kms: gcp key name must be projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>")
	}
	if cfg.CredentialsFile == "" && cfg.TokenFile == "" {
		return nil, errors.New("kms: gcp needs a service account credentials file or a token file")
	}
	endpoint := strings.TrimRight(cfg.Endpoint, "/")
	if endpoint == "" {
		endpoint = "https://cloudkms.googleapis.com"
	}
	if _, err := checkEndpoint(endpoint, "gcp endpoint"); err != nil {
		return nil, err
	}
	g := &GCP{cfg: cfg, endpoint: endpoint}
	token := tokenFromFile(cfg.TokenFile)
	if cfg.TokenFile == "" {
		token = func(ctx context.Context) (string, time.Time, error) { return g.serviceAccountToken(ctx) }
	}
	g.rest = newRESTClient(g.Name(), cfg.Timeout, cfg.Metrics, token)
	return g, nil
}

// Name identifies the key. Never a secret.
func (g *GCP) Name() string { return "gcp-kms:" + g.cfg.KeyName }

// Wrap encrypts a data key.
func (g *GCP) Wrap(ctx context.Context, dek []byte) ([]byte, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := g.rest.call(ctx, "encrypt", g.endpoint+"/v1/"+g.cfg.KeyName+":encrypt",
		map[string]string{"plaintext": base64.StdEncoding.EncodeToString(dek)}, &out); err != nil {
		return nil, err
	}
	if out.Ciphertext == "" {
		return nil, fmt.Errorf("%w: encrypt returned no ciphertext", ErrUnavailable)
	}
	return []byte(gcpPrefix + out.Ciphertext), nil
}

// Unwrap decrypts a data key.
func (g *GCP) Unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	ct, ok := strings.CutPrefix(string(wrapped), gcpPrefix)
	if !ok || ct == "" {
		return nil, fmt.Errorf("%w: not a value wrapped by Cloud KMS", ErrDenied)
	}
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	if err := g.rest.call(ctx, "decrypt", g.endpoint+"/v1/"+g.cfg.KeyName+":decrypt",
		map[string]string{"ciphertext": ct}, &out); err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.DecodeString(out.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt returned a malformed key", ErrUnavailable)
	}
	return dek, nil
}

// Check proves the configuration end to end.
func (g *GCP) Check(ctx context.Context) error { return roundTripCheck(ctx, g) }

// serviceAccountKey is the part of a service account key file used here.
type serviceAccountKey struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
	TokenURI     string `json:"token_uri"`
}

// serviceAccountToken is the OAuth 2.0 JWT bearer grant (RFC 7523): a JWT
// signed with the service account's key, exchanged for an access token
// scoped to Cloud KMS only.
func (g *GCP) serviceAccountToken(ctx context.Context) (string, time.Time, error) {
	raw, err := os.ReadFile(g.cfg.CredentialsFile)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w: reading credentials file: %v", ErrUnavailable, err)
	}
	var sa serviceAccountKey
	if err := json.Unmarshal(raw, &sa); err != nil || sa.Type != "service_account" || sa.ClientEmail == "" {
		return "", time.Time{}, fmt.Errorf("%w: %s is not a service account key", ErrDenied, g.cfg.CredentialsFile)
	}
	if sa.TokenURI == "" {
		sa.TokenURI = "https://oauth2.googleapis.com/token"
	}
	if _, err := checkEndpoint(sa.TokenURI, "gcp token uri"); err != nil {
		return "", time.Time{}, err
	}
	key, err := parseRSAKey(sa.PrivateKey)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w: service account private key: %v", ErrDenied, err)
	}
	now := time.Now()
	assertion, err := signJWT(key, sa.PrivateKeyID, map[string]any{
		"iss": sa.ClientEmail, "scope": "https://www.googleapis.com/auth/cloudkms",
		"aud": sa.TokenURI, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return oauthToken(ctx, g.rest.http, sa.TokenURI, url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion},
	}, g.rest.timeout)
}

func parseRSAKey(pemText string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("not an RSA key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func signJWT(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
