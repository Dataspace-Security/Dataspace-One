package kms

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// AzureConfig describes one Azure Key Vault (or Managed HSM) RSA key.
type AzureConfig struct {
	// VaultURL is https://<vault>.vault.azure.net or, for a Managed HSM,
	// https://<hsm>.managedhsm.azure.net.
	VaultURL string
	// Key is the key name; KeyVersion pins a version (empty: the current one
	// for wrapping; unwrapping always uses the version the value names).
	Key        string
	KeyVersion string

	// Entra ID client credentials. ClientSecretFile is reread on every token
	// refresh, so a rotated secret is picked up without a restart.
	TenantID         string
	ClientID         string
	ClientSecret     string
	ClientSecretFile string
	// TokenFile is a bearer token a sidecar keeps fresh (workload identity),
	// used instead of the client credentials.
	TokenFile string
	// AuthorityHost overrides https://login.microsoftonline.com (sovereign
	// clouds, tests).
	AuthorityHost string

	Timeout time.Duration
	Metrics *metrics.Registry
}

// Azure wraps data keys with Key Vault's wrapkey/unwrapkey (RSA-OAEP-256).
type Azure struct {
	cfg   AzureConfig
	vault *url.URL
	rest  *restClient
}

const azureAPIVersion = "7.4"

// azurePrefix marks a value this provider wrapped, and carries the key
// version it was wrapped under, so a rotation in the vault costs nothing.
const azurePrefix = "azkv1."

// NewAzure builds a client. It does not reach the network; Check does.
func NewAzure(cfg AzureConfig) (*Azure, error) {
	if cfg.VaultURL == "" || cfg.Key == "" {
		return nil, errors.New("kms: azure vault url and key name are required")
	}
	vault, err := checkEndpoint(strings.TrimRight(cfg.VaultURL, "/"), "azure vault url")
	if err != nil {
		return nil, err
	}
	if cfg.TokenFile == "" && (cfg.TenantID == "" || cfg.ClientID == "" || (cfg.ClientSecret == "" && cfg.ClientSecretFile == "")) {
		return nil, errors.New("kms: azure needs a token file, or a tenant id, client id and client secret")
	}
	authority := strings.TrimRight(cfg.AuthorityHost, "/")
	if authority == "" {
		authority = "https://login.microsoftonline.com"
	}
	if _, err := checkEndpoint(authority, "azure authority host"); err != nil {
		return nil, err
	}
	a := &Azure{cfg: cfg, vault: vault}
	// A Managed HSM has its own token audience.
	scope := "https://vault.azure.net/.default"
	if strings.HasSuffix(vault.Hostname(), ".managedhsm.azure.net") {
		scope = "https://managedhsm.azure.net/.default"
	}
	token := tokenFromFile(cfg.TokenFile)
	if cfg.TokenFile == "" {
		tokenURL := authority + "/" + url.PathEscape(cfg.TenantID) + "/oauth2/v2.0/token"
		token = func(ctx context.Context) (string, time.Time, error) {
			secret := cfg.ClientSecret
			if cfg.ClientSecretFile != "" {
				s, err := readTrimmed(cfg.ClientSecretFile)
				if err != nil {
					return "", time.Time{}, fmt.Errorf("%w: reading client secret file: %v", ErrUnavailable, err)
				}
				secret = s
			}
			return oauthToken(ctx, a.rest.http, tokenURL, url.Values{
				"grant_type": {"client_credentials"}, "client_id": {cfg.ClientID},
				"client_secret": {secret}, "scope": {scope},
			}, a.rest.timeout)
		}
	}
	a.rest = newRESTClient(a.Name(), cfg.Timeout, cfg.Metrics, token)
	return a, nil
}

// Name identifies the key. Never a secret.
func (a *Azure) Name() string {
	return fmt.Sprintf("azure-keyvault:%s/%s", a.vault.Host, a.cfg.Key)
}

func (a *Azure) keyURL(version, op string) string {
	p := "/keys/" + url.PathEscape(a.cfg.Key)
	if version != "" {
		p += "/" + url.PathEscape(version)
	}
	return a.vault.Scheme + "://" + a.vault.Host + p + "/" + op + "?api-version=" + azureAPIVersion
}

type azureKeyOp struct {
	Alg   string `json:"alg"`
	Value string `json:"value"`
}

type azureKeyResult struct {
	Kid   string `json:"kid"`
	Value string `json:"value"`
}

// Wrap encrypts a data key. The result is azkv1.<version>.<base64url value>.
func (a *Azure) Wrap(ctx context.Context, dek []byte) ([]byte, error) {
	var out azureKeyResult
	if err := a.rest.call(ctx, "encrypt", a.keyURL(a.cfg.KeyVersion, "wrapkey"),
		azureKeyOp{Alg: "RSA-OAEP-256", Value: base64.RawURLEncoding.EncodeToString(dek)}, &out); err != nil {
		return nil, err
	}
	version := a.versionFromKid(out.Kid)
	if out.Value == "" || version == "" {
		return nil, fmt.Errorf("%w: wrapkey returned no value or key version", ErrUnavailable)
	}
	return []byte(azurePrefix + version + "." + out.Value), nil
}

// Unwrap decrypts a data key under the version it was wrapped with.
func (a *Azure) Unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	rest, ok := strings.CutPrefix(string(wrapped), azurePrefix)
	version, value, ok2 := strings.Cut(rest, ".")
	if !ok || !ok2 || version == "" || value == "" || strings.ContainsAny(version, "/?#") {
		return nil, fmt.Errorf("%w: not a value wrapped by Azure Key Vault", ErrDenied)
	}
	var out azureKeyResult
	if err := a.rest.call(ctx, "decrypt", a.keyURL(version, "unwrapkey"),
		azureKeyOp{Alg: "RSA-OAEP-256", Value: value}, &out); err != nil {
		return nil, err
	}
	dek, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(out.Value, "="))
	if err != nil {
		return nil, fmt.Errorf("%w: unwrapkey returned a malformed key", ErrUnavailable)
	}
	return dek, nil
}

// versionFromKid takes the version out of a key id
// https://<vault>/keys/<name>/<version>, and only from this vault and key:
// the stored value then never names a host, so a tampered row cannot point
// the unwrap at someone else's endpoint.
func (a *Azure) versionFromKid(kid string) string {
	u, err := url.Parse(kid)
	if err != nil || !strings.EqualFold(u.Hostname(), a.vault.Hostname()) {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 3 || parts[0] != "keys" || parts[1] != a.cfg.Key {
		return ""
	}
	return parts[2]
}

// Check proves the configuration end to end.
func (a *Azure) Check(ctx context.Context) error { return roundTripCheck(ctx, a) }

func readTrimmed(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}
