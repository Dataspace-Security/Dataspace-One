// Package kms talks to the customer's own key manager.
//
// # Why this exists
//
// "We hold our own keys" is a procurement gate, not a feature request. A bank
// buying a product that stores their customers' identifiers wants the ability to
// make that store unreadable without asking us, and wants their own audit log of
// every time it was unlocked. Both of those follow from the key living in their
// key manager rather than in a variable on our side.
//
// # Why HashiCorp Vault's Transit API, and nothing else yet
//
// It is the one that is already installed. Every Indian bank of the size that
// buys this runs Vault or an HSM behind it, the API is four fields of JSON over
// HTTPS, and it needs no SDK -- which matters in a repository that has spent
// real effort keeping to eight direct dependencies, and matters more for the
// air-gapped private edition, where every dependency is something that has to be
// vendored, scanned and signed off.
//
// AWS KMS is implemented in aws.go (pure HTTP + SigV4, no SDK), Azure Key
// Vault and Managed HSM in azure.go and Google Cloud KMS (Cloud HSM keys
// included) in gcp.go, both plain REST with cloudrest.go. Each is reached
// through a circuit breaker (internal/server/breaker). There is no in-process
// PKCS#11 provider: every Go PKCS#11 binding loads the vendor's C module
// through cgo, which the static, cross-compiled server does not use; an HSM
// is reached through one of these key managers in front of it instead
// (docs/deploy/HSM.md). pki.Wrapper is a two-method interface; claiming a
// backend before it has been run against the real service is the sort of
// half-support that turns into an escalation in week two of a deployment —
// the cloud providers ship with httptest coverage and stay Partial in the
// catalogue until a live Encrypt/Decrypt Check has been run against a
// customer key.
package kms

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dataspace-security/dssone/internal/server/breaker"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// Defaults. The timeout is per attempt, not per call.
const (
	DefaultMount   = "transit"
	DefaultTimeout = 10 * time.Second

	// maxResponse bounds what we will read back. A wrapped 32-byte key is a
	// hundred bytes or so; this is here so a misconfigured address pointing at
	// something that is not a key manager cannot stream into memory.
	maxResponse = 1 << 20
)

// ErrUnavailable is a key manager that could not be reached or that failed for a
// reason a retry might fix. Distinguished from a refusal because the two mean
// entirely different things to the caller: one is an outage, the other is a
// configuration or permission problem that will not improve on its own.
var ErrUnavailable = errors.New("kms: key manager is unavailable")

// ErrDenied is a key manager that answered and said no -- a bad token, a key the
// token may not use, a key that has been revoked. Retrying makes it worse.
var ErrDenied = errors.New("kms: key manager refused the request")

// Config describes one Transit key.
type Config struct {
	// Addr is the Vault origin, e.g. https://vault.bank.internal:8200.
	Addr string
	// Mount is the Transit mount path. Defaults to "transit".
	Mount string
	// Key is the Transit key name.
	Key string

	// Token authenticates to Vault. TokenFile is preferred and is what a Vault
	// Agent sidecar or a Kubernetes auth flow produces.
	Token     string
	TokenFile string

	// CACertFile is the PEM bundle for the private certificate authority the
	// bank's Vault is issued under. Nearly always needed: an internal Vault is
	// almost never certified by a public root.
	CACertFile string

	// Timeout per attempt. Defaults to DefaultTimeout.
	Timeout time.Duration

	Metrics *metrics.Registry
}

// Transit wraps and unwraps data keys with Vault's Transit secrets engine.
type Transit struct {
	cfg  Config
	http *http.Client
}

// NewTransit builds a client. It does not reach the network; call Check for
// that, so that "is it configured" and "is it reachable" stay separable.
func NewTransit(cfg Config) (*Transit, error) {
	if cfg.Addr == "" || cfg.Key == "" {
		return nil, errors.New("kms: address and key name are required")
	}
	if !strings.HasPrefix(cfg.Addr, "https://") && !strings.HasPrefix(cfg.Addr, "http://") {
		return nil, fmt.Errorf("kms: address %q must start with https:// or http://", cfg.Addr)
	}
	if cfg.Token == "" && cfg.TokenFile == "" {
		return nil, errors.New("kms: a token or a token file is required")
	}
	cfg.Addr = strings.TrimRight(cfg.Addr, "/")
	if cfg.Mount == "" {
		cfg.Mount = DefaultMount
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}

	// TLS configuration, and deliberately no way to switch verification off.
	// Every deployment that has ever wanted that flag has been one certificate
	// away from not needing it, and an unverified connection to the thing holding
	// the customer's master key is worse than no key manager at all -- it is an
	// active-position attacker away from handing over every data key we ask to
	// have unwrapped. CACertFile is the supported answer.
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("kms: read ca bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("kms: %s contains no certificates", cfg.CACertFile)
		}
		tlsCfg.RootCAs = pool
	}

	return &Transit{
		cfg: cfg,
		http: &http.Client{
			// Behind the key manager's circuit breaker: when it is down,
			// enrollments and bundle publishes fail fast with "unavailable"
			// instead of each waiting out two timeouts.
			Transport: breaker.Default.Transport("kms", &http.Transport{
				TLSClientConfig:     tlsCfg,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			}),
		},
	}, nil
}

// Name identifies the key. Never a secret: it is a mount path and a key name,
// and it is what an operator needs to see in a log line to know which key a
// deployment is on.
func (t *Transit) Name() string {
	return fmt.Sprintf("vault-transit:%s/%s", t.cfg.Mount, t.cfg.Key)
}

// Wrap encrypts a data key.
func (t *Transit) Wrap(ctx context.Context, dek []byte) ([]byte, error) {
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	err := t.call(ctx, "encrypt", map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(dek),
	}, &out)
	if err != nil {
		return nil, err
	}
	if out.Data.Ciphertext == "" {
		return nil, fmt.Errorf("%w: encrypt returned no ciphertext", ErrUnavailable)
	}
	// Vault's ciphertext is "vault:v1:<base64>". Stored verbatim, including the
	// version marker: that marker is how Vault decrypts a value sealed under an
	// older version of the key after the customer has rotated it, which means
	// their rotation costs us nothing and needs no rekey on our side.
	return []byte(out.Data.Ciphertext), nil
}

// Unwrap decrypts a data key.
func (t *Transit) Unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	err := t.call(ctx, "decrypt", map[string]string{
		"ciphertext": string(wrapped),
	}, &out)
	if err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.DecodeString(out.Data.Plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt returned a malformed key", ErrUnavailable)
	}
	return dek, nil
}

// Check proves the configuration end to end: wrap a known value, unwrap it, and
// compare. Run at startup and by the preflight, because "the address parses" is
// not the question an operator is asking.
func (t *Transit) Check(ctx context.Context) error {
	probe := []byte("dataspace-dlp:kms-probe:v1:0000000000000000")[:32]
	wrapped, err := t.Wrap(ctx, probe)
	if err != nil {
		return err
	}
	back, err := t.Unwrap(ctx, wrapped)
	if err != nil {
		return err
	}
	if !bytes.Equal(probe, back) {
		return fmt.Errorf("%w: a value wrapped and unwrapped did not round trip", ErrUnavailable)
	}
	return nil
}

// call performs one Transit operation, with a single retry.
//
// Retried once, and only for a transport failure or a 5xx. Both Transit
// operations are idempotent, so a retry cannot double anything -- and a key
// manager behind a load balancer drops a connection occasionally, which should
// not become a failed enrollment. A 4xx is never retried: a bad token does not
// improve on the second attempt, and a deployment misconfigured that way would
// otherwise double its request rate against a Vault that is already rejecting it.
func (t *Transit) call(ctx context.Context, op string, body map[string]string, out any) error {
	var err error
	for attempt := range 2 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
		}
		start := time.Now()
		err = t.attempt(ctx, op, body, out)
		t.observe(op, err, time.Since(start))

		if err == nil || !errors.Is(err, ErrUnavailable) {
			return err
		}
	}
	return err
}

func (t *Transit) attempt(parent context.Context, op string, body map[string]string, out any) error {
	token, err := t.token()
	if err != nil {
		return err
	}

	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(parent, t.cfg.Timeout)
	defer cancel()

	url := fmt.Sprintf("%s/v1/%s/%s/%s", t.cfg.Addr, t.cfg.Mount, op, t.cfg.Key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.http.Do(req)
	if err != nil {
		// Two different deadlines can fire here and they mean opposite things.
		//
		// The *caller's* cancellation is not the key manager being unavailable:
		// the request has gone away and retrying would do work for nobody. Our
		// own per-attempt timeout expiring is precisely the key manager being
		// unavailable, and is the single most common shape of the outage the
		// retry exists for -- a node that accepts the connection and then hangs.
		//
		// Checking the derived context here would collapse the two, because it
		// carries both deadlines. The parent carries only the caller's.
		if parent.Err() != nil {
			return parent.Err()
		}
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("%w: reading response: %v", ErrUnavailable, err)
	}

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 500:
		return fmt.Errorf("%w: %s returned %d: %s", ErrUnavailable, t.Name(), resp.StatusCode, vaultError(raw))
	default:
		return fmt.Errorf("%w: %s returned %d: %s", ErrDenied, t.Name(), resp.StatusCode, vaultError(raw))
	}

	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%w: malformed response: %v", ErrUnavailable, err)
	}
	return nil
}

// token reads the credential fresh every call when it comes from a file.
//
// A Vault Agent sidecar rewrites that file as the token is renewed, and a
// process that read it once at startup works until the first renewal and then
// fails everywhere at once, hours later, for no visible reason. A local file
// read per key operation is not a cost worth optimising against that.
func (t *Transit) token() (string, error) {
	if t.cfg.TokenFile == "" {
		return t.cfg.Token, nil
	}
	raw, err := os.ReadFile(t.cfg.TokenFile)
	if err != nil {
		return "", fmt.Errorf("%w: reading token file: %v", ErrUnavailable, err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("%w: token file %s is empty", ErrUnavailable, t.cfg.TokenFile)
	}
	return token, nil
}

// vaultError pulls the message out of Vault's error shape, and never echoes an
// arbitrary body: the response to a misdirected request could be anything at all,
// and this string ends up in logs.
func vaultError(raw []byte) string {
	var body struct {
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(raw, &body); err == nil && len(body.Errors) > 0 {
		return truncate(strings.Join(body.Errors, "; "), 200)
	}
	return "no error message"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (t *Transit) observe(op string, err error, took time.Duration) {
	outcome := "ok"
	switch {
	case errors.Is(err, ErrDenied):
		outcome = "denied"
	case errors.Is(err, ErrUnavailable):
		outcome = "unavailable"
	case err != nil:
		outcome = "error"
	}
	// No key name in the label. It is not a secret, but it is unbounded-ish and a
	// scrape is an infrastructure surface; the name belongs in the log line and
	// the console, where there is authentication.
	labels := map[string]string{"operation": op, "outcome": outcome}
	t.cfg.Metrics.Counter(metrics.KMSRequests, "Key manager operations.", labels, 1)
	t.cfg.Metrics.Observe(metrics.KMSDuration, "Key manager round trip.",
		map[string]string{"operation": op}, took.Seconds())
}
