package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/breaker"
	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// Shared plumbing for the Azure Key Vault and Google Cloud KMS providers:
// both are bearer-token JSON APIs, so they share the client, the retry rule,
// the token cache and the metrics. No cloud SDK, for the same reason aws.go
// has none: the air-gapped private edition vendors and signs off every
// dependency, and two JSON POSTs do not justify a hundred packages.
//
// # HSM
//
// Both providers reach hardware-backed keys without PKCS#11 in this process:
// an Azure Key Vault Premium key or a Managed HSM key (the same API at
// *.managedhsm.azure.net), and a Google Cloud KMS key with protection level
// HSM (the same API; the protection level is a property of the key). The
// data key is wrapped inside the HSM and the KEK never leaves it. See
// docs/deploy/HSM.md for why there is no in-process PKCS#11 provider.

// restClient is one cloud key manager endpoint with a cached bearer token.
type restClient struct {
	name    string // for errors and logs: never a secret
	http    *http.Client
	timeout time.Duration
	metrics *metrics.Registry
	token   func(ctx context.Context) (string, time.Time, error)

	mu      sync.Mutex
	cached  string
	expires time.Time
}

func newRESTClient(name string, timeout time.Duration, reg *metrics.Registry,
	token func(ctx context.Context) (string, time.Time, error)) *restClient {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &restClient{
		name: name, timeout: timeout, metrics: reg, token: token,
		http: &http.Client{
			Transport: breaker.Default.Transport("kms", &http.Transport{
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			}),
			// A key manager does not redirect; following one would send the
			// bearer token somewhere nobody configured.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// bearer returns a token valid for at least another minute.
func (c *restClient) bearer(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.cached != "" && time.Until(c.expires) > time.Minute {
		t := c.cached
		c.mu.Unlock()
		return t, nil
	}
	c.mu.Unlock()
	tok, exp, err := c.token(ctx)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.cached, c.expires = tok, exp
	c.mu.Unlock()
	return tok, nil
}

func (c *restClient) forgetToken() {
	c.mu.Lock()
	c.cached = ""
	c.mu.Unlock()
}

// call POSTs body to u and decodes the answer into out, with one retry for a
// transport failure or a 5xx, and one token refresh on a 401 (a token
// revoked or rotated early).
func (c *restClient) call(ctx context.Context, op, u string, body, out any) error {
	var err error
	refreshed := false
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
		}
		start := time.Now()
		var status int
		status, err = c.attempt(ctx, u, body, out)
		c.observe(op, err, time.Since(start))
		if status == http.StatusUnauthorized && !refreshed {
			refreshed = true
			c.forgetToken()
			attempt--
			continue
		}
		if err == nil || !errors.Is(err, ErrUnavailable) {
			return err
		}
	}
	return err
}

func (c *restClient) attempt(parent context.Context, u string, body, out any) (int, error) {
	tok, err := c.bearer(parent)
	if err != nil {
		return 0, err
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(parent, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if parent.Err() != nil {
			return 0, parent.Err()
		}
		return 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("%w: reading response: %v", ErrUnavailable, err)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return resp.StatusCode, fmt.Errorf("%w: %s returned %d: %s", ErrUnavailable, c.name, resp.StatusCode, cloudError(raw))
	default:
		return resp.StatusCode, fmt.Errorf("%w: %s returned %d: %s", ErrDenied, c.name, resp.StatusCode, cloudError(raw))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return resp.StatusCode, fmt.Errorf("%w: malformed response: %v", ErrUnavailable, err)
	}
	return resp.StatusCode, nil
}

// cloudError pulls the message out of either provider's error shape:
// Azure {"error":{"code","message"}}, Google {"error":{"code","message","status"}}.
// Never the raw body: it ends up in logs.
func cloudError(raw []byte) string {
	var body struct {
		Error struct {
			Code    any    `json:"code"`
			Message string `json:"message"`
			Status  string `json:"status"`
		} `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(raw, &body); err == nil {
		if body.Error.Message != "" {
			return truncate(body.Error.Message, 200)
		}
		if body.ErrorDescription != "" {
			return truncate(body.ErrorDescription, 200)
		}
	}
	return "no error message"
}

func (c *restClient) observe(op string, err error, took time.Duration) {
	outcome := "ok"
	switch {
	case errors.Is(err, ErrDenied):
		outcome = "denied"
	case errors.Is(err, ErrUnavailable):
		outcome = "unavailable"
	case err != nil:
		outcome = "error"
	}
	c.metrics.Counter(metrics.KMSRequests, "Key manager operations.",
		map[string]string{"operation": op, "outcome": outcome}, 1)
	c.metrics.Observe(metrics.KMSDuration, "Key manager round trip.",
		map[string]string{"operation": op}, took.Seconds())
}

// oauthToken posts a form to a token endpoint and reads the standard answer.
func oauthToken(ctx context.Context, client *http.Client, tokenURL string, form url.Values, timeout time.Duration) (string, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w: token endpoint: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 500:
		return "", time.Time{}, fmt.Errorf("%w: token endpoint returned %d", ErrUnavailable, resp.StatusCode)
	default:
		return "", time.Time{}, fmt.Errorf("%w: token endpoint returned %d: %s", ErrDenied, resp.StatusCode, cloudError(raw))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   any    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.AccessToken == "" {
		return "", time.Time{}, fmt.Errorf("%w: token endpoint returned no token", ErrUnavailable)
	}
	secs := 3600.0
	switch v := out.ExpiresIn.(type) {
	case float64:
		secs = v
	case string:
		_, _ = fmt.Sscanf(v, "%f", &secs)
	}
	return out.AccessToken, time.Now().Add(time.Duration(secs) * time.Second), nil
}

// tokenFromFile reads a bearer token a sidecar keeps fresh (Azure workload
// identity exchange, a GKE metadata proxy, a Vault cloud secrets engine).
// Read on every refresh, and given a five-minute life so it is reread soon.
func tokenFromFile(path string) func(context.Context) (string, time.Time, error) {
	return func(context.Context) (string, time.Time, error) {
		raw, err := readTrimmed(path)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("%w: reading token file: %v", ErrUnavailable, err)
		}
		if raw == "" {
			return "", time.Time{}, fmt.Errorf("%w: token file %s is empty", ErrUnavailable, path)
		}
		return raw, time.Now().Add(5 * time.Minute), nil
	}
}

// checkEndpoint allows https, and http only to a loopback host (tests and
// local emulators), the rule aws.go applies.
func checkEndpoint(raw, what string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("kms: %s %q is not a URL", what, raw)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
	default:
		return nil, fmt.Errorf("kms: %s %q must use https:// (http:// only for a loopback host)", what, raw)
	}
	return u, nil
}

// roundTripCheck is the shared Check: wrap a probe, unwrap it, compare.
func roundTripCheck(ctx context.Context, w interface {
	Wrap(context.Context, []byte) ([]byte, error)
	Unwrap(context.Context, []byte) ([]byte, error)
}) error {
	probe := []byte("dataspace-dlp:kms-probe:v1:0000000000000000")[:32]
	wrapped, err := w.Wrap(ctx, probe)
	if err != nil {
		return err
	}
	back, err := w.Unwrap(ctx, wrapped)
	if err != nil {
		return err
	}
	if !bytes.Equal(back, probe) {
		return fmt.Errorf("%w: a value wrapped and unwrapped did not round trip", ErrUnavailable)
	}
	return nil
}
