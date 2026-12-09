package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dataspace-security/dssone/internal/server/breaker"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"golang.org/x/oauth2"
)

// Env is what every provider shares: the address policy for outbound
// connections and, in tests, replacement provider hosts.
type Env struct {
	// Reach is the SSRF guard from internal/server/siem, applied on every
	// dial. Provider API hosts are fixed, but some URLs come from the
	// provider's answers (a Graph download URL, a Box content redirect) and
	// the database connector's host is the tenant's own input; all of them
	// go through the same check on the address actually dialled.
	Reach siem.Reach
	// MaxWait is the longest Retry-After honoured inline, by sleeping;
	// longer and the sync stops and the worker backs the connector off
	// until then. Zero is 15 seconds.
	MaxWait time.Duration

	// hosts replaces provider hosts by key; tests only (WithHosts).
	hosts map[string]string
	// sleep is replaceable so tests need not wait out a Retry-After.
	sleep func(context.Context, time.Duration) error
}

// WithHosts is env with provider hosts replaced, for tests that stand up
// fake providers. Keys: login, graph, oauth2, drive, admin, dropbox_api,
// dropbox_content, box_api. With replaced hosts, plain http is allowed for
// URLs the provider returns, since httptest serves http.
func (e Env) WithHosts(hosts map[string]string) *Env {
	e.hosts = hosts
	return &e
}

func (e *Env) host(key, real string) string {
	if v, ok := e.hosts[key]; ok {
		return v
	}
	return real
}

func (e *Env) maxWait() time.Duration {
	if e.MaxWait > 0 {
		return e.MaxWait
	}
	return 15 * time.Second
}

func (e *Env) wait(ctx context.Context, d time.Duration) error {
	if e.sleep != nil {
		return e.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// client is the guarded HTTP client: the SSRF guard on every dial, no
// proxy from the environment, and no redirects followed (a redirect is
// handled by the caller that expects one, without the bearer token).
func (e *Env) client() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Minute,
		// Behind a circuit breaker per provider host (internal/server/breaker).
		Transport: breaker.Default.Transport("connector", &http.Transport{
			DialContext:           e.Reach.DialContext(15 * time.Second),
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 90 * time.Second,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		}),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// allowedFetchURL reports whether a URL from a provider's answer may be
// fetched: https, or http when the hosts are test replacements.
func (e *Env) allowedFetchURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && e.hosts != nil)
}

// RateLimited is a provider saying "not now" for longer than is worth
// waiting inline. The worker backs the connector off until After has
// passed, and the sync resumes from its cursor then.
type RateLimited struct {
	After time.Duration
}

func (r *RateLimited) Error() string {
	return fmt.Sprintf("connectors: rate limited for %s", r.After)
}

// StatusError is a provider's non-2xx answer, by status only.
type StatusError struct {
	Host   string
	Status int
}

func (s *StatusError) Error() string {
	return fmt.Sprintf("connectors: %s answered %d %s", s.Host, s.Status, http.StatusText(s.Status))
}

// IsStatus reports whether err is a provider answer with the given status.
func IsStatus(err error, status int) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == status
}

// retryAfter reads Retry-After as seconds or an HTTP date.
func retryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// maxBody bounds any JSON answer.
const maxBody = 32 << 20

// api makes authenticated calls to one provider.
type api struct {
	env *Env
	hc  *http.Client
	// auth sets the request's credentials, for the subject named (a user
	// to impersonate, or "" for the app itself).
	auth func(ctx context.Context, req *http.Request) error
}

// call sends one request, retrying a 429 or 503 whose Retry-After is
// short enough to wait inline, and a transient 5xx once. Anything else
// non-2xx is a StatusError; a long Retry-After is RateLimited.
func (a *api) call(ctx context.Context, method, u string, body []byte, hdr http.Header) (*http.Response, error) {
	const attempts = 4
	for i := 0; ; i++ {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return nil, err
		}
		for k, v := range hdr {
			req.Header[k] = v
		}
		if body != nil && req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if a.auth != nil {
			if err := a.auth(ctx, req); err != nil {
				return nil, tokenError(err)
			}
		}
		resp, err := a.hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("connectors: request to %s failed: %w", req.URL.Host, scrub(err))
		}
		if resp.StatusCode/100 == 2 || resp.StatusCode/100 == 3 {
			return resp, nil
		}
		wait := retryAfter(resp.Header, time.Now())
		drain(resp)
		switch {
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
			if wait == 0 {
				wait = time.Duration(1<<i) * time.Second
			}
			if wait > a.env.maxWait() || i+1 >= attempts {
				return nil, &RateLimited{After: max(wait, time.Second)}
			}
		case resp.StatusCode >= 500 && i == 0:
			wait = time.Second
		default:
			return nil, &StatusError{Host: req.URL.Host, Status: resp.StatusCode}
		}
		if err := a.env.wait(ctx, wait); err != nil {
			return nil, err
		}
	}
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}

// getJSON GETs u and decodes the answer into out.
func (a *api) getJSON(ctx context.Context, u string, hdr http.Header, out any) error {
	return a.doJSON(ctx, http.MethodGet, u, nil, hdr, out)
}

// doJSON sends in (JSON, or nil) and decodes the answer into out (nil to
// discard).
func (a *api) doJSON(ctx context.Context, method, u string, in any, hdr http.Header, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	if hdr == nil {
		hdr = http.Header{}
	}
	if hdr.Get("Accept") == "" {
		hdr.Set("Accept", "application/json")
	}
	resp, err := a.call(ctx, method, u, body, hdr)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 3 {
		return &StatusError{Host: resp.Request.URL.Host, Status: resp.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("connectors: reading %s failed", resp.Request.URL.Host)
	}
	if len(raw) > maxBody {
		return fmt.Errorf("connectors: %s answered with more than 32 MB", resp.Request.URL.Host)
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("connectors: %s answered with something that is not the expected JSON", resp.Request.URL.Host)
	}
	return nil
}

// readCapped reads at most max bytes of a response body, reporting whether
// there was more.
func readCapped(r io.Reader, limit int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, fmt.Errorf("connectors: reading the file failed")
	}
	if int64(len(data)) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

// fetch GETs a URL the provider handed back (a pre-authenticated download
// URL), with no credentials, through the guarded client, reading at most max
// bytes. A Range header asks for no more than that.
func (e *Env) fetch(ctx context.Context, hc *http.Client, raw string, limit int64) ([]byte, bool, error) {
	if !e.allowedFetchURL(raw) {
		return nil, false, errors.New("connectors: the provider gave a download address that is not https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, false, errors.New("connectors: the provider gave an unusable download address")
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", limit))
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("connectors: download from %s failed: %w", req.URL.Host, scrub(err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		return nil, false, &RateLimited{After: max(retryAfter(resp.Header, time.Now()), 5*time.Second)}
	case resp.StatusCode/100 != 2:
		return nil, false, &StatusError{Host: req.URL.Host, Status: resp.StatusCode}
	}
	data, more, err := readCapped(resp.Body, limit)
	if err != nil {
		return nil, false, err
	}
	// A 206 answers the range; whether there was more is in Content-Range.
	if resp.StatusCode == http.StatusPartialContent {
		if _, total, ok := strings.Cut(resp.Header.Get("Content-Range"), "/"); ok {
			if n, err := strconv.ParseInt(total, 10, 64); err == nil && n > int64(len(data)) {
				more = true
			}
		}
	}
	return data, more, nil
}

// scrub drops the URL from a transport error, which can carry a token in
// its query.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// tokenError turns a token endpoint failure into a message that says which
// way it failed without echoing the endpoint's body.
func tokenError(err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.Response != nil {
		if re.Response.StatusCode == http.StatusTooManyRequests {
			return &RateLimited{After: max(retryAfter(re.Response.Header, time.Now()), 30*time.Second)}
		}
		return fmt.Errorf("connectors: the token endpoint refused the credential (%d)", re.Response.StatusCode)
	}
	var rl *RateLimited
	if errors.As(err, &rl) {
		return rl
	}
	if strings.HasPrefix(err.Error(), "connectors: ") {
		return err
	}
	return fmt.Errorf("connectors: getting a token failed: %w", scrub(err))
}

// bearer is an auth function from a token source.
func bearer(ts oauth2.TokenSource) func(context.Context, *http.Request) error {
	return func(_ context.Context, req *http.Request) error {
		tok, err := ts.Token()
		if err != nil {
			return err
		}
		tok.SetAuthHeader(req)
		return nil
	}
}

// sameHost reports whether next stays on base's scheme and host: a
// provider's next-page link is followed only then.
func sameHost(next, base string) bool {
	n, err1 := url.Parse(next)
	b, err2 := url.Parse(base)
	return err1 == nil && err2 == nil && n.Scheme == b.Scheme && n.Host == b.Host
}

// withClient makes the oauth2 package fetch tokens with c.
func withClient(ctx context.Context, c *http.Client) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, c)
}

// rawJSON holds an answer to decode more than once (a page's next link,
// then its items).
type rawJSON []byte

func (r *rawJSON) UnmarshalJSON(b []byte) error {
	*r = append((*r)[:0], b...)
	return nil
}

func (r rawJSON) decode(out any) error {
	if err := json.Unmarshal(r, out); err != nil {
		return errors.New("connectors: the provider answered with something that is not the expected JSON")
	}
	return nil
}
