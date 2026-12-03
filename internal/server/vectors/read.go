// Package vectors reads names of vector indexes. It does not read vectors
// or the text that was embedded.
package vectors

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

const maxBody = 1 << 20

// ReadURL is the one GET. The operator names the host. The path is this product's.
func ReadURL(base string) (string, error) {
	raw := strings.TrimSpace(base)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "ssh:") || strings.Contains(lower, "ssh://") {
		return "", errors.New("vectors: use an https address")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("vectors: the address must be https, with no user name")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("vectors: give the host, not a path")
	}
	u.Path = "/v1/vector-indexes"
	u.RawQuery = "limit=100"
	return u.String(), nil
}

// Allow reports whether raw is that read.
func Allow(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("vectors: not an index-name read")
	}
	lower := strings.ToLower(u.Path)
	if strings.Contains(lower, "embed") || strings.Contains(lower, "query") || strings.Contains(lower, "delete") || strings.Contains(lower, "content") {
		return errors.New("vectors: not an index-name read")
	}
	if u.Path == "/v1/vector-indexes" && u.RawQuery == "limit=100" {
		return nil
	}
	return errors.New("vectors: not an index-name read")
}

// Client performs GET requests and nothing else.
type Client struct {
	HTTP  *http.Client
	Reach siem.Reach
}

func (c *Client) client() *http.Client {
	if c != nil && c.HTTP != nil {
		return c.HTTP
	}
	reach := siem.ReachPublic
	if c != nil {
		reach = c.Reach
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:       nil,
			DialContext: reach.DialContext(15 * time.Second),
		},
	}
}

// Get fetches the name list. Any other address is refused before a connection is opened.
func (c *Client) Get(ctx context.Context, rawURL, token string) ([]byte, error) {
	if err := Allow(rawURL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("vectors: no token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody || resp.StatusCode != http.StatusOK {
		return nil, errors.New("vectors: the read failed")
	}
	return body, nil
}

// ParseNames reads index names. A vector is not a field, so it is not kept.
func ParseNames(body []byte) ([]string, error) {
	var page struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(body, &page); err != nil || page.Names == nil {
		return nil, errors.New("vectors: the response was not a name list")
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(page.Names))
	for _, n := range page.Names {
		n = strings.TrimSpace(n)
		if n == "" || len(n) > 200 || strings.ContainsAny(n, "\r\n\x00") {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
		if len(out) == 100 {
			break
		}
	}
	return out, nil
}
