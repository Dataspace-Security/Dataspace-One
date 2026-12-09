// Package indexed reads repository names a coding assistant reports as
// indexed. It reads names. It does not read file bytes or embeddings, and
// it is not a Copilot or Cursor client.
package indexed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/namepage"
	"github.com/dataspace-security/dssone/internal/server/siem"
)

const maxBody = 2 << 20

// ReadURL is the one GET. The operator names the host. The path is this product's.
func ReadURL(base string) (string, error) {
	raw := strings.TrimSpace(base)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "ssh:") || strings.HasPrefix(lower, "git@") || strings.Contains(lower, "ssh://") {
		return "", errors.New("indexed: use an https address; this product does not SSH")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("indexed: the address must be https, with no user name")
	}
	if u.Port() == "22" {
		return "", errors.New("indexed: port 22 is not this read")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("indexed: give the host, not a path")
	}
	u.Path = "/v1/indexed-repos"
	u.RawQuery = "limit=100"
	return u.String(), nil
}

// Allow reports whether raw is the repository-name read.
func Allow(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Port() == "22" {
		return errors.New("indexed: not a repository-name read")
	}
	lower := strings.ToLower(u.Path)
	if strings.Contains(lower, "embed") || strings.Contains(lower, "content") || strings.Contains(lower, "file") || strings.Contains(lower, "delete") {
		return errors.New("indexed: not a repository-name read")
	}
	if u.Path == "/v1/indexed-repos" && pagedQuery(u.RawQuery) {
		return nil
	}
	return errors.New("indexed: not a repository-name read")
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
		return nil, errors.New("indexed: no token")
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
	if len(body) > maxBody {
		return nil, errors.New("indexed: the read is larger than 2 MB")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("indexed: read returned %s", resp.Status)
	}
	return body, nil
}

// ParseNames reads repository names. File bytes and embeddings are not fields, so they are not kept.
func ParseNames(body []byte) ([]string, error) {
	var page struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(body, &page); err != nil || page.Names == nil {
		return nil, errors.New("indexed: the response was not a name list")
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
		if len(out) == namepage.MaxNames {
			break
		}
	}
	return out, nil
}

// pagedQuery is the first page's query, or a later page's: limit=100 and,
// after the first, one cursor the previous page returned.
func pagedQuery(raw string) bool {
	if raw == "limit=100" {
		return true
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) != 2 || len(q["limit"]) != 1 || q.Get("limit") != "100" || len(q["cursor"]) != 1 {
		return false
	}
	return namepage.CleanCursor(q.Get("cursor"))
}

// pageURL is the first-page URL with a cursor. Same host, same path: the
// remote chooses only the cursor, never where the next request goes.
func pageURL(first, cursor string) (string, error) {
	u, err := url.Parse(first)
	if err != nil {
		return "", err
	}
	if cursor != "" {
		u.RawQuery = url.Values{"limit": {"100"}, "cursor": {cursor}}.Encode()
	}
	return u.String(), nil
}

// ReadAll reads every page from first (ReadURL's address), following the
// response's "next" cursor, up to namepage.MaxNames entries. Any page failing
// fails the read.
func (c *Client) ReadAll(ctx context.Context, first, token string) ([]string, error) {
	return namepage.Collect(ctx, func(ctx context.Context, cursor string) ([]string, string, error) {
		raw, err := pageURL(first, cursor)
		if err != nil {
			return nil, "", err
		}
		body, err := c.Get(ctx, raw, token)
		if err != nil {
			return nil, "", err
		}
		entries, err := ParseNames(body)
		if err != nil {
			return nil, "", err
		}
		var page struct {
			Next string `json:"next"`
		}
		_ = json.Unmarshal(body, &page)
		return entries, strings.TrimSpace(page.Next), nil
	})
}
