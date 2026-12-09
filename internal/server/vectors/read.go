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

	"github.com/dataspace-security/dssone/internal/server/namepage"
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
	if u.Path == "/v1/vector-indexes" && pagedQuery(u.RawQuery) {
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

// pagedQuery is the first page's query, or a later page's: limit=100 and,
// after the first, one cursor the previous page returned.
func pagedQuery(raw string) bool {
	if raw == "limit=100" {
		return true
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) != 2 || q.Get("limit") != "100" || len(q["limit"]) != 1 || len(q["cursor"]) != 1 {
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

// ParsePage reads one page: its names and the cursor for the next ("" at
// the end). Only those two fields are read.
func ParsePage(body []byte) ([]string, string, error) {
	var page struct {
		Names []string `json:"names"`
		Next  string   `json:"next"`
	}
	if err := json.Unmarshal(body, &page); err != nil || page.Names == nil {
		return nil, "", errors.New("vectors: the response was not a name list")
	}
	return page.Names, strings.TrimSpace(page.Next), nil
}

// ParseNames reads one page's names, cleaned.
func ParseNames(body []byte) ([]string, error) {
	names, _, err := ParsePage(body)
	if err != nil {
		return nil, err
	}
	return namepage.Collect(context.Background(), func(context.Context, string) ([]string, string, error) {
		return names, "", nil
	})
}

// ReadAll reads every page from first (ReadURL's address), up to
// namepage.MaxNames names. Any page failing fails the read.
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
		return ParsePage(body)
	})
}
