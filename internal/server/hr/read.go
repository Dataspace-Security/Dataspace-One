// Package hr reads email addresses of people who are leaving, from an
// address the workspace connected. It reads that list. It does not talk to
// Okta, Entra, or Workday, and it does not read role changes or performance
// plans.
package hr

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
		return "", errors.New("hr: use an https address; this product does not SSH")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("hr: the address must be https, with no user name")
	}
	if u.Port() == "22" {
		return "", errors.New("hr: port 22 is not this read")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("hr: give the host, not a path")
	}
	u.Path = "/v1/leavers"
	u.RawQuery = "limit=100"
	return u.String(), nil
}

// Allow reports whether raw is the leavers read.
func Allow(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Port() == "22" {
		return errors.New("hr: not a leavers read")
	}
	lower := strings.ToLower(u.Path)
	if strings.Contains(lower, "user") || strings.Contains(lower, "group") || strings.Contains(lower, "write") || strings.Contains(lower, "delete") {
		return errors.New("hr: not a leavers read")
	}
	if u.Path == "/v1/leavers" && pagedQuery(u.RawQuery) {
		return nil
	}
	return errors.New("hr: not a leavers read")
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

// Get fetches the leavers list. Any other address is refused before a
// connection is opened.
func (c *Client) Get(ctx context.Context, rawURL, token string) ([]byte, error) {
	if err := Allow(rawURL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("hr: no token")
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
		return nil, errors.New("hr: the read is larger than 2 MB")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hr: read returned %s", resp.Status)
	}
	return body, nil
}

// ParseEmails reads a list of email addresses. Anything else in the JSON is ignored.
func ParseEmails(body []byte) ([]string, error) {
	var page struct {
		Emails []string `json:"emails"`
	}
	if err := json.Unmarshal(body, &page); err != nil || page.Emails == nil {
		return nil, errors.New("hr: the response was not an email list")
	}
	return clean(page.Emails), nil
}

func clean(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, n := range in {
		n = strings.ToLower(strings.TrimSpace(n))
		if !emailOK(n) {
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
	return out
}

func emailOK(n string) bool {
	if len(n) < 3 || len(n) > 200 || strings.ContainsAny(n, " \r\n\x00") {
		return false
	}
	at := strings.IndexByte(n, '@')
	if at <= 0 || at != strings.LastIndexByte(n, '@') || at == len(n)-1 {
		return false
	}
	domain := n[at+1:]
	return strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".")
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
		entries, err := ParseEmails(body)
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
