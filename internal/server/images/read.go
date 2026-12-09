// Package images reads container image names from a registry or a Kubernetes
// API the workspace connected. It reads. There is no SSH, no pod exec, and
// no path other than the catalogue or the pod list.
package images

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

// ReadURL is the one GET for this kind. The operator names the host. The
// path is this product's, so a saved connection cannot be aimed at exec,
// attach, or a shell.
func ReadURL(kind, base string) (string, error) {
	kind = strings.TrimSpace(kind)
	raw := strings.TrimSpace(base)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "ssh:") || strings.HasPrefix(lower, "git@") || strings.Contains(lower, "ssh://") {
		return "", errors.New("images: use an https address; this product does not SSH")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("images: the address must be https, with no user name")
	}
	if u.Port() == "22" {
		return "", errors.New("images: port 22 is not a registry or a cluster API")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("images: give the host, not a path")
	}
	switch kind {
	case "registry":
		u.Path = "/v2/_catalog"
		u.RawQuery = "n=100"
	case "kubernetes":
		u.Path = "/api/v1/pods"
		u.RawQuery = "limit=100"
	default:
		return "", errors.New("images: kind must be registry or kubernetes")
	}
	return u.String(), nil
}

// Allow reports whether raw is one of the two reads.
func Allow(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Port() == "22" {
		return errors.New("images: not a catalogue or pod read")
	}
	if strings.Contains(strings.ToLower(u.Path), "exec") || strings.Contains(strings.ToLower(u.Path), "attach") {
		return errors.New("images: not a catalogue or pod read")
	}
	switch {
	case u.Path == "/v2/_catalog" && pagedQuery(u.RawQuery, "n", "last"):
		return nil
	case u.Path == "/api/v1/pods" && pagedQuery(u.RawQuery, "limit", "continue"):
		return nil
	default:
		return errors.New("images: not a catalogue or pod read")
	}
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

// Get fetches a catalogue or a pod list. Any other address is refused
// before a connection is opened.
func (c *Client) Get(ctx context.Context, rawURL, token string) ([]byte, error) {
	if err := Allow(rawURL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("images: no token")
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
		return nil, errors.New("images: the read is larger than 2 MB")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("images: read returned %s", resp.Status)
	}
	return body, nil
}

// pagedQuery is the first page's query (size=100 alone) or a later page's:
// size=100 and one cursor parameter. The registry pages by the last
// repository name (OCI distribution "last"), a cluster by its continue token.
func pagedQuery(raw, size, cursor string) bool {
	if raw == size+"=100" {
		return true
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q) != 2 || len(q[size]) != 1 || q.Get(size) != "100" || len(q[cursor]) != 1 {
		return false
	}
	return namepage.CleanCursor(q.Get(cursor))
}

// pageURL is the first-page URL with the cursor. Same host and path: the
// remote chooses only the cursor value, never where the next request goes.
func pageURL(kind, first, cursor string) (string, error) {
	u, err := url.Parse(first)
	if err != nil {
		return "", err
	}
	if cursor != "" {
		if kind == "kubernetes" {
			u.RawQuery = url.Values{"limit": {"100"}, "continue": {cursor}}.Encode()
		} else {
			u.RawQuery = url.Values{"n": {"100"}, "last": {cursor}}.Encode()
		}
	}
	return u.String(), nil
}

// catalogPage reads one catalogue page. A full page may have more after it;
// the next request starts after its last repository.
func catalogPage(body []byte) ([]string, string, error) {
	// The key must be there; its value may be null, which some registries
	// send for the empty page after a full one.
	var keys map[string]json.RawMessage
	var page struct {
		Repositories []string `json:"repositories"`
	}
	if json.Unmarshal(body, &keys) != nil || keys["repositories"] == nil || json.Unmarshal(body, &page) != nil {
		return nil, "", errors.New("images: the registry response was not a catalogue")
	}
	next := ""
	if n := len(page.Repositories); n >= namepage.PageSize {
		next = page.Repositories[n-1]
	}
	return page.Repositories, next, nil
}

// podPage reads image names from one pod-list page and its continue token.
// Commands, environment, and addresses in the response are not kept.
func podPage(body []byte) ([]string, string, error) {
	var page struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []struct {
			Spec struct {
				Containers []struct {
					Image string `json:"image"`
				} `json:"containers"`
				InitContainers []struct {
					Image string `json:"image"`
				} `json:"initContainers"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &page); err != nil || page.Items == nil {
		return nil, "", errors.New("images: the cluster response was not a pod list")
	}
	var names []string
	for _, item := range page.Items {
		for _, c := range item.Spec.Containers {
			names = append(names, c.Image)
		}
		for _, c := range item.Spec.InitContainers {
			names = append(names, c.Image)
		}
	}
	return names, strings.TrimSpace(page.Metadata.Continue), nil
}

// ParseCatalog reads one OCI registry catalogue page.
func ParseCatalog(body []byte) ([]string, error) {
	names, _, err := catalogPage(body)
	if err != nil {
		return nil, err
	}
	return CleanNames(names), nil
}

// ParsePods reads image names from one pod-list page.
func ParsePods(body []byte) ([]string, error) {
	names, _, err := podPage(body)
	if err != nil {
		return nil, err
	}
	return CleanNames(names), nil
}

// ReadAll reads every page of the catalogue or pod list from first
// (ReadURL's address), up to namepage.MaxNames names. Any page failing fails
// the read.
func (c *Client) ReadAll(ctx context.Context, kind, first, token string) ([]string, error) {
	parse := catalogPage
	if kind == "kubernetes" {
		parse = podPage
	}
	return namepage.Collect(ctx, func(ctx context.Context, cursor string) ([]string, string, error) {
		raw, err := pageURL(kind, first, cursor)
		if err != nil {
			return nil, "", err
		}
		body, err := c.Get(ctx, raw, token)
		if err != nil {
			return nil, "", err
		}
		return parse(body)
	})
}

// CleanNames keeps up to namepage.MaxNames distinct names. A blank, a newline, or a name
// longer than 200 characters is dropped.
func CleanNames(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, n := range in {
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
	return out
}
