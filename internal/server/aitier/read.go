package aitier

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

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
)

const maxBody = 1 << 20

// ReadURL is the one GET. The operator names the host. The path is this product's.
func ReadURL(base string) (string, error) {
	raw := strings.TrimSpace(base)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "ssh:") || strings.Contains(lower, "ssh://") {
		return "", errors.New("aitier: use an https address")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("aitier: the address must be https, with no user name")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("aitier: give the host, not a path")
	}
	u.Path = "/v1/ai-host-tiers"
	u.RawQuery = "limit=40"
	return u.String(), nil
}

// Allow reports whether raw is that read.
func Allow(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("aitier: not a tier read")
	}
	lower := strings.ToLower(u.Path)
	if strings.Contains(lower, "contract") || strings.Contains(lower, "admin") || strings.Contains(lower, "delete") {
		return errors.New("aitier: not a tier read")
	}
	if u.Path == "/v1/ai-host-tiers" && u.RawQuery == "limit=40" {
		return nil
	}
	return errors.New("aitier: not a tier read")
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

// Get fetches the tier list. Any other address is refused before a connection is opened.
func (c *Client) Get(ctx context.Context, rawURL, token string) ([]byte, error) {
	if err := Allow(rawURL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("aitier: no token")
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
		return nil, errors.New("aitier: the read failed")
	}
	return body, nil
}

// ParseTiers reads hosts and tiers. An empty list is refused so a bad read cannot clear the labels.
func ParseTiers(body []byte) ([]store.AIHostTier, error) {
	var page struct {
		Hosts []store.AIHostTier `json:"hosts"`
	}
	if err := json.Unmarshal(body, &page); err != nil || len(page.Hosts) == 0 || len(page.Hosts) > 40 {
		return nil, errors.New("aitier: the response was not a tier list")
	}
	seen := map[string]bool{}
	out := make([]store.AIHostTier, 0, len(page.Hosts))
	for _, row := range page.Hosts {
		host, err := Host(row.Host)
		if err != nil {
			return nil, err
		}
		tier, err := Tier(row.Tier)
		if err != nil {
			return nil, err
		}
		if seen[host] {
			return nil, fmt.Errorf("aitier: host listed twice: %s", host)
		}
		seen[host] = true
		out = append(out, store.AIHostTier{Host: host, Tier: tier})
	}
	return out, nil
}
