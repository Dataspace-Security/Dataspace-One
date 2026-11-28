package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// agentUpdatePath is where the control plane serves agent release binaries
// to enrolled devices: /api/agent/v1/update/<version>/<file>.
const agentUpdatePath = "/api/agent/v1/update/"

// agentUpdateTimeout bounds one binary download.
const agentUpdateTimeout = 30 * time.Minute

// ErrAgentUpdateNotServed is a 404: the control plane does not have that
// version's file to hand out.
var ErrAgentUpdateNotServed = errors.New("client: the control plane does not serve that agent release")

// AgentUpdateFile opens one agent release file for download, over the same
// mTLS transport and proxy as every other call. The caller closes it, and
// must check what it reads against the signed SHA-256: this only fetches.
func (c *Client) AgentUpdateFile(ctx context.Context, version, file string) (io.ReadCloser, error) {
	target := *c.base
	target.Path = agentUpdatePath + version + "/" + file
	target.RawPath = agentUpdatePath + url.PathEscape(version) + "/" + url.PathEscape(file)

	ctx, cancel := context.WithTimeout(ctx, agentUpdateTimeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		cancel()
		return nil, err
	}
	resp, err := c.streamClient().Do(req)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("client: agent update download: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}, nil
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		err = ErrUnauthorized
	case resp.StatusCode == http.StatusNotFound:
		err = ErrAgentUpdateNotServed
	case resp.StatusCode == http.StatusTooManyRequests:
		err = &RateLimitedError{RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	default:
		err = fmt.Errorf("client: agent update download: %s", statusDetail(resp))
	}
	resp.Body.Close()
	cancel()
	return nil, err
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}
