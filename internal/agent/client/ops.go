package client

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

	"github.com/dataspace-security/dssone/internal/protocol"
)

// ErrOpsUnavailable means the control plane does not serve the ops document
// (an older server, or one with no key encryption key).
var ErrOpsUnavailable = errors.New("client: the control plane does not serve the ops document")

// uploadTimeout bounds one retrieved-file upload: generous, because a 100 MB
// file over a slow link is still a legitimate upload.
const uploadTimeout = 30 * time.Minute

// Ops fetches this device's signed ops document. The caller verifies it.
func (c *Client) Ops(ctx context.Context) (protocol.SignedOpsSettings, error) {
	target := *c.base
	target.Path = protocol.OpsPath

	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return protocol.SignedOpsSettings{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return protocol.SignedOpsSettings{}, fmt.Errorf("client: ops: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return protocol.SignedOpsSettings{}, ErrUnauthorized
	case http.StatusNotFound, http.StatusServiceUnavailable:
		return protocol.SignedOpsSettings{}, ErrOpsUnavailable
	default:
		return protocol.SignedOpsSettings{}, fmt.Errorf("client: ops: %s", statusDetail(resp))
	}
	var out protocol.SignedOpsSettings
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return protocol.SignedOpsSettings{}, fmt.Errorf("client: decode ops: %w", err)
	}
	return out, nil
}

// ReportIsolation tells the control plane what the device did about an
// isolation order.
func (c *Client) ReportIsolation(ctx context.Context, r protocol.IsolationReport) error {
	return c.postJSON(ctx, protocol.OpsIsolationPath, r, nil, shortTimeout)
}

// PostFIM sends the device's quiet-FIM roll-up.
func (c *Client) PostFIM(ctx context.Context, r protocol.FIMReport) error {
	return c.postJSON(ctx, protocol.FIMReportPath, r, nil, shortTimeout)
}

// PostBaseline sends the device's configuration baseline evaluation.
func (c *Client) PostBaseline(ctx context.Context, r protocol.BaselineReport) error {
	return c.postJSON(ctx, protocol.BaselineReportPath, r, nil, shortTimeout)
}

// PostHostReport sends the periodic host report: local administrators,
// launches, and (on a server) listening ports and connections.
func (c *Client) PostHostReport(ctx context.Context, r protocol.HostReport) error {
	return c.postJSON(ctx, protocol.HostReportPath, r, nil, shortTimeout)
}

// UploadRetrieval sends a retrieved file's bytes for one retrieval. size is
// the exact length of body and sum its hex SHA-256, which the server checks.
func (c *Client) UploadRetrieval(ctx context.Context, retrievalID string, body io.Reader, size int64, sum string) error {
	target := *c.base
	path := strings.Replace(protocol.RetrievalUploadPath, "{id}", retrievalID, 1)
	target.Path = path
	target.RawPath = strings.Replace(protocol.RetrievalUploadPath, "{id}", url.PathEscape(retrievalID), 1)

	ctx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target.String(), body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(protocol.RetrievalSHA256Header, sum)

	resp, err := c.streamClient().Do(req)
	if err != nil {
		return fmt.Errorf("client: upload retrieval: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return ErrUnauthorized
	case resp.StatusCode >= 300:
		return fmt.Errorf("client: upload retrieval: %s", statusDetail(resp))
	}
	return nil
}
