package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

const (
	patchSyncPath     = "/api/agent/v1/patch/sync"
	patchDownloadPath = "/api/agent/v1/patch/download"
	patchContentPath  = "/api/agent/v1/patch/content/"
)

var (
	// ErrPatchForbidden is the control plane saying this device may not fetch
	// that package right now (revoked, deployment paused or cancelled). It is
	// NOT ErrUnauthorized: the certificate is fine, only this grant is refused,
	// so the patch loop must keep running (a Cancel in the next sync purges it).
	ErrPatchForbidden = errors.New("client: patch download refused")
	// ErrPatchNotFound means the control plane has no such assignment for this
	// device.
	ErrPatchNotFound = errors.New("client: patch assignment not found")
)

// PatchSync reports inventory and per-target state and returns the server's
// instructions (cancellations, refreshed tickets, rejected reports).
// ErrUnauthorized means the certificate was rejected, exactly as for the other
// loops; a *RateLimitedError carries Retry-After.
func (c *Client) PatchSync(ctx context.Context, req protocol.PatchSyncRequest) (protocol.PatchSyncResponse, error) {
	var out protocol.PatchSyncResponse
	err := c.postJSON(ctx, patchSyncPath, req, &out, shortTimeout)
	return out, err
}

// PatchInstallAllowed asks the control plane whether the assignment can start now.
func (c *Client) PatchInstallAllowed(ctx context.Context, deploymentID, packageID string) (bool, error) {
	var out protocol.PatchInstallCheckResponse
	err := c.postJSON(ctx, protocol.PatchInstallCheckPath, protocol.PatchInstallCheckRequest{
		DeploymentID: deploymentID, PackageID: packageID,
	}, &out, shortTimeout)
	return out.Allowed && err == nil, err
}

// PatchDownloadGrant asks how to fetch the payload of one assignment. The
// control plane re-checks the assignment, the deployment and the package state
// on every call.
func (c *Client) PatchDownloadGrant(ctx context.Context, deploymentID, packageID string) (protocol.PatchDownloadGrant, error) {
	var out protocol.PatchDownloadGrant
	body, err := json.Marshal(protocol.PatchDownloadRequest{DeploymentID: deploymentID, PackageID: packageID})
	if err != nil {
		return out, fmt.Errorf("client: encode request: %w", err)
	}

	target := *c.base
	target.Path = patchDownloadPath

	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return out, fmt.Errorf("client: %s: %w", patchDownloadPath, err)
	}
	defer resp.Body.Close()

	if err := patchStatusError(resp, patchDownloadPath); err != nil {
		return out, err
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return out, fmt.Errorf("client: decode %s response: %w", patchDownloadPath, err)
	}
	return out, nil
}

// PatchContent opens the on-prem stream endpoint for one assignment's payload,
// asking for bytes from rangeStart on. The caller owns (and must close) the
// returned response body; a 200 means the server sent the whole object again, a
// 206 the requested range. Used only when the grant mode is "stream"; the
// presigned mode never touches the control plane.
func (c *Client) PatchContent(ctx context.Context, deploymentID, packageID string, rangeStart int64) (*http.Response, error) {
	target := *c.base
	target.Path = patchContentPath + deploymentID + "/" + packageID
	target.RawPath = patchContentPath + url.PathEscape(deploymentID) + "/" + url.PathEscape(packageID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	if rangeStart > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(rangeStart, 10)+"-")
	}

	resp, err := c.streamClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("client: patch content: %w", err)
	}
	// A 416 is handed back as is: the downloader answers it by discarding its
	// partial file and starting over.
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		if err := patchStatusError(resp, "patch content"); err != nil {
			resp.Body.Close()
			return nil, err
		}
	}
	return resp, nil
}

// streamClient is the no-overall-timeout client for payload bodies.
func (c *Client) streamClient() *http.Client {
	if c.stream != nil {
		return c.stream
	}
	return &http.Client{
		Transport:     c.http.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// patchStatusError maps a patch endpoint's status onto the client's error
// taxonomy. It differs from postJSONHeader in one place on purpose: a 403 here
// is a refused grant (ErrPatchForbidden), not a rejected certificate.
func patchStatusError(resp *http.Response, what string) error {
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusUnauthorized:
		return ErrUnauthorized
	case resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrPatchForbidden, statusDetail(resp))
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrPatchNotFound, statusDetail(resp))
	case resp.StatusCode == http.StatusTooManyRequests:
		return &RateLimitedError{RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	default:
		return fmt.Errorf("client: %s: %s", what, statusDetail(resp))
	}
}

// RelayObject asks for an object a gateway relay does not hold (feature 35).
// It returns either the response with the bytes, or redirect: the presigned
// or vendor URL to fetch without the device certificate. Redirects are never
// followed with the device certificate.
func (c *Client) RelayObject(ctx context.Context, sha string) (resp *http.Response, redirect string, err error) {
	target := *c.base
	target.Path = protocol.RelayObjectPath + url.PathEscape(sha)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, "", err
	}
	hc := *c.streamClient()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err = hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("client: relay object: %w", err)
	}
	if resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusFound {
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if loc == "" {
			return nil, "", errors.New("client: relay object: redirect without a location")
		}
		return nil, loc, nil
	}
	if err := patchStatusError(resp, "relay object"); err != nil {
		resp.Body.Close()
		return nil, "", err
	}
	return resp, "", nil
}
