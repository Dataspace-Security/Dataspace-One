package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Remote connect, the device's calls (internal/server/agentapi/remote.go).
// None of these logs a body: an SDP carries ICE credentials and the ICE
// answer a TURN credential.

// remoteSignalTimeout exceeds the server's 25-second signal poll.
const remoteSignalTimeout = 40 * time.Second

// RemoteConflictError is a 409: the session is no longer where the device
// thought. State is where it is.
type RemoteConflictError struct{ State string }

func (e *RemoteConflictError) Error() string {
	return "client: remote session is " + e.State
}

// ErrRemoteGone means the session does not exist for this device.
var ErrRemoteGone = errors.New("client: remote session not found")

// RemoteState reports what happened in a session.
func (c *Client) RemoteState(ctx context.Context, sessionID string, rep protocol.RemoteStateReport) (protocol.RemoteStateAnswer, error) {
	var out protocol.RemoteStateAnswer
	err := c.remoteDo(ctx, http.MethodPost, protocol.RemotePath(protocol.RemoteStatePath, sessionID), "", rep, &out, shortTimeout)
	return out, err
}

// RemoteSignals waits for the technician's messages after the cursor.
func (c *Client) RemoteSignals(ctx context.Context, sessionID string, after int64) (protocol.RemoteSignalBatch, error) {
	var out protocol.RemoteSignalBatch
	err := c.remoteDo(ctx, http.MethodGet, protocol.RemotePath(protocol.RemoteSignalPath, sessionID),
		"after="+strconv.FormatInt(after, 10), nil, &out, remoteSignalTimeout)
	return out, err
}

// PostRemoteSignal sends the device's answer, or a goodbye.
func (c *Client) PostRemoteSignal(ctx context.Context, sessionID string, sig protocol.RemoteSignal) error {
	return c.remoteDo(ctx, http.MethodPost, protocol.RemotePath(protocol.RemoteSignalPath, sessionID), "", sig, nil, shortTimeout)
}

// RemoteICE fetches the device's ICE servers for a session.
func (c *Client) RemoteICE(ctx context.Context, sessionID string) (protocol.RemoteICEConfig, error) {
	var out protocol.RemoteICEConfig
	err := c.remoteDo(ctx, http.MethodGet, protocol.RemotePath(protocol.RemoteICEPath, sessionID), "", nil, &out, shortTimeout)
	return out, err
}

func (c *Client) remoteDo(ctx context.Context, method, path, query string, in, out any, timeout time.Duration) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("client: encode request: %w", err)
		}
		body = bytes.NewReader(raw)
	}
	target := *c.base
	target.Path = path
	target.RawQuery = query

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("client: remote %s: %w", method, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return ErrUnauthorized
	case resp.StatusCode == http.StatusNotFound:
		return ErrRemoteGone
	case resp.StatusCode == http.StatusConflict:
		var a protocol.RemoteStateAnswer
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&a)
		return &RemoteConflictError{State: a.State}
	case resp.StatusCode >= 300:
		// Not statusDetail: nothing from a remote session's body goes into a
		// log line, however unlikely it is to hold anything.
		return fmt.Errorf("client: remote %s: %s", method, resp.Status)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("client: decode remote response: %w", err)
	}
	return nil
}
