package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// UploadActivity sends one batch of activity records and daily receipts
// (docs/design/ACTIVITY_LOG.md), gzip-compressed: the records are repetitive
// metadata and compress about eight to one.
func (c *Client) UploadActivity(ctx context.Context, batch protocol.ActivityBatch) (protocol.ActivityAck, error) {
	var ack protocol.ActivityAck
	body, err := json.Marshal(batch)
	if err != nil {
		return ack, fmt.Errorf("client: encode activity: %w", err)
	}
	var zbuf bytes.Buffer
	zw := gzip.NewWriter(&zbuf)
	if _, err := zw.Write(body); err != nil {
		return ack, err
	}
	if err := zw.Close(); err != nil {
		return ack, err
	}

	target := *c.base
	target.Path = protocol.ActivityPath
	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), &zbuf)
	if err != nil {
		return ack, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")

	resp, err := c.http.Do(req)
	if err != nil {
		return ack, fmt.Errorf("client: %s: %w", protocol.ActivityPath, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return ack, ErrUnauthorized
	case resp.StatusCode == http.StatusTooManyRequests:
		return ack, &RateLimitedError{RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	case resp.StatusCode >= 300:
		return ack, &statusError{code: resp.StatusCode,
			msg: fmt.Sprintf("client: %s: %s", protocol.ActivityPath, statusDetail(resp))}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ack); err != nil {
		return ack, fmt.Errorf("client: decode activity ack: %w", err)
	}
	return ack, nil
}

// IsNotServed reports whether err is the control plane saying it does not take
// this request at all right now: 404 from a server that predates it, 503 when
// the feature is switched off or its storage is not configured. The caller
// keeps what it has and asks again much later.
func IsNotServed(err error) bool {
	var se *statusError
	return errors.As(err, &se) && (se.code == http.StatusNotFound || se.code == http.StatusServiceUnavailable)
}
