package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// FileKeys fetches the workspace's file keys for the encrypt verdict.
func (c *Client) FileKeys(ctx context.Context) (protocol.FileKeys, error) {
	target := *c.base
	target.Path = protocol.FileKeysPath
	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return protocol.FileKeys{}, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return protocol.FileKeys{}, fmt.Errorf("client: file keys: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return protocol.FileKeys{}, ErrUnauthorized
	case http.StatusNotFound, http.StatusServiceUnavailable:
		return protocol.FileKeys{}, ErrOpsUnavailable
	default:
		return protocol.FileKeys{}, fmt.Errorf("client: file keys: %s", statusDetail(resp))
	}
	var out protocol.FileKeys
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return protocol.FileKeys{}, fmt.Errorf("client: decode file keys: %w", err)
	}
	return out, nil
}
