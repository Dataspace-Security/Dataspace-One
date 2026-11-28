package client

import (
	"context"

	"github.com/dataspace-security/dssone/internal/protocol"
)

const tamperPath = "/api/agent/v1/tamper"

// ReportTamper files one tamper event: an uninstall refused for want of a
// code, or one done with it. The server takes the device from the client
// certificate.
func (c *Client) ReportTamper(ctx context.Context, r protocol.TamperReport) error {
	var out struct {
		ID string `json:"id"`
	}
	return c.postJSON(ctx, tamperPath, r, &out, shortTimeout)
}
