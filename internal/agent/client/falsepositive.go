package client

import (
	"context"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// falsePositivesPath is where the agent sends an employee's "Report as
// false positive" on a block or warn message.
const falsePositivesPath = "/api/agent/v1/false-positives"

// ReportFalsePositive sends one report. A 429 (the control plane's
// per-device limit) comes back as *RateLimitedError.
func (c *Client) ReportFalsePositive(ctx context.Context, report protocol.FalsePositiveReport) (protocol.FalsePositiveReportResponse, error) {
	var resp protocol.FalsePositiveReportResponse
	err := c.postJSON(ctx, falsePositivesPath, report, &resp, shortTimeout)
	return resp, err
}
