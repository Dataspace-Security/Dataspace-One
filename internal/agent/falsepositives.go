package agent

import (
	"context"
	"errors"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// falsePositiveRetries is how many times one report is retried after a
// failure that a retry might fix, and falsePositiveRetryDelay how long
// apart. A report is a courtesy, not evidence: it is not spooled, and one
// that still cannot be sent after a few minutes is dropped and logged.
const (
	falsePositiveRetries    = 3
	falsePositiveRetryDelay = 30 * time.Second
)

// falsePositiveLoop sends queued "Report as false positive" clicks to the
// control plane until ctx ends. Its own loop rather than a case in
// approvalLoop: a slow report must not delay an approval poll a person is
// waiting on, and the reverse.
func (a *Agent) falsePositiveLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case filing := <-a.browser.FalsePositiveFilings():
			if err := a.sendFalsePositive(ctx, filing); errors.Is(err, client.ErrUnauthorized) {
				if !a.waitAfterRejection(ctx) {
					return
				}
			}
		}
	}
}

func (a *Agent) sendFalsePositive(ctx context.Context, filing browser.FalsePositiveFiling) error {
	report := protocol.FalsePositiveReport{
		EventID: filing.EventID, PolicyID: filing.PolicyID, Comment: filing.Comment,
	}
	var err error
	for attempt := 0; attempt <= falsePositiveRetries; attempt++ {
		_, err = a.api().ReportFalsePositive(ctx, report)
		var limited *client.RateLimitedError
		switch {
		case err == nil:
			return nil
		case errors.Is(err, client.ErrUnauthorized), errors.As(err, &limited):
			// Refused, or over the device's limit: retrying makes neither
			// better, and the person was already thanked.
			a.log.Warn("could not report a false positive", "err", err)
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(falsePositiveRetryDelay):
		}
	}
	a.log.Warn("could not report a false positive; dropped", "err", err)
	return err
}
