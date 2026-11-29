package agent

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// approvalPollInterval is how often pending remote-approval requests are
// checked for a decision. Not urgent -- a human is deciding on their own
// schedule, nothing here is holding a connection open the way a long-poll
// does -- but frequent enough that a user's next retry, a minute or two
// later, finds the cache already caught up.
const approvalPollInterval = 5 * time.Second

// approvalLoop files queued approval requests and polls the ones still
// pending, until ctx ends.
//
// The browser server owns the cache and the filing queue
// (internal/agent/browser/approvals.go); this loop owns every network call
// the feature makes. That split exists for the same reason Handle() itself
// never calls the control plane: an approve verdict must never make the
// browser channel's own request/response cycle wait on the network, so
// nothing in that package is allowed to hold a client.
func (a *Agent) approvalLoop(ctx context.Context) {
	ticker := time.NewTicker(approvalPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case filing := <-a.browser.ApprovalFilings():
			if err := a.fileApproval(ctx, filing); errors.Is(err, client.ErrUnauthorized) {
				if !a.waitAfterRejection(ctx) {
					return
				}
			}
		case <-ticker.C:
			if err := a.pollApprovals(ctx); errors.Is(err, client.ErrUnauthorized) {
				if !a.waitAfterRejection(ctx) {
					return
				}
			}
		}
	}
}

// fileApproval hands one queued request to the control plane. A failure
// here is not retried by this call: the cache entry fileApproval already
// optimistically created is discarded, so the next attempt of the same
// content files fresh rather than waiting out ApprovalCacheTTL believing a
// request exists that never actually reached the server.
func (a *Agent) fileApproval(ctx context.Context, filing browser.ApprovalFiling) error {
	resp, err := a.api().RequestApproval(ctx, protocol.ApprovalRequest{
		DedupeKey: filing.DedupeKey,
		Channel:   filing.Channel,
		ActorUser: cmp.Or(filing.ActorUser, a.user),
		Message:   filing.Message,
		Kind:      filing.Kind,
		Reason:    filing.Reason,
		Duration:  filing.Duration,
		PolicyID:  filing.PolicyID,

		Destination: filing.Destination,
		EventID:     filing.EventID,
		Operation:   filing.Operation,
	})
	if err != nil {
		a.log.Warn("could not file an approval request", "err", err)
		a.browser.ForgetApproval(filing.DedupeKey)
		return err
	}
	a.browser.NoteApprovalFiled(filing.DedupeKey, resp.ID, resp.Status)
	if filing.Kind == protocol.ApprovalKindException {
		// Someone is waiting on an approver: ask after the device's
		// exceptions often for a while, so an approval reaches them on
		// their next try rather than minutes later.
		a.exceptionFastUntil.Store(time.Now().Add(exceptionFastWindow).UnixNano())
	}
	return nil
}

// pollApprovals checks every request still awaiting a decision. One id not
// found (client.ErrApprovalNotFound) only forgets that one key; an
// unauthorized certificate is reported to the caller, which stops the whole
// loop the same way commandLoop does.
func (a *Agent) pollApprovals(ctx context.Context) error {
	for key, id := range a.browser.PendingApprovalIDs() {
		if ctx.Err() != nil {
			return nil
		}

		resp, err := a.api().ApprovalStatus(ctx, id)
		switch {
		case errors.Is(err, client.ErrApprovalNotFound):
			a.browser.ForgetApproval(key)
		case errors.Is(err, client.ErrUnauthorized):
			return err
		case err != nil:
			a.log.Debug("approval status poll failed", "id", id, "err", err)
		case resp.Status != protocol.ApprovalStatusPending:
			a.browser.NoteApprovalDecision(key, id, resp.Status, resp.Note)
			// An exception decided: the grant, or the decline, is in the
			// device's exceptions document; fetch it now.
			if isExceptionKey(key) {
				a.kickExceptions()
			}
		}
	}
	return nil
}
