package agentapi

import (
	"context"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// SetNotifier makes a newly filed approval request announce itself through
// the notification fan-out, so an approver hears about it without watching
// the queue. Nil leaves the listener silent.
func (s *Server) SetNotifier(n *notify.Service) {
	s.notifier = n
}

// announceApproval emits approval.requested for a request
// CreateApprovalRequest actually created -- a device retrying a still-
// pending prompt returns the same row and announces nothing.
//
// The employee's own message is deliberately not included: it is free text
// they typed about the data they were moving, and may well name it.
func (s *Server) announceApproval(ctx context.Context, device tenancy.Device, req store.ApprovalRequest) {
	if s.notifier == nil {
		return
	}
	host := s.db.DeviceHostname(ctx, device.TenantID, device.DeviceID)
	if req.Kind == store.ApprovalKindException {
		// The reason is left out for the same reason the message is: it is
		// their own words about the data they were moving.
		s.notifier.Emit(ctx, device.TenantID, notify.ApprovalRequested, notify.Payload{
			Title: "Exception requested",
			Body:  notify.DescribeSubject(s.notifier.Who(ctx, device.TenantID, req.ActorUser), req.Channel, host) + " asked for an exception to a policy.",
			Link:  "/approvals",
		})
		return
	}
	s.notifier.Emit(ctx, device.TenantID, notify.ApprovalRequested, notify.Payload{
		Title: "Approval requested",
		Body:  notify.DescribeSubject(s.notifier.Who(ctx, device.TenantID, req.ActorUser), req.Channel, host) + " asked to proceed and is waiting on a decision.",
		Link:  "/approvals",
	})
}
