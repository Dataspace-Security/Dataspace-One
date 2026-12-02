package agentapi

import (
	"context"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// noteEnforcementFailOpen tells the workspace once a day that a shim
// allowed an operation because the decision did not answer in time.
func (s *Server) noteEnforcementFailOpen(ctx context.Context, tenantID uuid.UUID, added int64) {
	if s.notifier == nil {
		return
	}
	key := time.Now().UTC().Format("2006-01-02")
	claimed, err := s.db.ClaimNotification(ctx, tenantID, "enforcement_fail_open", key)
	if err != nil || !claimed {
		return
	}
	s.notifier.Emit(ctx, tenantID, notify.EnforcementFailOpen, notify.Payload{
		Title: "Enforcement allowed an operation it did not decide",
		Body:  "A device's shim timed out and allowed the operation. The new timeouts since the last check-in on the device that reported them: " + itoa(added) + ".",
		Link:  "/devices",
	})
}

// noteEnforcementOverloaded is the same notice for the other way the
// engine fails open: its decision queue was full, so it allowed the
// operation without deciding it at all. One timeout is a slow decision;
// a wave of overloads is the whole engine saturated, and until the
// heartbeat carried the counter (0370) that failure was invisible.
func (s *Server) noteEnforcementOverloaded(ctx context.Context, tenantID uuid.UUID, added int64) {
	if s.notifier == nil {
		return
	}
	key := time.Now().UTC().Format("2006-01-02")
	claimed, err := s.db.ClaimNotification(ctx, tenantID, "enforcement_overloaded", key)
	if err != nil || !claimed {
		return
	}
	s.notifier.Emit(ctx, tenantID, notify.EnforcementOverloaded, notify.Payload{
		Title: "Enforcement engine saturated; operations let through",
		Body:  "A device's decision queue was full and it allowed operations it did not decide. The new overloads since the last check-in on the device that reported them: " + itoa(added) + ".",
		Link:  "/devices",
	})
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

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
