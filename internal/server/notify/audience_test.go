package notify

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// A workspace-wide notice goes to the console roles only: an employee-role
// account (the self-service portal's) never hears of someone else's
// incident. A notice addressed to that employee by name still reaches them.
func TestWorkspaceNoticesSkipEmployeesNamedNoticesReachThem(t *testing.T) {
	h := newHarness(t, "notifyroles")
	ctx := context.Background()
	admin := h.user(t, "admin@alpha.example", "admin")
	auditor := h.user(t, "auditor@alpha.example", "auditor")
	emp := h.user(t, "emp@alpha.example", "employee")

	h.svc.Emit(ctx, h.tenant.ID, IncidentCritical, Payload{Title: "Critical incident opened", Body: "x", Link: "/incidents"})
	for _, u := range []store.User{admin, auditor} {
		if rows, _ := h.feed(t, u.ID); len(rows) != 1 {
			t.Errorf("%s: %d rows, want the workspace notice", u.Email, len(rows))
		}
	}
	if rows, _ := h.feed(t, emp.ID); len(rows) != 0 {
		t.Fatalf("employee got %d workspace-wide rows, want none", len(rows))
	}
	h.mail.mu.Lock()
	for _, m := range h.mail.sent {
		if m.To == emp.Email {
			t.Error("employee was emailed a workspace-wide notice")
		}
	}
	h.mail.mu.Unlock()

	id := emp.ID
	h.svc.Emit(ctx, h.tenant.ID, ServiceRequestDecided, Payload{
		Title: "Your request was approved", Body: "y", Link: "/my-requests", Recipient: &id,
	})
	if rows, _ := h.feed(t, emp.ID); len(rows) != 1 || rows[0].Kind != string(ServiceRequestDecided) {
		t.Fatalf("employee feed = %+v, want their own decision", rows)
	}
	if rows, _ := h.feed(t, admin.ID); len(rows) != 1 {
		t.Fatalf("admin got the employee's own notice: %d rows", len(rows))
	}
}

func TestDefinitionAudience(t *testing.T) {
	var wide Definition
	for _, r := range ConsoleRoles {
		if !wide.hears(r) {
			t.Errorf("default audience misses %s", r)
		}
	}
	if wide.hears("employee") {
		t.Error("default audience includes employee")
	}
	narrow := Definition{Roles: approverRoles}
	if narrow.hears("auditor") || !narrow.hears("owner") {
		t.Error("an approver-only kind must reach owners and not auditors")
	}
}
