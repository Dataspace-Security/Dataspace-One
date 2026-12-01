package api_test

// P1-1: the policy change and its audit row must commit or roll back
// together.
//
// Before the handlers moved to one transaction, a policy was created,
// committed, and only then recorded: a lost audit insert left a live rule
// with no record, a silent gap in the hash chain. The test revokes the app
// role's insert on audit_log so the audit write fails exactly where it
// used to be silently dropped, and proves the policy never lands with it.

import (
	"context"
	"testing"
)

func TestPolicyCreateIsAtomicWithItsAuditRow(t *testing.T) {
	f := newFixture(t)
	admin := f.env.AdminConn(t)
	ctx := context.Background()

	policyCount := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx,
			`select count(*) from policies where tenant_id = $1 and name = 'atomic probe'`,
			f.tenantA.ID).Scan(&n); err != nil {
			t.Fatalf("count policies: %v", err)
		}
		return n
	}
	auditCount := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx,
			`select count(*) from audit_log where tenant_id = $1 and action = 'policy.create'`,
			f.tenantA.ID).Scan(&n); err != nil {
			t.Fatalf("count audit: %v", err)
		}
		return n
	}

	create := func() int {
		t.Helper()
		rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
			"name":     "atomic probe",
			"severity": "high",
			"enabled":  false,
			"document": map[string]any{
				"match":  map[string]any{"channel": []string{"usb"}},
				"action": map[string]any{"verdict": "log"},
			},
		})
		return rec.Code
	}

	// 1. Refuse the audit insert: the change must not land either.
	if _, err := admin.Exec(ctx, `revoke insert on audit_log from dlp_app`); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if code := create(); code != 500 {
		t.Fatalf("create with the audit write refused = %d, want 500", code)
	}
	if n := policyCount(); n != 0 {
		t.Fatalf("a live policy with no audit row: %d rows in policies; the change "+
			"must roll back with its failed audit insert", n)
	}
	if n := auditCount(); n != 0 {
		t.Fatalf("%d audit rows for a change that did not commit", n)
	}
	if _, err := admin.Exec(ctx, `grant insert on audit_log to dlp_app`); err != nil {
		t.Fatalf("grant back: %v", err)
	}

	// 2. With the audit insert available, both land together.
	if code := create(); code != 201 {
		t.Fatalf("create with the audit write available = %d, want 201", code)
	}
	if n := policyCount(); n != 1 {
		t.Fatalf("policies rows = %d, want 1", n)
	}
	if n := auditCount(); n != 1 {
		t.Fatalf("audit rows = %d, want 1", n)
	}
}
