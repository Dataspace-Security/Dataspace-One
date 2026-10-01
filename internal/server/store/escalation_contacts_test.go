package store_test

import (
	"context"
	"testing"
)

// Fuel for the SOAR-playbooks gap's "auto-notify beyond the assignee"
// slice, docs/features/05-incident-response-risk.md's own comment named as
// unbuilt. See internal/server/maintenance/escalation_test.go and
// risk_threshold_test.go for proof the sweep actually emails these.

func TestEscalationContactsDefaultsToEmpty(t *testing.T) {
	tenant := newTenant(t, "alpha")

	got, err := testDB.EscalationContacts(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("read default: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("default escalation contacts = %v, want empty", got)
	}
}

func TestEscalationContactsRoundTrips(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	want := []string{"oncall@bank.example", "manager@bank.example"}
	if err := testDB.SetEscalationContacts(ctx, tenant.ID, want); err != nil {
		t.Fatalf("set: %v", err)
	}

	got, err := testDB.EscalationContacts(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("escalation contacts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("escalation contacts = %v, want %v", got, want)
		}
	}

	// Setting an empty list clears it, not merely ignoring the call: a
	// console form that removes the last entry and saves must actually
	// empty the tenant's list.
	if err := testDB.SetEscalationContacts(ctx, tenant.ID, nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	got, err = testDB.EscalationContacts(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read after clear: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("escalation contacts after clearing = %v, want empty", got)
	}
}

func TestSetEscalationContactsRejectsAMalformedAddress(t *testing.T) {
	tenant := newTenant(t, "alpha")
	if err := testDB.SetEscalationContacts(context.Background(), tenant.ID,
		[]string{"oncall@bank.example", "not-an-email"}); err == nil {
		t.Error("a malformed address was accepted")
	}
}

func TestSetEscalationContactsRejectsMoreThan50(t *testing.T) {
	tenant := newTenant(t, "alpha")
	many := make([]string, 51)
	for i := range many {
		many[i] = "user" + string(rune('a'+i%26)) + "@bank.example"
	}
	if err := testDB.SetEscalationContacts(context.Background(), tenant.ID, many); err == nil {
		t.Error("51 contacts were accepted")
	}
}

func TestSetEscalationContactsMergesDuplicatesCaseInsensitively(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	if err := testDB.SetEscalationContacts(ctx, tenant.ID,
		[]string{"OnCall@Bank.example", "oncall@bank.example"}); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, err := testDB.EscalationContacts(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("escalation contacts = %v, want exactly one entry after de-duplication", got)
	}
}

func TestSetEscalationContactsSkipsBlankEntries(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	if err := testDB.SetEscalationContacts(ctx, tenant.ID,
		[]string{"oncall@bank.example", "   ", ""}); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, err := testDB.EscalationContacts(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 1 || got[0] != "oncall@bank.example" {
		t.Fatalf("escalation contacts = %v, want exactly the one real address", got)
	}
}

func TestSetEscalationContactsIsTenantScoped(t *testing.T) {
	tenantA := newTenant(t, "alpha")
	tenantB := newTenant(t, "beta")
	ctx := context.Background()

	if err := testDB.SetEscalationContacts(ctx, tenantA.ID, []string{"oncall@bank.example"}); err != nil {
		t.Fatalf("set for A: %v", err)
	}

	got, err := testDB.EscalationContacts(ctx, tenantB.ID)
	if err != nil {
		t.Fatalf("read for B: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("tenant B's escalation contacts = %v, want empty -- tenant A's list leaked across tenants", got)
	}
}
