package store_test

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// ListPolicyVersions has been readable since PublishVersion shipped -- every
// create and every update writes an immutable version -- but had no test of
// its own: the existing policy_*_test.go files in internal/server/api cover
// enabled, operation conditions, selectors, and approve channels, none of
// them the history read itself. handleSetPolicyEnabled's own doc comment
// treats "the version history is readable" as a load-bearing fact (it is
// part of why that endpoint exists, so a disable does not leave two
// consecutive versions with byte-identical documents); this closes the gap
// between that assumption and having anything that checks it.

func TestListPolicyVersionsReturnsHistoryNewestFirst(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	p, err := testDB.CreatePolicy(ctx, store.Policy{
		TenantID: tenant.ID, Name: "Block Aadhaar", Severity: "high", EvalOrder: 10,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	author, err := testDB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "author@alpha.example", Role: "admin",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	docs := []map[string]any{
		{"match": map[string]any{"channel": []string{"usb"}}, "action": map[string]any{"verdict": "warn"}},
		{"match": map[string]any{"channel": []string{"usb"}}, "action": map[string]any{"verdict": "block"}},
		{"match": map[string]any{"channel": []string{"email"}}, "action": map[string]any{"verdict": "block"}},
	}
	for _, doc := range docs {
		if _, err := testDB.PublishVersion(ctx, tenant.ID, p.ID, doc, &author.ID); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}

	versions, err := testDB.ListPolicyVersions(ctx, tenant.ID, p.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(versions) != 3 {
		t.Fatalf("got %d versions, want 3", len(versions))
	}

	for i, v := range versions {
		wantVersion := 3 - i // newest first: 3, 2, 1
		if v.Version != wantVersion {
			t.Errorf("versions[%d].Version = %d, want %d -- not newest-first", i, v.Version, wantVersion)
		}
		if v.CreatedBy == nil || *v.CreatedBy != author.ID {
			t.Errorf("versions[%d].CreatedBy = %v, want %s", i, v.CreatedBy, author.ID)
		}
		// jsonb does not preserve the key order json.Marshal would produce, and
		// unmarshalling into map[string]any turns []string into []any -- round
		// -trip both sides through the same decode so the comparison is apples
		// to apples.
		var got, want map[string]any
		if err := json.Unmarshal(v.Document, &got); err != nil {
			t.Fatalf("unmarshal stored document: %v", err)
		}
		wantBytes, _ := json.Marshal(docs[wantVersion-1])
		if err := json.Unmarshal(wantBytes, &want); err != nil {
			t.Fatalf("unmarshal want document: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("versions[%d].Document = %v, want %v", i, got, want)
		}
	}
}

func TestListPolicyVersionsOnAPolicyWithNoHistoryIsEmpty(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	// A policy created but never published, the same "left join" case
	// GetPolicy's own comment names.
	p, err := testDB.CreatePolicy(ctx, store.Policy{
		TenantID: tenant.ID, Name: "Draft", Severity: "medium", EvalOrder: 10,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	versions, err := testDB.ListPolicyVersions(ctx, tenant.ID, p.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(versions) != 0 {
		t.Errorf("got %d versions, want 0 for an unpublished policy", len(versions))
	}
}

func TestListPolicyVersionsIsTenantScoped(t *testing.T) {
	tenantA := newTenant(t, "alpha")
	tenantB := newTenant(t, "beta")
	ctx := context.Background()

	p, err := testDB.CreatePolicy(ctx, store.Policy{
		TenantID: tenantA.ID, Name: "Block Aadhaar", Severity: "high", EvalOrder: 10,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if _, err := testDB.PublishVersion(ctx, tenantA.ID, p.ID,
		map[string]any{"match": map[string]any{"channel": []string{"usb"}}, "action": map[string]any{"verdict": "block"}},
		nil,
	); err != nil {
		t.Fatalf("publish: %v", err)
	}

	// Row-level security hides tenant A's policy_versions rows from a query
	// run under tenant B's context -- the same isolation every other
	// InTenant-scoped read in this codebase already relies on.
	versions, err := testDB.ListPolicyVersions(ctx, tenantB.ID, p.ID)
	if err != nil {
		t.Fatalf("list as tenant B: %v", err)
	}
	if len(versions) != 0 {
		t.Errorf("tenant B read %d of tenant A's policy versions, want 0", len(versions))
	}
}

func TestListPolicyVersionsForAnUnknownPolicyIsEmptyNotAnError(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()

	versions, err := testDB.ListPolicyVersions(ctx, tenant.ID, uuid.New())
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(versions) != 0 {
		t.Errorf("got %d versions for a policy id that does not exist, want 0", len(versions))
	}
}
