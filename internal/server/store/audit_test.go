package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// The audit log is evidence, not a convenience log. These tests check the
// property that makes it evidence: any alteration after the fact is detectable.

func appendEntries(t *testing.T, tenant store.Tenant, n int) []store.AuditEntry {
	t.Helper()
	ctx := context.Background()

	var out []store.AuditEntry
	for i := 0; i < n; i++ {
		e, err := testDB.AppendAudit(ctx, store.AuditEntry{
			TenantID:   tenant.ID,
			ActorEmail: "admin@bank.example",
			Action:     "policy.update",
			TargetType: "policy",
			TargetID:   "pol-1",
			Detail:     json.RawMessage(`{"enabled":true}`),
		})
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		out = append(out, e)
	}
	return out
}

func TestAuditChainVerifies(t *testing.T) {
	tenant := newTenant(t, "alpha")
	appendEntries(t, tenant, 5)

	checked, err := testDB.VerifyAuditChain(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if checked != 5 {
		t.Errorf("checked %d rows, want 5", checked)
	}
}

func TestSequenceStartsAtOneAndIncrements(t *testing.T) {
	tenant := newTenant(t, "alpha")
	entries := appendEntries(t, tenant, 3)

	for i, e := range entries {
		if want := int64(i + 1); e.Seq != want {
			t.Errorf("entry %d has seq %d, want %d", i, e.Seq, want)
		}
	}
}

// TestChainsAreIndependentPerTenant: each tenant's chain starts at the genesis
// hash. A shared chain would let one tenant's activity rate be inferred from
// another's sequence numbers, and would make one tenant's retention deletion
// break every other tenant's evidence.
func TestChainsAreIndependentPerTenant(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")

	appendEntries(t, a, 3)
	first := appendEntries(t, b, 1)[0]

	if first.Seq != 1 {
		t.Errorf("tenant B's first entry has seq %d, want 1 — the chains are shared", first.Seq)
	}

	for _, tenant := range []store.Tenant{a, b} {
		if _, err := testDB.VerifyAuditChain(ctx, tenant.ID); err != nil {
			t.Errorf("verify %s: %v", tenant.Slug, err)
		}
	}
}

// TestDetailIsCanonicalisedBeforeHashing: the stored bytes and the hashed bytes
// must be the same bytes, so the caller's key order and whitespace cannot be
// carried through. Without this, a row read back from the database re-hashes to
// something different and the chain never verifies.
func TestDetailIsCanonicalisedBeforeHashing(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")

	entry, err := testDB.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenant.ID,
		Action:   "policy.update",
		Detail:   json.RawMessage("{ \"zebra\": 1,\n  \"alpha\":  \"two\" }"),
	})
	if err != nil {
		t.Fatalf("append: %v", err)
	}

	if got, want := string(entry.Detail), `{"alpha":"two","zebra":1}`; got != want {
		t.Errorf("stored detail = %s, want %s", got, want)
	}
	if _, err := testDB.VerifyAuditChain(ctx, tenant.ID); err != nil {
		t.Errorf("verify: %v", err)
	}
}

func TestInvalidDetailIsRejected(t *testing.T) {
	tenant := newTenant(t, "alpha")

	_, err := testDB.AppendAudit(context.Background(), store.AuditEntry{
		TenantID: tenant.ID,
		Action:   "policy.update",
		Detail:   json.RawMessage(`{"unterminated": `),
	})
	if err == nil {
		t.Error("accepted malformed JSON as an audit detail")
	}
}

// TestTamperedRowIsDetected edits a row directly as a superuser, which is what
// an attacker with database access -- or an operator who has talked themselves
// into "just fixing one field" -- would do. The grants stop dlp_app; the hash
// chain is what catches everyone else.
func TestTamperedRowIsDetected(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	entries := appendEntries(t, tenant, 4)

	conn := adminConn(t)
	if _, err := conn.Exec(ctx,
		`update audit_log set action = 'nothing.happened' where id = $1`, entries[1].ID); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	_, err := testDB.VerifyAuditChain(ctx, tenant.ID)
	if err == nil {
		t.Fatal("verification passed on a tampered chain")
	}

	var chainErr *store.AuditChainError
	if !errors.As(err, &chainErr) {
		t.Fatalf("err = %T (%v), want *store.AuditChainError", err, err)
	}
	if chainErr.Seq != entries[1].Seq {
		t.Errorf("reported seq %d, want %d — verification should point at the altered row",
			chainErr.Seq, entries[1].Seq)
	}
}

// TestDeletedRowIsDetected covers removal rather than alteration. Deleting the
// most incriminating row leaves the surrounding rows individually valid, so
// hashing alone is not enough -- the sequence gap is what catches it.
func TestDeletedRowIsDetected(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	entries := appendEntries(t, tenant, 4)

	conn := adminConn(t)
	if _, err := conn.Exec(ctx, `delete from audit_log where id = $1`, entries[2].ID); err != nil {
		t.Fatalf("delete: %v", err)
	}

	if _, err := testDB.VerifyAuditChain(ctx, tenant.ID); err == nil {
		t.Fatal("verification passed after a row was deleted from the middle of the chain")
	}
}

// TestAuditRowsAreTenantScoped: the audit log holds who looked at what, so a
// leak here is a leak of the customer's internal investigations.
func TestAuditRowsAreTenantScoped(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	appendEntries(t, a, 2)
	appendEntries(t, b, 7)

	checked, err := testDB.VerifyAuditChain(ctx, a.ID)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if checked != 2 {
		t.Errorf("tenant A's chain has %d rows, want 2 — tenant B's audit trail is visible", checked)
	}
}
