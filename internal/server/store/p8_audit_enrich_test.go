package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// gaps-p8, GC2. The enrichment must not cost the chain its past: entries
// written before 0210 (hash version 1) keep verifying, entries written after
// cover their new fields, and the two kinds chain into each other.

// insertV1Entries writes n entries exactly as the code before 0210 did: the
// original columns only, hashed over the original fields.
func insertV1Entries(t *testing.T, tenant store.Tenant, n int) {
	t.Helper()
	ctx := context.Background()
	conn := adminConn(t)
	prev := store.GenesisHashForTest()
	for i := int64(1); i <= int64(n); i++ {
		e := store.AuditEntry{
			ID: store.NewID(), TenantID: tenant.ID, Seq: i,
			OccurredAt: time.Now().Add(-time.Duration(n-int(i)+1) * time.Hour).UTC().Truncate(time.Microsecond),
			ActorEmail: "old@bank.example", Action: "retention.configure",
			TargetType: "tenant", TargetID: tenant.ID.String(),
			Detail: json.RawMessage(`{"event_days":180}`), PrevHash: prev,
		}
		e.RowHash = store.AuditRowHashForTest(e)
		if _, err := conn.Exec(ctx, `
			insert into audit_log (id, tenant_id, seq, occurred_at, actor_email,
			                       action, target_type, target_id, detail, prev_hash, row_hash)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			e.ID, e.TenantID, e.Seq, e.OccurredAt, e.ActorEmail, e.Action,
			e.TargetType, e.TargetID, string(e.Detail), e.PrevHash, e.RowHash); err != nil {
			t.Fatalf("insert v1 row: %v", err)
		}
		prev = e.RowHash
	}
}

func appendEnriched(t *testing.T, tenant store.Tenant) store.AuditEntry {
	t.Helper()
	ctx := store.WithAuditContext(context.Background(), store.AuditContext{
		ActorRole: "owner", IP: "203.0.113.9", UserAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0",
	})
	e, err := testDB.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenant.ID, ActorEmail: "samiran@bank.example",
		Action: "retention.configure", TargetType: "tenant", TargetID: tenant.ID.String(),
		Detail: json.RawMessage(`{"event_days":400}`),
		Before: json.RawMessage(`{"event_days": 180}`),
		After:  json.RawMessage(`{"event_days": 400}`),
	})
	if err != nil {
		t.Fatalf("append enriched: %v", err)
	}
	return e
}

func TestOldAndNewAuditEntriesVerifyTogether(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	insertV1Entries(t, tenant, 3)
	e := appendEnriched(t, tenant)
	appendEntries(t, tenant, 1)

	if e.HashVersion != 2 || e.Seq != 4 {
		t.Fatalf("new entry: version %d seq %d, want version 2 seq 4", e.HashVersion, e.Seq)
	}
	checked, err := testDB.VerifyAuditChain(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("a chain of version-1 and version-2 rows does not verify: %v", err)
	}
	if checked != 5 {
		t.Errorf("checked %d, want 5", checked)
	}

	got, err := testDB.ListAuditEntries(ctx, tenant.ID, store.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	byseq := map[int64]store.AuditEntry{}
	for _, g := range got {
		byseq[g.Seq] = g
	}
	n := byseq[4]
	if n.ActorRole != "owner" || n.IP != "203.0.113.9" || n.UserAgent == "" ||
		n.Result != "success" || !n.Sensitive {
		t.Errorf("enrichment not read back: %+v", n)
	}
	if string(n.Before) != `{"event_days":180}` || string(n.After) != `{"event_days":400}` {
		t.Errorf("before/after = %s / %s, want canonical JSON", n.Before, n.After)
	}
	old := byseq[1]
	if old.HashVersion != 1 || old.IP != "" || old.ActorRole != "" {
		t.Errorf("a version-1 row grew enrichment: %+v", old)
	}
	if !old.Sensitive || old.Result != "success" {
		t.Errorf("a version-1 row should derive sensitive and result from its action: %+v", old)
	}
}

func TestEditingAnEnrichedFieldBreaksTheChain(t *testing.T) {
	ctx := context.Background()
	for name, stmt := range map[string]string{
		"address":   `update audit_log set ip = '198.51.100.1' where id = $1`,
		"role":      `update audit_log set actor_role = 'auditor' where id = $1`,
		"result":    `update audit_log set result = 'denied' where id = $1`,
		"sensitive": `update audit_log set sensitive = false where id = $1`,
		"after":     `update audit_log set after_state = '{"event_days":30}' where id = $1`,
		// Relabelling a version-2 row as version 1, to drop its enrichment
		// from the hash, is itself an edit the chain catches.
		"downgrade": `update audit_log set hash_version = 1 where id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			tenant := newTenant(t, "alpha")
			insertV1Entries(t, tenant, 2)
			e := appendEnriched(t, tenant)
			appendEntries(t, tenant, 1)
			if _, err := adminConn(t).Exec(ctx, stmt, e.ID); err != nil {
				t.Fatalf("tamper: %v", err)
			}
			_, err := testDB.VerifyAuditChain(ctx, tenant.ID)
			var chainErr *store.AuditChainError
			if !errors.As(err, &chainErr) {
				t.Fatalf("verify after editing the %s: err = %v, want a chain error", name, err)
			}
			if chainErr.Seq != e.Seq {
				t.Errorf("reported seq %d, want %d", chainErr.Seq, e.Seq)
			}
		})
	}
}

func TestAuditResultAndSensitiveDerivation(t *testing.T) {
	for action, want := range map[string]string{
		"evidence.denied": "denied", "auth.ip_refused": "denied", "bundle.rejected": "denied",
		"device.isolation.failed": "failed", "mfa.verify_failed": "failed",
		"policy.update": "success", "retention.configure": "success",
	} {
		if got := store.AuditResultFor(action); got != want {
			t.Errorf("AuditResultFor(%q) = %q, want %q", action, got, want)
		}
	}
	for action, want := range map[string]bool{
		"policy.publish": true, "retention.configure": true, "enrollment_token.create": true,
		"remote.note": true, "saml.configure": true, "incident.note": false, "mfa.verify": false,
	} {
		if got := store.AuditSensitive(action); got != want {
			t.Errorf("AuditSensitive(%q) = %v, want %v", action, got, want)
		}
	}
}

func TestAuditFiltersStatsAndVerificationRecord(t *testing.T) {
	ctx := context.Background()
	tenant, other := newTenant(t, "alpha"), newTenant(t, "beta")
	insertV1Entries(t, tenant, 2)
	appendEnriched(t, tenant)
	appendEntries(t, tenant, 2) // policy.update, sensitive
	if _, err := testDB.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenant.ID, ActorEmail: "x@bank.example", Action: "evidence.denied",
	}); err != nil {
		t.Fatal(err)
	}
	appendEntries(t, other, 4)

	list := func(f store.AuditFilter) []store.AuditEntry {
		t.Helper()
		got, err := testDB.ListAuditEntries(ctx, tenant.ID, f)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := list(store.AuditFilter{Actions: []string{"policy.update", "evidence.denied"}}); len(got) != 3 {
		t.Errorf("two actions matched %d entries, want 3", len(got))
	}
	if got := list(store.AuditFilter{Result: "denied"}); len(got) != 1 || got[0].Action != "evidence.denied" {
		t.Errorf("result=denied matched %v", got)
	}
	if got := list(store.AuditFilter{Query: "203.0.113"}); len(got) != 1 {
		t.Errorf("q by address matched %d, want 1", len(got))
	}
	asc := list(store.AuditFilter{Ascending: true, Limit: 2})
	if len(asc) != 2 || asc[0].Seq != 1 || asc[1].Seq != 2 {
		t.Errorf("oldest first: %v", asc)
	}
	after := asc[1].Seq
	if next := list(store.AuditFilter{After: &after, Ascending: true, Limit: 2}); len(next) != 2 || next[0].Seq != 3 {
		t.Errorf("after cursor: %v", next)
	}

	st, err := testDB.AuditStatsSince(ctx, tenant.ID, time.Now().Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// 6 entries; actors old@, samiran@, admin@, x@ -- but only rows with an
	// actor id count as people, and these test rows have none.
	if st.Entries != 6 || st.Total != 6 || st.HeadSeq != 6 {
		t.Errorf("stats = %+v, want 6 entries", st)
	}
	if st.Sensitive != 5 {
		t.Errorf("sensitive = %d, want 5 (3 retention + 2 policy)", st.Sensitive)
	}

	v, err := testDB.VerifyAndRecordAuditChain(ctx, tenant.ID, "auditor@bank.example")
	if err != nil || !v.Verified || v.RowsChecked != 6 || v.HeadSeq != 6 || v.HeadHash == "" {
		t.Fatalf("verify and record: %+v, %v", v, err)
	}
	last, err := testDB.LastAuditVerification(ctx, tenant.ID)
	if err != nil || last == nil || last.VerifiedBy != "auditor@bank.example" || last.HeadSeq != 6 {
		t.Fatalf("last verification = %+v, %v", last, err)
	}
	if none, err := testDB.LastAuditVerification(ctx, other.ID); err != nil || none != nil {
		t.Errorf("another tenant sees a verification: %+v, %v", none, err)
	}

	var exported []int64
	n, err := testDB.ExportAuditEntries(ctx, tenant.ID, store.AuditFilter{}, func(e store.AuditEntry) error {
		exported = append(exported, e.Seq)
		return nil
	})
	if err != nil || n != 6 || exported[0] != 1 {
		t.Errorf("export: n=%d seqs=%v err=%v", n, exported, err)
	}
}
