package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The platform audit chain: appended through the system role, tamper-evident
// the same way the per-tenant audit_log is, and append-only for the app role.

func TestPlatformAuditChainAppendsAndVerifies(t *testing.T) {
	ctx := context.Background()

	tenant := newTenant(t, "alpha")
	tid := tenant.ID

	// Three acts: two naming a tenant, one deployment-wide (no target_tenant).
	if _, err := testDB.AppendPlatformAudit(ctx, store.PlatformAuditEntry{
		Action: "platform.entitlement.grant", TargetType: "entitlement",
		TargetID: "dlp/siem", TargetTenant: &tid,
		Detail: json.RawMessage(`{"feature":"siem"}`),
	}); err != nil {
		t.Fatalf("append 1: %v", err)
	}
	if _, err := testDB.AppendPlatformAudit(ctx, store.PlatformAuditEntry{
		Action: "platform.kill_switch.set", TargetType: "feature", TargetID: "dlp/*",
	}); err != nil {
		t.Fatalf("append 2: %v", err)
	}
	if _, err := testDB.AppendPlatformAudit(ctx, store.PlatformAuditEntry{
		Action: "platform.tenant.create", TargetType: "tenant",
		TargetID: tid.String(), TargetTenant: &tid,
	}); err != nil {
		t.Fatalf("append 3: %v", err)
	}

	checked, err := testDB.VerifyPlatformAuditChain(ctx)
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if checked < 3 {
		t.Errorf("verified %d rows, want at least 3", checked)
	}

	// The filter by action and by tenant both narrow correctly.
	grants, err := testDB.ListPlatformAudit(ctx, store.PlatformAuditFilter{Action: "platform.entitlement.grant", TargetTenant: &tid})
	if err != nil {
		t.Fatalf("list by action: %v", err)
	}
	if len(grants) != 1 || grants[0].Action != "platform.entitlement.grant" {
		t.Errorf("action filter returned %d rows", len(grants))
	}

	byTenant, err := testDB.ListPlatformAudit(ctx, store.PlatformAuditFilter{TargetTenant: &tid})
	if err != nil {
		t.Fatalf("list by tenant: %v", err)
	}
	if len(byTenant) != 2 {
		t.Errorf("tenant filter returned %d rows, want 2 (the two acts naming it)", len(byTenant))
	}
}

// TestPlatformAuditIsAppendOnlyForApp mirrors
// TestAppendOnlyTablesRejectUpdateAndDelete: the app role may not rewrite the
// platform evidence chain. 0073 grants it only select.
func TestPlatformAuditIsAppendOnlyForApp(t *testing.T) {
	ctx := context.Background()
	if _, err := testDB.AppendPlatformAudit(ctx, store.PlatformAuditEntry{
		Action: "platform.feature.upsert", TargetType: "feature", TargetID: "dlp/edm",
	}); err != nil {
		t.Fatalf("append: %v", err)
	}

	conn, err := testDB.AppPool().Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire app conn: %v", err)
	}
	defer conn.Release()

	for name, sql := range map[string]string{
		"update platform_audit": `update platform_audit set action = 'nothing.happened'`,
		"delete platform_audit": `delete from platform_audit`,
	} {
		if _, err := conn.Exec(ctx, sql); err == nil {
			t.Errorf("%s succeeded; the table is not append-only for dlp_app", name)
		} else if code := pgCode(err); code != "42501" {
			t.Errorf("%s: error code = %q, want 42501 (insufficient privilege): %v", name, code, err)
		}
	}
}

// TestPlatformAuditInsertByAppIsRejected proves the app role cannot forge a
// platform act either: 0073 grants it select only, not insert.
func TestPlatformAuditInsertByAppIsRejected(t *testing.T) {
	ctx := context.Background()
	conn, err := testDB.AppPool().Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire app conn: %v", err)
	}
	defer conn.Release()

	_, err = conn.Exec(ctx, `
		insert into platform_audit (id, seq, action, prev_hash, row_hash)
		values ($1, 999999, 'forged', '\x00', '\x00')`, uuid.New())
	if err == nil {
		t.Fatal("app role inserted a platform audit row; it should only read")
	}
	if code := pgCode(err); code != "42501" {
		t.Errorf("error code = %q, want 42501 (insufficient privilege): %v", code, err)
	}
}
