package store_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The CHECKs 0152 and 0210 add as NOT VALID (so their migrations do not scan
// events or audit_log under ACCESS EXCLUSIVE) end validated by 0224, and the
// audit_log index 0225 builds CONCURRENTLY, outside a transaction, ends valid
// and recorded.
func TestLockFriendlyMigrationsEndValid(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	conn := env.AdminConn(t)

	for _, c := range []string{
		"events_destination_account_check",
		"audit_log_hash_version_check",
		"audit_log_result_check",
		"audit_log_before_is_json",
		"audit_log_after_is_json",
	} {
		var n, valid int
		if err := conn.QueryRow(ctx,
			`select count(*), count(*) filter (where convalidated) from pg_constraint where conname = $1`,
			c).Scan(&n, &valid); err != nil {
			t.Fatal(err)
		}
		if n == 0 || n != valid {
			t.Errorf("%s: %d constraints, %d validated", c, n, valid)
		}
	}

	var valid, ready bool
	if err := conn.QueryRow(ctx, `
		select i.indisvalid, i.indisready from pg_index i
		join pg_class c on c.oid = i.indexrelid
		where c.relname = 'audit_log_policy_target_idx'`).Scan(&valid, &ready); err != nil {
		t.Fatalf("audit_log_policy_target_idx: %v", err)
	}
	if !valid || !ready {
		t.Errorf("audit_log_policy_target_idx valid=%v ready=%v", valid, ready)
	}
	var recorded bool
	if err := conn.QueryRow(ctx,
		`select exists (select 1 from schema_migrations where name = '0228_audit_log_policy_target_idx.sql')`).
		Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if !recorded {
		t.Error("0228 not recorded in schema_migrations")
	}

}
