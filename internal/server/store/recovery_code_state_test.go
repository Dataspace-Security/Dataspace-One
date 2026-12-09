package store_test

import (
	"context"
	"testing"
)

// Revoked codes (0426 retired every clock-seeded code) no longer sign in, and
// the settings page can tell "withdrawn" from "never had any" until a new set
// is made.
func TestRevokedRecoveryCodesAreReportedAndRefused(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "recovery-state")
	user := newUser(t, tenant, "person@bank.example")

	st, err := testDB.RecoveryCodeStateFor(ctx, tenant.ID, user)
	if err != nil || st.Unused != 0 || st.Revoked {
		t.Fatalf("no codes yet: %+v %v", st, err)
	}
	codes, err := testDB.CreateRecoveryCodes(ctx, tenant.ID, user, 10)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := testDB.RecoveryCodeStateFor(ctx, tenant.ID, user); st.Unused != 10 || st.Revoked {
		t.Fatalf("after minting: %+v", st)
	}

	// What 0426 does to every unspent code.
	if _, err := adminConn(t).Exec(ctx, `update user_recovery_codes set used_at = now(), revoked_at = now()
		where tenant_id = $1 and user_id = $2 and used_at is null`, tenant.ID, user); err != nil {
		t.Fatal(err)
	}
	if st, _ := testDB.RecoveryCodeStateFor(ctx, tenant.ID, user); st.Unused != 0 || !st.Revoked {
		t.Fatalf("after revoking: %+v, want revoked", st)
	}
	if ok, err := testDB.VerifyRecoveryCode(ctx, tenant.ID, user, codes[0]); err != nil || ok {
		t.Fatalf("a revoked code verified: %v %v", ok, err)
	}

	if _, err := testDB.CreateRecoveryCodes(ctx, tenant.ID, user, 10); err != nil {
		t.Fatal(err)
	}
	if st, _ := testDB.RecoveryCodeStateFor(ctx, tenant.ID, user); st.Unused != 10 || st.Revoked {
		t.Fatalf("after a new set: %+v", st)
	}
}
