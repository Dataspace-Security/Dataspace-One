package store_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// TestRecoveryCodesSurviveTheMoveToTheWorkspace: 0116 moves the owner
// recovery code off tenant_oidc. An owner holding a code minted before the
// upgrade must still be able to use it afterwards, which means the copy has
// to escape tenant_oidc's forced row security.
func TestRecoveryCodesSurviveTheMoveToTheWorkspace(t *testing.T) {
	ctx := context.Background()
	sc := storetest.NewScratch(t, "recovery")
	mc := sc.Conn(t, "dlp_migrate")

	if err := store.MigrateThroughForTest(ctx, mc, "0111_integrations_and_playbooks.sql"); err != nil {
		t.Fatalf("migrate to 0111: %v", err)
	}

	admin := sc.Conn(t, "")
	withCode, withoutCode := store.NewID(), store.NewID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`insert into tenants (id, slug, name) values ($1,'alpha','Alpha'), ($2,'beta','Beta')`,
			[]any{withCode, withoutCode}},
		{`insert into tenant_oidc (tenant_id, issuer, client_id, client_secret, recovery_code_hash)
		  values ($1,'https://idp.example','c','sealed','minted-before'), ($2,'https://idp.example','c','sealed',null)`,
			[]any{withCode, withoutCode}},
	} {
		if _, err := admin.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	migrateAll(t, mc)

	var hash []byte
	if err := admin.QueryRow(ctx,
		`select code_hash from tenant_signin_recovery where tenant_id = $1`, withCode).Scan(&hash); err != nil {
		t.Fatalf("the code minted before the upgrade was not carried over: %v", err)
	}
	if string(hash) != "minted-before" {
		t.Errorf("code_hash = %q", hash)
	}
	var n int
	if err := admin.QueryRow(ctx,
		`select count(*) from tenant_signin_recovery where tenant_id = $1`, withoutCode).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("a workspace with no code was given one")
	}
	// Row security on tenant_oidc is back on after the copy.
	var rls, force bool
	if err := admin.QueryRow(ctx,
		`select relrowsecurity, relforcerowsecurity from pg_class where relname = 'tenant_oidc'`).Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Errorf("tenant_oidc row security = %v, force = %v after 0116", rls, force)
	}
}
