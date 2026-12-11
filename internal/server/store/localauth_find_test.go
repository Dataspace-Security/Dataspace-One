package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/jackc/pgx/v5"
)

// The local-password lookup and update run against the real users table:
// both referenced columns it does not have (deleted_at, updated_at), so every
// local sign-in and password change failed in the store and /me/password
// skipped its current-password check. A removed member is not found.
func TestLocalPasswordLookupAndUpdate(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "local-pw")
	u, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "Ada@Local.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.UpdatePasswordHash(ctx, tenant.ID, u.ID, []byte("hash-1")); err != nil {
		t.Fatalf("update: %v", err)
	}
	lu, err := env.DB.FindLocalUserByEmail(ctx, tenant.ID, "ada@local.example")
	if err != nil || lu.ID != u.ID || string(lu.PasswordHash) != "hash-1" {
		t.Fatalf("find = %+v, %v", lu, err)
	}

	conn := env.AdminConn(t)
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `update users set removed_at = now() where id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.FindLocalUserByEmail(ctx, tenant.ID, "ada@local.example"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("a removed member was found: %v", err)
	}
}
