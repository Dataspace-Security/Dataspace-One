package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

func TestAbandonedSignupsAreDeletedAndAUsedOneIsKept(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	old, err := testDB.CreateSignup(ctx, store.Signup{
		Email: "old@example.com", Name: "Old", OrgName: "Old Co", Slug: "old-" + now.Format("150405.000"),
		Region: "ap-south-1", Plan: "trial",
	}, []byte("hash-old"), now)
	if err != nil {
		t.Fatal(err)
	}
	used, err := testDB.CreateSignup(ctx, store.Signup{
		Email: "used@example.com", Name: "Used", OrgName: "Used Co", Slug: "used-" + now.Format("150405.000"),
		Region: "ap-south-1", Plan: "trial",
	}, []byte("hash-used"), now)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := testDB.CreateSignup(ctx, store.Signup{
		Email: "fresh@example.com", Name: "Fresh", OrgName: "Fresh Co", Slug: "fresh-" + now.Format("150405.000"),
		Region: "ap-south-1", Plan: "trial",
	}, []byte("hash-fresh"), now)
	if err != nil {
		t.Fatal(err)
	}
	past := now.Add(-time.Hour)
	err = testDB.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `update signups set expires_at = $2 where id = $1`, old.ID, past); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update signups set expires_at = $2, consumed_at = $2 where id = $1`, used.ID, past)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := testDB.SweepAbandonedSignups(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("deleted %d, want the abandoned row", n)
	}
	err = testDB.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var left int
		if err := tx.QueryRow(ctx, `select count(*) from signups where id = $1`, old.ID).Scan(&left); err != nil {
			return err
		}
		if left != 0 {
			t.Fatalf("abandoned sign-up still present")
		}
		if err := tx.QueryRow(ctx, `select count(*) from signups where id = $1`, used.ID).Scan(&left); err != nil {
			return err
		}
		if left != 1 {
			t.Fatalf("consumed sign-up was deleted")
		}
		if err := tx.QueryRow(ctx, `select count(*) from signups where id = $1`, fresh.ID).Scan(&left); err != nil {
			return err
		}
		if left != 1 {
			t.Fatalf("a sign-up that has not expired was deleted")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
