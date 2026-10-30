package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestPutTenantLabelCreatesANewLabel(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "tenant-label-create-"+uuid.NewString())

	got, err := env.DB.PutTenantLabel(context.Background(), store.TenantLabel{
		TenantID: tenant.ID, Name: "SECRET", Rank: 5,
	})
	if err != nil {
		t.Fatalf("put tenant label: %v", err)
	}
	if got.ID == uuid.Nil {
		t.Error("PutTenantLabel returned a nil id")
	}
	if got.Name != "SECRET" || got.Rank != 5 {
		t.Errorf("stored = %+v, want name SECRET, rank 5", got)
	}

	rows, err := env.DB.ListTenantLabels(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("list tenant labels: %v", err)
	}
	if len(rows) != 1 || rows[0].Name != "SECRET" {
		t.Fatalf("list = %+v, want one label named SECRET", rows)
	}
}

// TestPutTenantLabelReplacesByName: re-putting the same name updates its
// rank rather than creating a second row -- a rank is configuration, not
// evidence, and there is no reader for a label's past rank.
func TestPutTenantLabelReplacesByName(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "tenant-label-replace-"+uuid.NewString())
	ctx := context.Background()

	if _, err := env.DB.PutTenantLabel(ctx, store.TenantLabel{
		TenantID: tenant.ID, Name: "SECRET", Rank: 5,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.PutTenantLabel(ctx, store.TenantLabel{
		TenantID: tenant.ID, Name: "SECRET", Rank: 9,
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := env.DB.ListTenantLabels(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows after re-putting the same name, want 1", len(rows))
	}
	if rows[0].Rank != 9 {
		t.Errorf("rank = %d, want 9 (the second put's value)", rows[0].Rank)
	}
}

func TestListTenantLabelsOrdersByRank(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "tenant-label-order-"+uuid.NewString())
	ctx := context.Background()

	for _, l := range []store.TenantLabel{
		{TenantID: tenant.ID, Name: "TOP SECRET", Rank: 9},
		{TenantID: tenant.ID, Name: "SECRET", Rank: 5},
	} {
		if _, err := env.DB.PutTenantLabel(ctx, l); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := env.DB.ListTenantLabels(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Name != "SECRET" || rows[1].Name != "TOP SECRET" {
		t.Fatalf("list = %+v, want SECRET (rank 5) then TOP SECRET (rank 9)", rows)
	}
}

func TestTenantLabelsDoNotCrossTenants(t *testing.T) {
	env := storetest.Start(t)
	a := env.NewTenant(t, "tenant-label-cross-a-"+uuid.NewString())
	b := env.NewTenant(t, "tenant-label-cross-b-"+uuid.NewString())
	ctx := context.Background()

	if _, err := env.DB.PutTenantLabel(ctx, store.TenantLabel{
		TenantID: a.ID, Name: "SECRET", Rank: 5,
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := env.DB.ListTenantLabels(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Errorf("tenant b sees %d labels that belong to tenant a", len(rows))
	}
}

func TestDeleteTenantLabelRemovesIt(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "tenant-label-delete-"+uuid.NewString())
	ctx := context.Background()

	if _, err := env.DB.PutTenantLabel(ctx, store.TenantLabel{
		TenantID: tenant.ID, Name: "SECRET", Rank: 5,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.DeleteTenantLabel(ctx, tenant.ID, "SECRET"); err != nil {
		t.Fatalf("delete: %v", err)
	}

	rows, err := env.DB.ListTenantLabels(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Errorf("label still present after delete: %+v", rows)
	}
}

func TestDeleteTenantLabelOfAnUnknownNameIsNotFound(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "tenant-label-delete-missing-"+uuid.NewString())

	err := env.DB.DeleteTenantLabel(context.Background(), tenant.ID, "DOES-NOT-EXIST")
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("err = %v, want pgx.ErrNoRows", err)
	}
}
