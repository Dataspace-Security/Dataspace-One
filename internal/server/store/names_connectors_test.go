package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func TestNamesReadCannotOutliveItsConnection(t *testing.T) {
	for _, c := range []struct {
		name    string
		put     func(context.Context, uuid.UUID, string, []byte, time.Time) error
		replace func(context.Context, uuid.UUID, time.Time, time.Time, []string) error
		remove  func(context.Context, uuid.UUID) error
		names   func(context.Context, uuid.UUID) ([]string, error)
	}{
		{"vector", testDB.PutVectorSource, testDB.ReplaceVectorNames, testDB.DeleteVectorSource, testDB.VectorNames},
		{"cloud", testDB.PutSaaSSource, testDB.ReplaceSaaSNames, testDB.DeleteSaaSSource, testDB.SaaSNames},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant := newTenant(t, "connector-"+c.name)
			ctx := t.Context()
			first := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
			latest := first.Add(time.Second)
			readAt := first.Add(2 * time.Second)
			put := func(at time.Time) {
				t.Helper()
				if err := c.put(ctx, tenant.ID, "https://source.example", []byte("sealed"), at); err != nil {
					t.Fatal(err)
				}
			}
			check := func(want []string) {
				t.Helper()
				if got, err := c.names(ctx, tenant.ID); err != nil || !slices.Equal(got, want) {
					t.Fatalf("names = %v, %v; want %v", got, err, want)
				}
			}
			stale := func() {
				t.Helper()
				if err := c.replace(ctx, tenant.ID, first, readAt, []string{"old-name"}); !errors.Is(err, store.ErrNamesConnectionChanged) {
					t.Fatalf("old read returned %v", err)
				}
			}

			put(first)
			if err := c.replace(ctx, tenant.ID, first, readAt, []string{"old-name"}); err != nil {
				t.Fatal(err)
			}
			if err := c.remove(ctx, tenant.ID); err != nil {
				t.Fatal(err)
			}
			stale()
			check(nil)
			put(latest)
			want := []string{"new-name"}
			if err := c.replace(ctx, tenant.ID, latest, readAt, want); err != nil {
				t.Fatal(err)
			}
			stale()
			check(want)
		})
	}
}
