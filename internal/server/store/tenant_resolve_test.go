package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// ResolveTenantSlug maps what a person types in a sign-in form's Organisation
// field to the slug of the workspace they mean: the slug in any case, the slug
// form of a name, or a display name only one live workspace has.

// resolveTenant creates a tenant with a display name of its own and a slug
// that is not the slug form of that name, so a match by name and a match by
// slug can be told apart. Names carry a random suffix: test packages share one
// database and run concurrently.
func resolveTenant(t *testing.T, name string) store.Tenant {
	t.Helper()
	tenant, err := testDB.CreateTenant(context.Background(), "ws-"+store.NewID().String(), name, "saas")
	if err != nil {
		t.Fatalf("create tenant %q: %v", name, err)
	}
	return tenant
}

func slugForm(s string) string {
	// The sign-in path passes the signup slugify of the input; for these
	// inputs lower-casing and hyphenating spaces is the same thing.
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), " ", "-")
}

func TestResolveTenantSlug(t *testing.T) {
	ctx := context.Background()
	unique := store.NewID().String()[24:] // the random tail: v7 ids share their leading timestamp digits

	named := resolveTenant(t, "QA Operator Demo "+unique)
	// A tenant whose slug is the slug form of a name, as signup makes them.
	signedUp, err := testDB.CreateTenant(ctx, "acme-bank-"+unique, "Acme Bank", "saas")
	if err != nil {
		t.Fatal(err)
	}
	shared := "Shared Name " + unique
	resolveTenant(t, shared)
	resolveTenant(t, shared)

	resolve := func(input string) (string, error) {
		return testDB.ResolveTenantSlug(ctx, input, slugForm(input))
	}

	for _, tc := range []struct {
		name, input, want string
	}{
		{"exact slug", named.Slug, named.Slug},
		{"slug in upper case", strings.ToUpper(named.Slug), named.Slug},
		{"slug with surrounding spaces", "  " + named.Slug + "  ", named.Slug},
		{"display name", "QA Operator Demo " + unique, named.Slug},
		{"display name in another case", "qa operator demo " + strings.ToUpper(unique), named.Slug},
		{"slug form of a name", "Acme Bank " + unique, signedUp.Slug},
		{"slug form in upper case", "ACME-BANK-" + strings.ToUpper(unique), signedUp.Slug},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolve(tc.input)
			if err != nil {
				t.Fatalf("resolve %q: %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("resolve %q = %q, want %q", tc.input, got, tc.want)
			}
		})
	}

	for _, tc := range []struct{ name, input string }{
		{"a name two workspaces share", shared},
		{"no such workspace", "no such workspace " + unique},
		{"empty", "   "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := resolve(tc.input); !errors.Is(err, pgx.ErrNoRows) {
				t.Errorf("resolve %q = %q, %v; want pgx.ErrNoRows", tc.input, got, err)
			}
		})
	}

	t.Run("a deleted workspace", func(t *testing.T) {
		gone := resolveTenant(t, "Gone Workspace "+unique)
		if _, err := adminConn(t).Exec(ctx, `update tenants set deleted_at = now() where id = $1`, gone.ID); err != nil {
			t.Fatal(err)
		}
		for _, input := range []string{gone.Slug, "Gone Workspace " + unique} {
			if got, err := resolve(input); !errors.Is(err, pgx.ErrNoRows) {
				t.Errorf("resolve %q = %q, %v; want pgx.ErrNoRows", input, got, err)
			}
		}
	})

	t.Run("a slug match wins over another workspace's name", func(t *testing.T) {
		// One workspace's display name is literally another's slug.
		resolveTenant(t, named.Slug)
		got, err := resolve(named.Slug)
		if err != nil {
			t.Fatal(err)
		}
		if got != named.Slug {
			t.Errorf("resolve %q = %q, want the workspace whose slug it is", named.Slug, got)
		}
	})
}
