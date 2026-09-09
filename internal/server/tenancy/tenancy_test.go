package tenancy

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestTenantIDRequiresPrincipal(t *testing.T) {
	if _, err := TenantID(context.Background()); !errors.Is(err, ErrNoPrincipal) {
		t.Errorf("err = %v, want ErrNoPrincipal — an unauthenticated context must not yield a tenant", err)
	}
}

func TestTenantIDComesFromPrincipal(t *testing.T) {
	want := uuid.New()
	ctx := WithPrincipal(context.Background(), Principal{
		UserID: uuid.New(), TenantID: want, Email: "a@bank.example", Role: "admin",
	})

	got, err := TenantID(ctx)
	if err != nil {
		t.Fatalf("TenantID: %v", err)
	}
	if got != want {
		t.Errorf("tenant = %v, want %v", got, want)
	}
}

func TestIncompletePrincipalIsRejected(t *testing.T) {
	// A principal with a tenant but no user, or vice versa, means authentication
	// half-succeeded. Treat it as no principal rather than trusting the half
	// that is present.
	cases := map[string]Principal{
		"no user":   {TenantID: uuid.New()},
		"no tenant": {UserID: uuid.New()},
		"empty":     {},
	}
	for name, p := range cases {
		ctx := WithPrincipal(context.Background(), p)
		if _, err := FromContext(ctx); !errors.Is(err, ErrNoPrincipal) {
			t.Errorf("%s: err = %v, want ErrNoPrincipal", name, err)
		}
	}
}

func TestPrincipalCannotBeForgedByKeyCollision(t *testing.T) {
	// The context key is an unexported empty struct type, so no other package
	// can construct a value that collides with it.
	type contextKey struct{} // same name and shape, different package-scoped type

	real := uuid.New()
	ctx := WithPrincipal(context.Background(), Principal{UserID: uuid.New(), TenantID: real})
	ctx = context.WithValue(ctx, contextKey{}, Principal{UserID: uuid.New(), TenantID: uuid.New()})

	got, err := TenantID(ctx)
	if err != nil {
		t.Fatalf("TenantID: %v", err)
	}
	if got != real {
		t.Errorf("tenant = %v, want %v — a look-alike context key overrode the principal", got, real)
	}
}
