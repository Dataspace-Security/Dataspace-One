package objstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPinGuard(t *testing.T) {
	pins := map[uuid.UUID]string{}
	calls := 0
	lookup := func(_ context.Context, id uuid.UUID) (string, error) { calls++; return pins[id], nil }
	a, b, c := uuid.New(), uuid.New(), uuid.New()
	pins[b], pins[c] = "eu", "us"
	g := NewPinGuard("eu", lookup, time.Hour)
	ctx := context.Background()
	if err := g.Check(ctx, a); err != nil {
		t.Fatalf("no pin: %v", err)
	}
	if err := g.Check(ctx, b); err != nil {
		t.Fatalf("home pin: %v", err)
	}
	if err := g.Check(ctx, c); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("foreign pin: %v", err)
	}
	before := calls
	_ = g.Check(ctx, c)
	if calls != before {
		t.Fatal("pin not cached")
	}
	if err := NewPinGuard("", lookup, 0).Check(ctx, b); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("pin without home region: %v", err)
	}
}
