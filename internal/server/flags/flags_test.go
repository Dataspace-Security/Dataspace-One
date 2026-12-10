package flags

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

type fakeSource struct {
	global, tenant map[string]bool
	err            error
	reads          int
}

func (f *fakeSource) FlagOverridesFor(context.Context, uuid.UUID) (map[string]bool, map[string]bool, error) {
	f.reads++
	return f.global, f.tenant, f.err
}

func TestPrecedenceTenantThenGlobalThenDefault(t *testing.T) {
	f := Flag{Name: "x", Default: false}
	if Resolve(f, nil, nil) {
		t.Fatal("default false")
	}
	if !Resolve(f, map[string]bool{"x": true}, nil) {
		t.Fatal("global override on")
	}
	if Resolve(f, map[string]bool{"x": true}, map[string]bool{"x": false}) {
		t.Fatal("a tenant override beats the global one")
	}
}

func TestServiceCachesAndFallsBackToDefaults(t *testing.T) {
	src := &fakeSource{global: map[string]bool{UnifiedEdition: true}, tenant: map[string]bool{SupportBundles: false}}
	s := New(src)
	now := time.Unix(0, 0)
	s.now = func() time.Time { return now }
	tid := uuid.New()

	got := s.For(context.Background(), tid)
	if !got[UnifiedEdition] || got[SupportBundles] || !got[ConfigBaselines] || got[BetaReleaseChannel] {
		t.Fatalf("resolved = %v", got)
	}
	s.For(context.Background(), tid)
	if src.reads != 1 {
		t.Fatalf("reads = %d, want cached", src.reads)
	}
	now = now.Add(time.Minute)
	src.err = errors.New("db down")
	got = s.For(context.Background(), tid)
	if got[UnifiedEdition] || !got[SupportBundles] {
		t.Fatalf("a read failure must give the defaults, got %v", got)
	}
}

func TestKnownRefusesTypos(t *testing.T) {
	if !Known(UnifiedEdition) || Known("unified_editon") {
		t.Fatal("Known")
	}
	if len(Catalogue()) != len(catalogue) {
		t.Fatal("catalogue")
	}
}
