package connectors

import (
	"context"
	"errors"
	"testing"
)

// skipProvider lists one readable file and one Google Form, whose download is
// NotInspectable the way the Google provider's is.
type skipProvider struct{ stubProvider }

func (s *skipProvider) Download(ctx context.Context, it Item, limit int64) ([]byte, bool, error) {
	if it.mime == "application/vnd.google-apps.form" {
		return nil, false, &NotInspectable{Reason: googleSkipReason(it.mime)}
	}
	return s.stubProvider.Download(ctx, it, limit)
}

// A native Google type that cannot be exported as text (a Form) is skipped
// with its reason, without a request, rather than read as an empty file.
func TestGoogleFormIsNotInspectable(t *testing.T) {
	f := newFakeDrive(t)
	env := testEnv(map[string]string{"oauth2": f.srv.URL, "drive": f.srv.URL, "admin": f.srv.URL}, nil)
	p, err := New(KindGoogle, Config{AdminEmail: "admin@alpha.example"}, serviceAccountJSON(t), env)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = p.Download(context.Background(), Item{Ref: "asha@alpha.example|form1",
		SizeUnknown: true, mime: "application/vnd.google-apps.form"}, 1<<20)
	var ni *NotInspectable
	if !errors.As(err, &ni) || ni.Reason != "Google form not exportable as text" {
		t.Fatalf("form download = %v, want NotInspectable with the reason", err)
	}
}

// The worker counts a NotInspectable item as skipped, with its reason, and
// not as inspected (and so not as clean).
func TestWorkerCountsUnreadableItemsAsSkipped(t *testing.T) {
	f := newWorkerFixture(t, map[string]string{})
	ctx := context.Background()
	stub := &skipProvider{stubProvider{items: []Item{
		{Ref: "a|f1", Path: "My Drive/payroll.csv", Size: 300, Version: "v1"},
		{Ref: "a|form1", Path: "My Drive/Survey", SizeUnknown: true, Version: "v1", mime: "application/vnd.google-apps.form"},
		{Ref: "a|form2", Path: "My Drive/Quiz", SizeUnknown: true, Version: "v1", mime: "application/vnd.google-apps.form"},
	}}}
	f.svc.NewProvider = func(string, Config, []byte, *Env) (Provider, error) { return stub, nil }
	c := f.connector(t, KindGoogle, Config{AdminEmail: "admin@alpha.example"}, "s", false)
	if ran, err := NewWorker(f.svc, "replica-a").SyncOne(ctx, f.tenant.ID, c.ID); err != nil || !ran {
		t.Fatalf("sync ran %v: %v", ran, err)
	}
	got := f.reload(t, c.ID)
	if got.ItemsSeen != 3 || got.ItemsInspected != 1 || got.ItemsSkipped != 2 ||
		got.SkipReasons["Google form not exportable as text"] != 2 {
		t.Fatalf("seen %d inspected %d skipped %d reasons %v", got.ItemsSeen, got.ItemsInspected, got.ItemsSkipped, got.SkipReasons)
	}
}
