package bundle_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// A publish carries the cutover marker of migration 0124; a restore carries
// its source's, so republishing a bundle compiled before the upgrade does not
// start honouring create_incident values that never decided anything.
func TestTheCreateIncidentCutoverMarkerFollowsTheContent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addPolicy(t, "block-usb", 100, policy.Block)

	published := h.publish(t, nil)
	if !published.HonoursCreateIncident {
		t.Fatal("a publish does not honour create_incident")
	}
	restored, _, err := h.svc.Restore(ctx, h.tenant.ID, published.Version, nil, "back", nil)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !restored.HonoursCreateIncident {
		t.Error("restoring a bundle that honoured create_incident dropped the marker")
	}

	key, err := h.svc.EnsureSigningKey(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	old, err := h.env.DB.InsertBundleWithMeta(ctx, h.tenant.ID, nil, nil, key.ID, 0, store.BundleMeta{},
		func(int64) ([]byte, []byte, error) { return []byte(`{}`), []byte("sig"), nil })
	if err != nil {
		t.Fatal(err)
	}
	restoredOld, source, err := h.svc.Restore(ctx, h.tenant.ID, old.Version, nil, "older", nil)
	if err != nil {
		t.Fatalf("restore pre-cutover: %v", err)
	}
	if source.HonoursCreateIncident || restoredOld.HonoursCreateIncident {
		t.Error("restoring a bundle from before the cutover marked it as honouring create_incident")
	}
	if got, err := h.env.DB.BundleByVersion(ctx, h.tenant.ID, restoredOld.Version); err != nil || got.HonoursCreateIncident {
		t.Errorf("stored marker = %v, %v", got.HonoursCreateIncident, err)
	}
}
