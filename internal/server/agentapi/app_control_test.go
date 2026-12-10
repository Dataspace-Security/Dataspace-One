package agentapi_test

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// The app-control list reaches a device only inside its signed ops
// document, and only while the capability is on, with the mode set.
func TestAppControlRulesTravelInTheSignedOpsDocument(t *testing.T) {
	f := newFixture(t)
	f.server.SetITOps(itops.New(f.env.DB, f.sealer, f.bundles, nil, nil))
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	pinned := ed25519.PublicKey(enrolled.SigningPublicKey)

	if _, err := f.env.DB.AddAppRule(t.Context(), f.tenant.ID, store.AppRule{Match: "name", Value: "anydesk"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.AddAppRule(t.Context(), f.tenant.ID, store.AppRule{Match: "name", Value: "anydesk"}); err != store.ErrAppRuleExists {
		t.Fatalf("duplicate = %v", err)
	}
	if doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID); doc.AppControl != nil || doc.Capabilities.AppControl {
		t.Fatalf("list sent while the capability is off: %+v", doc.AppControl)
	}
	owner := f.opsOwner(t)
	opts, err := itops.Normalize(protocol.CapabilityAppControl, json.RawMessage(`{"mode":"enforce"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.SetTenantCapability(t.Context(), f.tenant.ID, protocol.CapabilityAppControl, true, opts, owner.ID); err != nil {
		t.Fatal(err)
	}
	doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID)
	if doc.AppControl == nil || doc.AppControl.Mode != "enforce" || len(doc.AppControl.Rules) != 1 ||
		doc.AppControl.Rules[0].Value != "anydesk" || !doc.Capabilities.AppControl {
		t.Fatalf("app control = %+v", doc.AppControl)
	}
	if _, err := itops.Normalize(protocol.CapabilityAppControl, json.RawMessage(`{"mode":"block-everything"}`)); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if o, _ := itops.Normalize(protocol.CapabilityAppControl, json.RawMessage(`{}`)); string(o) != `{"mode":"audit","list":"block"}` {
		t.Fatalf("default mode = %s", o)
	}
}
