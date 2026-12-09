package bundle_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// TestPublishCarriesPolicyContextAndClassification: business hours, the
// corporate network, classification rules, label inheritance and a policy's
// schedule all reach the device inside the signed bundle, and a workspace
// that configured none of them gets none of the keys.
func TestPublishCarriesPolicyContextAndClassification(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.addPolicy(t, "usb", 10, policy.Block)

	b := decodeBundle(t, h.publish(t, nil))
	if b.BusinessHours != nil || b.CorporateNetwork != nil || b.ClassificationRules != nil || b.LabelInheritance {
		t.Fatalf("unconfigured workspace got context: %+v", b)
	}

	from := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, policy.PolicyDocument{
		Match:      policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action:     policy.Action{Verdict: policy.Block},
		ActiveFrom: &from,
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.env.DB.SetPolicyContextSettings(ctx, h.tenant.ID, store.PolicyContextSettings{
		BusinessDays: []string{"mon"}, BusinessStart: "09:00", BusinessEnd: "17:00",
		VPNInterfaces: []string{"tun"},
	}, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.DB.SaveClassificationRule(ctx, h.tenant.ID, store.ClassificationRule{
		Name: "cad", Label: "RESTRICTED", Processes: []string{"acad.exe"}, Enabled: true}, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.DB.SaveClassificationRule(ctx, h.tenant.ID, store.ClassificationRule{
		Name: "off", Label: "RESTRICTED", Processes: []string{"x.exe"}, Enabled: false}, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	if err := h.env.DB.SetClassificationSettings(ctx, h.tenant.ID, store.ClassificationSettings{LabelInheritance: true}, uuid.Nil); err != nil {
		t.Fatal(err)
	}

	b = decodeBundle(t, h.publish(t, nil))
	if b.BusinessHours == nil || b.BusinessHours.Start != "09:00" {
		t.Errorf("business hours %+v", b.BusinessHours)
	}
	if b.CorporateNetwork == nil || b.CorporateNetwork.VPNInterfaces[0] != "tun" {
		t.Errorf("corporate network %+v", b.CorporateNetwork)
	}
	if len(b.ClassificationRules) != 1 || b.ClassificationRules[0].Processes[0] != "acad.exe" {
		t.Errorf("rules %+v", b.ClassificationRules)
	}
	if !b.LabelInheritance {
		t.Error("label inheritance not carried")
	}
	if len(b.Policies) != 1 || b.Policies[0].ActiveFrom == nil || !b.Policies[0].ActiveFrom.Equal(from) {
		t.Errorf("schedule not carried: %+v", b.Policies)
	}
}
