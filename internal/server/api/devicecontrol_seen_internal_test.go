package api

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// TestRestrictingRuleForWalksRulesLikeTheBundle is D-1: the seen list's
// status comes from the rule that decides for the device, in evaluation
// order, so "no rules" reads as allowed and recorded, not "Not allowed".
func TestRestrictingRuleForWalksRulesLikeTheBundle(t *testing.T) {
	now := time.Now()
	dev := uuid.New()
	sn := store.RemovableSeen{VID: "0781", PID: "5583", Serial: "SER-1", DeviceID: dev}
	rule := func(name, stage string, action policy.DeviceAction, match policy.DeviceMatch) store.DeviceControlRule {
		return store.DeviceControlRule{PolicyID: uuid.New(), Name: name, Enabled: true, Stage: stage,
			Rule: policy.DeviceRule{Match: match, Action: action}}
	}
	anyUSB := policy.DeviceMatch{Kind: policy.DeviceMatchAnyRemovable}
	serial := policy.DeviceMatch{Kind: policy.DeviceMatchSerial, Serial: "ser-1"}
	printers := policy.DeviceMatch{Kind: policy.DeviceMatchClass, Class: policy.DeviceClassPrinter}

	name := func(r *store.DeviceControlRule) string {
		if r == nil {
			return ""
		}
		return r.Name
	}
	cases := []struct {
		label string
		rules []store.DeviceControlRule
		want  string
	}{
		{"no rules", nil, ""},
		{"a printer rule does not touch a USB stick",
			[]store.DeviceControlRule{rule("printers", "enforce", policy.DeviceBlock, printers)}, ""},
		{"an enforcing block decides",
			[]store.DeviceControlRule{rule("block usb", "enforce", policy.DeviceBlock, anyUSB)}, "block usb"},
		{"a simulated block is what it would be held to",
			[]store.DeviceControlRule{rule("block usb", "simulate", policy.DeviceBlock, anyUSB)}, "block usb"},
		{"an enforcing allow above the block exempts it",
			[]store.DeviceControlRule{
				rule("allow ser-1", "enforce", policy.DeviceAllow, serial),
				rule("block usb", "enforce", policy.DeviceBlock, anyUSB)}, ""},
		{"a simulated allow exempts nothing",
			[]store.DeviceControlRule{
				rule("allow ser-1", "simulate", policy.DeviceAllow, serial),
				rule("block usb", "enforce", policy.DeviceBlock, anyUSB)}, "block usb"},
		{"an allow below the block is too late",
			[]store.DeviceControlRule{
				rule("block usb", "enforce", policy.DeviceBlock, anyUSB),
				rule("allow ser-1", "enforce", policy.DeviceAllow, serial)}, "block usb"},
		{"an enforcing rule after a simulated one decides",
			[]store.DeviceControlRule{
				rule("read-only sim", "simulate", policy.DeviceReadOnly, anyUSB),
				rule("block usb", "enforce", policy.DeviceBlock, anyUSB)}, "block usb"},
	}
	for _, c := range cases {
		if got := name(restrictingRuleFor(c.rules, sn, now)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.label, got, c.want)
		}
	}

	// Scope: a rule for another computer does not apply here.
	other := rule("block elsewhere", "enforce", policy.DeviceBlock, anyUSB)
	other.Rule.Device = uuid.NewString()
	if got := restrictingRuleFor([]store.DeviceControlRule{other}, sn, now); got != nil {
		t.Errorf("a rule for another computer applied: %s", got.Name)
	}
	// Switched off: ignored.
	off := rule("off", "enforce", policy.DeviceBlock, anyUSB)
	off.Enabled = false
	if got := restrictingRuleFor([]store.DeviceControlRule{off}, sn, now); got != nil {
		t.Errorf("a switched-off rule applied")
	}
}
