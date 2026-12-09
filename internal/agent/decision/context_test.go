package decision_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

type fakeContext struct {
	facts  policy.NetworkFacts
	device *protocol.DeviceContext
}

func (f fakeContext) Network() policy.NetworkFacts    { return f.facts }
func (f fakeContext) Device() *protocol.DeviceContext { return f.device }

func boolp(b bool) *bool { return &b }

func contextBundle(c policy.Condition) *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "ctx", Version: 1, Name: "ctx", Enabled: true,
			Match:  policy.Condition{All: []policy.Condition{{Channel: []policy.Channel{policy.USB}}, c}},
			Action: policy.Action{Verdict: policy.Block},
		}},
		DefaultVerdict: policy.Log,
		CorporateNetwork: &policy.CorporateNetwork{
			Subnets: []policy.CorporateSubnet{{CIDR: "10.20.0.0/16", Site: "Pune", Country: "IN"}},
		},
	}
}

func TestOffCorporateNetworkBlocks(t *testing.T) {
	b := contextBundle(policy.Condition{Network: &policy.NetworkSel{Corporate: boolp(false)}})
	loop := newLoop(b)
	path, size := writeFile(t, "memo.txt", "quarterly plan")

	// No source: unknown, so the off-network rule does not fire.
	got, _ := loop.Evaluate(usbCopy(path, size))
	if got.Verdict == policy.Block {
		t.Fatal("unknown network matched off-network")
	}

	loop.SetContextSource(fakeContext{facts: policy.NetworkFacts{Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.7")}}})
	got, _ = loop.Evaluate(usbCopy(path, size))
	if got.Verdict != policy.Block {
		t.Fatalf("off network: %s", got.Verdict)
	}
	if c := got.Event.Context; c == nil || c.CorporateNetwork == nil || *c.CorporateNetwork {
		t.Errorf("event context %+v", c)
	}

	// Back in the office: the verdict cache must not serve the off-network
	// block.
	loop.SetContextSource(fakeContext{facts: policy.NetworkFacts{Addrs: []netip.Addr{netip.MustParseAddr("10.20.1.1")}}})
	got, _ = loop.Evaluate(usbCopy(path, size))
	if got.Verdict == policy.Block {
		t.Fatal("on network still blocked")
	}
	if got.Event.Context.Site != "Pune" || got.Event.Context.Country != "IN" {
		t.Errorf("site from subnet: %+v", got.Event.Context)
	}
}

func TestRiskAndComplianceFromOpsDocument(t *testing.T) {
	risky := contextBundle(policy.Condition{Risk: &policy.RiskSel{MinBand: "high"}})
	loop := newLoop(risky)
	path, size := writeFile(t, "plan.txt", "plan")
	loop.SetContextSource(fakeContext{device: &protocol.DeviceContext{
		RiskKnown: true, UserRisk: map[string]string{"samiran@bank.example": "critical"},
	}})
	if got, _ := loop.Evaluate(usbCopy(path, size)); got.Verdict != policy.Block {
		t.Errorf("critical user not blocked: %s", got.Verdict)
	}

	noncompliant := contextBundle(policy.Condition{Compliance: &policy.ComplianceSel{
		Checks: []string{"disk_encryption"}, Compliant: boolp(false)}})
	loop = newLoop(noncompliant)
	loop.SetContextSource(fakeContext{device: &protocol.DeviceContext{Compliance: map[string]bool{"disk_encryption": false}}})
	if got, _ := loop.Evaluate(usbCopy(path, size)); got.Verdict != policy.Block {
		t.Errorf("unencrypted device not blocked: %s", got.Verdict)
	}
	loop.SetContextSource(fakeContext{device: &protocol.DeviceContext{Compliance: map[string]bool{"disk_encryption": true}}})
	if got, _ := loop.Evaluate(usbCopy(path, size)); got.Verdict == policy.Block {
		t.Error("encrypted device blocked")
	}
}

func TestOutsideBusinessHoursInDeviceZone(t *testing.T) {
	b := contextBundle(policy.Condition{Time: &policy.TimeSel{BusinessHours: boolp(false)}})
	b.BusinessHours = &policy.BusinessHours{Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "09:00", End: "18:00"}
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("no tz database")
	}
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, kolkata) // Monday 20:00 local, 14:30 UTC
	loop := decision.New(fixedBundle{b}, decision.Options{
		DefaultUser: "a", Zone: kolkata, Now: func() time.Time { return now.UTC() },
	})
	path, size := writeFile(t, "plan.txt", "plan")
	got, _ := loop.Evaluate(usbCopy(path, size))
	if got.Verdict != policy.Block {
		t.Errorf("after hours not blocked: %s", got.Verdict)
	}
	if o := got.Event.Context.UTCOffsetMinutes; o == nil || *o != 330 {
		t.Errorf("offset %v", o)
	}
}

func TestOwnerConditionReadsTheFileOwner(t *testing.T) {
	b := contextBundle(policy.Condition{Owner: &policy.OwnerSel{Users: []string{"nobody-at-all"}}})
	loop := newLoop(b)
	path, size := writeFile(t, "plan.txt", "plan")
	got, _ := loop.Evaluate(usbCopy(path, size))
	if got.Verdict == policy.Block {
		t.Error("a file this test owns matched someone else")
	}
	if got.Event.Context == nil || got.Event.Context.FileOwner == "" {
		t.Error("owner not read although a policy needs it")
	}
}

func TestClassificationRuleAndInheritance(t *testing.T) {
	b := &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "r", Version: 1, Name: "restricted-usb", Enabled: true,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB}}, {Data: &policy.DataCondition{Label: "RESTRICTED"}},
			}},
			Action: policy.Action{Verdict: policy.Block},
		}},
		DefaultVerdict:      policy.Log,
		ClassificationRules: []policy.ClassificationRule{{ID: "cad", Label: "RESTRICTED", Processes: []string{"acad.exe"}}},
		LabelInheritance:    true,
	}
	loop := newLoop(b)
	content := "drawing 7 rev B"
	src, size := writeFile(t, "part.dwg.txt", content)
	saved := collector.Observation{
		Channel: collector.ChannelFile, Operation: collector.OpCreate, OccurredAt: time.Now().UTC(),
		Actor:  collector.Actor{User: "eng", Process: `C:\Autodesk\acad.exe`},
		Object: collector.Object{Path: src, Size: size},
	}
	got, _ := loop.Evaluate(saved)
	if got.Event.Classification.Label != "RESTRICTED" || got.Event.Classification.Source != protocol.LabelSourceRule ||
		got.Event.Classification.RuleID != "cad" {
		t.Fatalf("rule: %+v", got.Event.Classification)
	}

	// A copy on the USB stick, written by Explorer: no rule matches it, its
	// content is unremarkable, and it keeps the source's label.
	dst, size := writeFile(t, "copy-of-part.txt", content)
	got, _ = loop.Evaluate(usbCopy(dst, size))
	if got.Verdict != policy.Block {
		t.Fatalf("copy not blocked: %s %+v", got.Verdict, got.Event.Classification)
	}
	if got.Event.Classification.Source != protocol.LabelSourceInherited || got.Event.Classification.InheritedFrom != src {
		t.Errorf("inheritance: %+v", got.Event.Classification)
	}

	// Inheritance off: the copy is judged on its own.
	b2 := *b
	b2.LabelInheritance = false
	loop = newLoop(&b2)
	loop.Evaluate(saved)
	if got, _ := loop.Evaluate(usbCopy(dst, size)); got.Verdict == policy.Block {
		t.Error("inherited with inheritance off")
	}
}
