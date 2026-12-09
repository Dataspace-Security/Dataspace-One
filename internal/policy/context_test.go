package policy

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func ctxBundle(c Condition) *Bundle {
	return &Bundle{Policies: []Policy{{ID: "p", Enabled: true, Match: c, Action: Action{Verdict: Block}}}}
}

func blocks(b *Bundle, in Input) bool { return Evaluate(b, in).Verdict == Block }

// Monday 2026-12-07 10:30 in Kolkata is 05:00 UTC.
var (
	kolkata, _  = time.LoadLocation("Asia/Kolkata")
	mondayMorn  = time.Date(2026, 12, 7, 10, 30, 0, 0, kolkata)
	mondayNight = time.Date(2026, 12, 7, 23, 30, 0, 0, kolkata)
	sundayNoon  = time.Date(2026, 12, 6, 12, 0, 0, 0, kolkata)
	tuesdayDawn = time.Date(2026, 12, 8, 3, 0, 0, 0, kolkata)
	workWeek    = &BusinessHours{Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "09:00", End: "18:00"}
)

func TestBusinessHoursInDeviceLocalTime(t *testing.T) {
	outside := ctxBundle(Condition{Time: &TimeSel{BusinessHours: boolp(false)}})
	outside.BusinessHours = workWeek
	inside := ctxBundle(Condition{Time: &TimeSel{BusinessHours: boolp(true)}})
	inside.BusinessHours = workWeek

	cases := []struct {
		name       string
		at         time.Time
		wantInside bool
	}{
		{"monday morning", mondayMorn, true},
		{"monday night", mondayNight, false},
		{"sunday noon", sundayNoon, false},
	}
	for _, tc := range cases {
		// The instant is passed in UTC, as the agent's decision time is; the
		// zone is what makes it 10:30 rather than 05:00.
		in := Input{At: tc.at.UTC(), LocalZone: kolkata}
		if got := blocks(inside, in); got != tc.wantInside {
			t.Errorf("%s: inside = %v, want %v", tc.name, got, tc.wantInside)
		}
		if got := blocks(outside, in); got == tc.wantInside {
			t.Errorf("%s: outside = %v, want %v", tc.name, got, !tc.wantInside)
		}
	}
	// 05:00 UTC Monday would be outside business hours if the zone were
	// ignored: the device's own clock decides.
	if !blocks(inside, Input{At: mondayMorn.UTC(), LocalZone: kolkata}) {
		t.Fatal("device-local time not applied")
	}
}

func TestBusinessHoursUnknownMatchesNeither(t *testing.T) {
	for _, v := range []bool{true, false} {
		b := ctxBundle(Condition{Time: &TimeSel{BusinessHours: boolp(v)}})
		// No business hours configured.
		if blocks(b, Input{At: mondayMorn, LocalZone: kolkata}) {
			t.Errorf("business_hours=%v matched with no business hours configured", v)
		}
		// Business hours but no zone and no fallback zone.
		b.BusinessHours = workWeek
		if blocks(b, Input{At: mondayMorn}) {
			t.Errorf("business_hours=%v matched with no time zone", v)
		}
	}
	// The fallback zone is used when the device's is unknown.
	b := ctxBundle(Condition{Time: &TimeSel{BusinessHours: boolp(true)}})
	bh := *workWeek
	bh.Timezone = "Asia/Kolkata"
	b.BusinessHours = &bh
	if !blocks(b, Input{At: mondayMorn.UTC()}) {
		t.Error("fallback time zone not used")
	}
}

func TestTimeWindowsWrapMidnight(t *testing.T) {
	night := ctxBundle(Condition{Time: &TimeSel{Windows: []TimeWindow{{Days: []string{"mon"}, Start: "22:00", End: "06:00"}}}})
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{mondayNight, true}, {tuesdayDawn, true}, {mondayMorn, false}, {sundayNoon, false},
	} {
		if got := blocks(night, Input{At: tc.at, LocalZone: kolkata}); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.at, got, tc.want)
		}
	}
	allDay := ctxBundle(Condition{Time: &TimeSel{Windows: []TimeWindow{{Days: []string{"sun"}, Start: "00:00", End: "00:00"}}}})
	if !blocks(allDay, Input{At: sundayNoon, LocalZone: kolkata}) || blocks(allDay, Input{At: mondayMorn, LocalZone: kolkata}) {
		t.Error("whole-day window wrong")
	}
	bad := ctxBundle(Condition{Time: &TimeSel{Windows: []TimeWindow{{Start: "25:00", End: "06:00"}}}})
	if blocks(bad, Input{At: mondayNight, LocalZone: kolkata}) {
		t.Error("malformed window matched")
	}
}

func TestNetworkCondition(t *testing.T) {
	off := ctxBundle(Condition{Network: &NetworkSel{Corporate: boolp(false)}})
	notOn := ctxBundle(Condition{Not: &Condition{Network: &NetworkSel{Corporate: boolp(true)}}})
	if !blocks(off, Input{CorporateNetwork: boolp(false)}) || blocks(off, Input{CorporateNetwork: boolp(true)}) {
		t.Error("off-network leaf wrong")
	}
	// Unknown satisfies neither leaf, so only the negated form catches it.
	if blocks(off, Input{}) {
		t.Error("unknown network matched off")
	}
	if !blocks(notOn, Input{}) {
		t.Error("not{on} should catch unknown")
	}
}

func TestCorporateNetworkDecide(t *testing.T) {
	n := &CorporateNetwork{
		Subnets:       []CorporateSubnet{{CIDR: "10.20.0.0/16", Site: "Pune", Country: "IN"}},
		DNSSuffixes:   []string{"corp.example"},
		VPNInterfaces: []string{"tun", "utun", "wg"},
	}
	on, site, country := n.Decide(NetworkFacts{Addrs: []netip.Addr{netip.MustParseAddr("10.20.3.4")}})
	if on == nil || !*on || site != "Pune" || country != "IN" {
		t.Errorf("subnet: %v %q %q", on, site, country)
	}
	on, _, _ = n.Decide(NetworkFacts{DNSSuffixes: []string{"eng.corp.example."}})
	if on == nil || !*on {
		t.Error("dns suffix not matched")
	}
	on, _, _ = n.Decide(NetworkFacts{Interfaces: []string{"utun3"}})
	if on == nil || !*on {
		t.Error("vpn interface not matched")
	}
	on, _, _ = n.Decide(NetworkFacts{Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}, DNSSuffixes: []string{"home"}})
	if on == nil || *on {
		t.Error("home network should be off")
	}
	if on, _, _ := (*CorporateNetwork)(nil).Decide(NetworkFacts{}); on != nil {
		t.Error("nothing configured must be unknown")
	}
}

func TestLocationRiskComplianceOwner(t *testing.T) {
	loc := ctxBundle(Condition{Location: &LocationSel{Countries: []string{"IN"}}})
	if !blocks(loc, Input{Site: "Pune", Country: "in"}) || blocks(loc, Input{}) {
		t.Error("location wrong")
	}
	risk := ctxBundle(Condition{Risk: &RiskSel{MinBand: "high"}})
	for band, want := range map[string]bool{"critical": true, "high": true, "medium": false, "low": false, "": false} {
		if got := blocks(risk, Input{UserRisk: band}); got != want {
			t.Errorf("risk %q: %v", band, got)
		}
	}
	failing := ctxBundle(Condition{Compliance: &ComplianceSel{Checks: []string{"disk_encryption", "os_patched"}, Compliant: boolp(false)}})
	passing := ctxBundle(Condition{Compliance: &ComplianceSel{Checks: []string{"disk_encryption", "os_patched"}, Compliant: boolp(true)}})
	cases := []struct {
		flags         map[string]bool
		fail, passAll bool
	}{
		{map[string]bool{"disk_encryption": true, "os_patched": true}, false, true},
		{map[string]bool{"disk_encryption": false, "os_patched": true}, true, false},
		{map[string]bool{"disk_encryption": true}, false, false}, // os_patched unknown
		{nil, false, false},
	}
	for i, tc := range cases {
		if got := blocks(failing, Input{Compliance: tc.flags}); got != tc.fail {
			t.Errorf("%d failing: %v", i, got)
		}
		if got := blocks(passing, Input{Compliance: tc.flags}); got != tc.passAll {
			t.Errorf("%d passing: %v", i, got)
		}
	}
	owner := ctxBundle(Condition{Owner: &OwnerSel{Users: []string{"jdoe@corp.example", "alice"}}})
	owner.IdentityDomains = IdentityDomains{"corp": "corp.example"}
	for o, want := range map[string]bool{`CORP\jdoe`: true, "alice": true, "bob": false, "": false} {
		if got := blocks(owner, Input{FileOwner: o}); got != want {
			t.Errorf("owner %q: %v", o, got)
		}
	}
}

func TestContextLeavesCanReachEveryChannel(t *testing.T) {
	for _, c := range []Condition{
		{Time: &TimeSel{BusinessHours: boolp(false)}}, {Network: &NetworkSel{Corporate: boolp(false)}},
		{Location: &LocationSel{Sites: []string{"x"}}}, {Risk: &RiskSel{MinBand: "high"}},
		{Compliance: &ComplianceSel{Checks: []string{"os_patched"}, Compliant: boolp(false)}},
		{Owner: &OwnerSel{Users: []string{"a"}}},
	} {
		b := &Bundle{Policies: []Policy{fcPolicy(Block, true, true, c)}}
		if !FailClosedPossible(b, "usb") {
			t.Errorf("%+v: fail-closed must treat a context leaf as possibly matching", c)
		}
	}
}

func TestScheduledActivation(t *testing.T) {
	from := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	until := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	b := ctxBundle(Condition{Channel: []Channel{USB}})
	b.Policies[0].ActiveFrom, b.Policies[0].ActiveUntil = &from, &until
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{from.Add(-time.Second), false}, {from, true}, {until.Add(-time.Second), true}, {until, false}, {time.Time{}, false},
	} {
		if got := blocks(b, Input{At: tc.at, Channel: USB}); got != tc.want {
			t.Errorf("at %s: %v want %v", tc.at, got, tc.want)
		}
	}
	d := Deadlines(b.Policies)
	if len(d) != 2 || !d[0].Equal(from) || !d[1].Equal(until) {
		t.Errorf("deadlines %v", d)
	}
	if ScheduleState(&from, &until, from.Add(-time.Hour)) != "scheduled" ||
		ScheduleState(&from, &until, from) != "active" || ScheduleState(&from, &until, until) != "expired" ||
		ScheduleState(nil, nil, from) != "" {
		t.Error("ScheduleState")
	}
}

func TestTimeEpochChangesAcrossBusinessHours(t *testing.T) {
	b := ctxBundle(Condition{Time: &TimeSel{BusinessHours: boolp(true)}})
	b.BusinessHours = workWeek
	in := Input{LocalZone: kolkata}
	in.At = time.Date(2026, 12, 7, 17, 59, 0, 0, kolkata)
	before := b.TimeEpoch(in)
	in.At = time.Date(2026, 12, 7, 18, 1, 0, 0, kolkata)
	if before == b.TimeEpoch(in) {
		t.Fatal("verdict cache would serve an in-hours verdict after hours")
	}
	if (&Bundle{Policies: []Policy{{Enabled: true, Match: Condition{Channel: []Channel{USB}}}}}).TimeEpoch(in) != "" {
		t.Error("a bundle without time leaves must not change cache keys")
	}
}

func TestContextFactsChangeCacheFingerprint(t *testing.T) {
	base := Input{Channel: USB}
	for name, in := range map[string]Input{
		"network": {Channel: USB, CorporateNetwork: boolp(false)},
		"site":    {Channel: USB, Site: "Pune"},
		"risk":    {Channel: USB, UserRisk: "high"},
		"comp":    {Channel: USB, Compliance: map[string]bool{"os_patched": false}},
		"owner":   {Channel: USB, FileOwner: "alice"},
	} {
		if in.CacheFingerprint() == base.CacheFingerprint() {
			t.Errorf("%s not in the fingerprint", name)
		}
	}
}

func TestOlderBundlesStayByteIdentical(t *testing.T) {
	// Nothing configured: none of the new keys appear.
	b, _ := json.Marshal(Bundle{Policies: []Policy{{ID: "p", Match: Condition{Channel: []Channel{USB}}}}})
	for _, k := range []string{"business_hours", "corporate_network", "classification_rules", "label_inheritance",
		"active_from", "active_until", "time", "network", "owner"} {
		if strings.Contains(string(b), `"`+k+`"`) {
			t.Errorf("%s leaked into an unconfigured bundle", k)
		}
	}
}

func TestDeviceContextRisk(t *testing.T) {
	d := DeviceContext{RiskKnown: true, UserRisk: map[string]string{`CORP\jdoe`: "high"}}
	if d.RiskOf(`corp\JDOE`, nil) != "high" || d.RiskOf("alice", nil) != "low" {
		t.Error("risk lookup")
	}
	if (DeviceContext{}).RiskOf("alice", nil) != "" {
		t.Error("undelivered risk must be unknown")
	}
}
