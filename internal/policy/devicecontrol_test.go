package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// dcPolicy compiles a device-control rule into the policy the bundle carries,
// the way the server stores it and the bundle service reads it back.
func dcPolicy(t *testing.T, id string, order int, stage Stage, r DeviceRule) (Policy, DeviceRule) {
	t.Helper()
	doc, err := r.Compile(id)
	if err != nil {
		t.Fatalf("compile %s: %v", id, err)
	}
	p := ApplyStage(Policy{
		ID: id, Version: 1, Name: id, Enabled: true, Severity: "medium", Order: order,
		Match: doc.Match, Action: doc.Action,
	}, stage)
	return p, *doc.DeviceControl
}

// dcBundle compiles rules in the given order into a bundle, with precedence
// applied the way the bundle service applies it.
func dcBundle(t *testing.T, extra []Policy, rules ...struct {
	id    string
	stage Stage
	rule  DeviceRule
}) *Bundle {
	t.Helper()
	var ps []Policy
	specs := map[string]DeviceRule{}
	for i, r := range rules {
		p, spec := dcPolicy(t, r.id, (i+1)*10, r.stage, r.rule)
		ps = append(ps, p)
		specs[p.ID] = spec
	}
	ApplyDeviceControlOrder(ps, specs)
	return bundle(append(ps, extra...)...)
}

type dcSpec = struct {
	id    string
	stage Stage
	rule  DeviceRule
}

func stick(serial, vid, pid string, op string, encrypted *bool) Input {
	return Input{
		At:        time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC),
		Channel:   USB,
		Operation: op,
		DeviceID:  "dev-1",
		OS:        "linux",
		Destination: Destination{
			Kind: "removable", Serial: serial, USBVID: vid, USBPID: pid, Encrypted: encrypted,
		},
	}
}

func boolp(b bool) *bool { return &b }

var anyRemovable = DeviceMatch{Kind: DeviceMatchAnyRemovable}

func TestReadOnlyBlocksWritesAndLetsReadsThrough(t *testing.T) {
	b := dcBundle(t, nil, dcSpec{"ro", "", DeviceRule{Match: anyRemovable, Action: DeviceReadOnly}})

	for _, op := range WriteOperations {
		if d := Evaluate(b, stick("S1", "0781", "5583", op, nil)); d.Verdict != Block || d.PolicyID != "ro" {
			t.Errorf("%s: verdict %q from %q, want block from ro", op, d.Verdict, d.PolicyID)
		}
	}
	if d := Evaluate(b, stick("S1", "0781", "5583", "read", nil)); d.Verdict != Log || d.Matched {
		t.Errorf("read: verdict %q matched %v, want the default log and no match", d.Verdict, d.Matched)
	}
	// The same rule says nothing about a network share or a browser upload.
	in := stick("S1", "0781", "5583", "write", nil)
	in.Channel, in.Destination.Kind = NetworkShare, "share"
	if d := Evaluate(b, in); d.Matched {
		t.Errorf("a removable rule matched a share write: %+v", d)
	}
}

func TestBlockStopsReadsToo(t *testing.T) {
	b := dcBundle(t, nil, dcSpec{"blk", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}})
	for _, op := range []string{"read", "write", "volume_mount"} {
		if d := Evaluate(b, stick("", "", "", op, nil)); d.Verdict != Block {
			t.Errorf("%s: verdict %q, want block", op, d.Verdict)
		}
	}
	d := Evaluate(b, stick("", "", "", "write", nil))
	if !d.NotifyUser || !strings.Contains(d.Message, "blk") {
		t.Errorf("a blocked person is not told why: notify %v message %q", d.NotifyUser, d.Message)
	}
}

func TestEncryptedOnlyRefusesUnknownEncryption(t *testing.T) {
	b := dcBundle(t, nil, dcSpec{"enc", "", DeviceRule{Match: anyRemovable, Action: DeviceEncryptedOnly}})

	cases := []struct {
		name      string
		op        string
		encrypted *bool
		want      Verdict
	}{
		{"write to an encrypted volume", "write", boolp(true), Log},
		{"write to a plain volume", "write", boolp(false), Block},
		// The agent could not tell: refused, or a hardware-encrypted or
		// unrecognised stick would pass as encrypted.
		{"write to a volume of unknown encryption", "file_copy", nil, Block},
		{"read from a plain volume", "read", boolp(false), Log},
	}
	for _, c := range cases {
		if d := Evaluate(b, stick("S", "", "", c.op, c.encrypted)); d.Verdict != c.want {
			t.Errorf("%s: verdict %q, want %q", c.name, d.Verdict, c.want)
		}
	}
}

func TestAnAllowedSerialIsExemptFromALaterBlock(t *testing.T) {
	b := dcBundle(t, nil,
		dcSpec{"allow-issued", "", DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "4C530001"}, Action: DeviceAllow}},
		dcSpec{"block-all", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}},
	)
	if d := Evaluate(b, stick("4C530001", "0781", "5583", "write", nil)); d.Verdict != Allow || d.PolicyID != "allow-issued" {
		t.Errorf("issued stick: %q from %q, want allow from allow-issued", d.Verdict, d.PolicyID)
	}
	// Serials compare without regard to case, as the evaluator always has.
	if d := Evaluate(b, stick("4c530001", "0781", "5583", "write", nil)); d.Verdict != Allow {
		t.Errorf("lower-case serial: %q, want allow", d.Verdict)
	}
	if d := Evaluate(b, stick("OTHER", "0781", "5583", "write", nil)); d.Verdict != Block || d.PolicyID != "block-all" {
		t.Errorf("another stick: %q from %q, want block from block-all", d.Verdict, d.PolicyID)
	}
	if d := Evaluate(b, stick("", "", "", "write", nil)); d.Verdict != Block {
		t.Errorf("a stick with no identity: %q, want block", d.Verdict)
	}
}

func TestOrderDecidesAndABroadAllowFirstWins(t *testing.T) {
	// The same two rules the other way round: the block on all removable
	// storage comes first, so the serial allow never gets a device.
	b := dcBundle(t, nil,
		dcSpec{"block-all", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}},
		dcSpec{"allow-issued", "", DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "4C530001"}, Action: DeviceAllow}},
	)
	if d := Evaluate(b, stick("4C530001", "", "", "write", nil)); d.Verdict != Block {
		t.Errorf("first match should decide: %q from %q, want block", d.Verdict, d.PolicyID)
	}
}

func TestFirstMatchCarriesItsOperationScope(t *testing.T) {
	// A vendor's sticks are read-only; everything else is blocked. A read
	// from the vendor's stick is allowed -- the block on everything else
	// must not catch it just because read-only did not "match" the read.
	b := dcBundle(t, nil,
		dcSpec{"ro-vendor", "", DeviceRule{Match: DeviceMatch{Kind: DeviceMatchVIDPID, VID: "0x0781"}, Action: DeviceReadOnly}},
		dcSpec{"block-all", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}},
	)
	if d := Evaluate(b, stick("", "0781", "5583", "read", nil)); d.Verdict == Block {
		t.Errorf("read from the read-only vendor was blocked by %q", d.PolicyID)
	}
	if d := Evaluate(b, stick("", "0781", "5583", "write", nil)); d.Verdict != Block || d.PolicyID != "ro-vendor" {
		t.Errorf("write to the read-only vendor: %q from %q", d.Verdict, d.PolicyID)
	}
	if d := Evaluate(b, stick("", "abcd", "0001", "read", nil)); d.Verdict != Block || d.PolicyID != "block-all" {
		t.Errorf("read from another vendor: %q from %q, want block from block-all", d.Verdict, d.PolicyID)
	}
}

func TestOnlyAnEnforcingRuleExemptsDevices(t *testing.T) {
	b := dcBundle(t, nil,
		dcSpec{"allow-issued", StageSimulate, DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "S1"}, Action: DeviceAllow}},
		dcSpec{"block-all", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}},
	)
	if d := Evaluate(b, stick("S1", "", "", "write", nil)); d.Verdict != Block {
		t.Errorf("an allow still in simulate exempted the device: %q from %q", d.Verdict, d.PolicyID)
	}
	// And a block still in simulate does not hand its devices to nobody: the
	// later enforcing read-only rule still applies to them.
	b = dcBundle(t, nil,
		dcSpec{"block-vendor", StageSimulate, DeviceRule{Match: DeviceMatch{Kind: DeviceMatchVIDPID, VID: "0781"}, Action: DeviceBlock}},
		dcSpec{"ro-all", "", DeviceRule{Match: anyRemovable, Action: DeviceReadOnly}},
	)
	if d := Evaluate(b, stick("", "0781", "", "write", nil)); d.Verdict != Block || d.PolicyID != "ro-all" {
		t.Errorf("write: %q from %q, want block from ro-all", d.Verdict, d.PolicyID)
	}
}

func TestADisabledRuleExemptsNothing(t *testing.T) {
	allow, allowSpec := dcPolicy(t, "allow", 10, "", DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "S1"}, Action: DeviceAllow})
	allow.Enabled = false
	block, blockSpec := dcPolicy(t, "block", 20, "", DeviceRule{Match: anyRemovable, Action: DeviceBlock})
	ps := []Policy{allow, block}
	ApplyDeviceControlOrder(ps, map[string]DeviceRule{"allow": allowSpec, "block": blockSpec})
	if d := Evaluate(bundle(ps...), stick("S1", "", "", "write", nil)); d.Verdict != Block {
		t.Errorf("disabled allow exempted the device: %q", d.Verdict)
	}
}

func TestAnAllowedDeviceIsStillSubjectToContentRules(t *testing.T) {
	b := dcBundle(t, []Policy{aadhaarToUSB()},
		dcSpec{"allow-issued", "", DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "S1"}, Action: DeviceAllow}},
	)
	in := stick("S1", "0781", "", "write", nil)
	in.Counts = map[string]int{"aadhaar": 3}
	in.Confidence = map[string]float64{"aadhaar": 0.95}
	if d := Evaluate(b, in); d.Verdict != Block || d.PolicyID != "pol_usb_003" {
		t.Errorf("Aadhaar to an allowed stick: %q from %q, want the content block", d.Verdict, d.PolicyID)
	}
}

func TestVIDAndPIDAreBothRequired(t *testing.T) {
	b := dcBundle(t, nil, dcSpec{"ironkey", "", DeviceRule{
		Match: DeviceMatch{Kind: DeviceMatchVIDPID, VID: "0781", PID: "5583"}, Action: DeviceBlock}})
	if d := Evaluate(b, stick("", "0781", "5583", "write", nil)); d.Verdict != Block {
		t.Errorf("exact vendor and product: %q, want block", d.Verdict)
	}
	if d := Evaluate(b, stick("", "0781", "0001", "write", nil)); d.Matched {
		t.Error("same vendor, other product matched")
	}
	if d := Evaluate(b, stick("", "1234", "5583", "write", nil)); d.Matched {
		t.Error("other vendor, same product number matched")
	}
}

func TestPrinterClassIsThePrintChannel(t *testing.T) {
	b := dcBundle(t, nil, dcSpec{"no-print", "", DeviceRule{
		Match: DeviceMatch{Kind: DeviceMatchClass, Class: DeviceClassPrinter}, Action: DeviceBlock}})
	in := stick("", "", "", "print_job", nil)
	in.Channel, in.Destination = Print, Destination{Kind: "printer"}
	if d := Evaluate(b, in); d.Verdict != Block {
		t.Errorf("print: %q, want block", d.Verdict)
	}
	if d := Evaluate(b, stick("", "", "", "write", nil)); d.Matched {
		t.Error("a printer rule matched a USB write")
	}
}

func TestDeviceGroupScope(t *testing.T) {
	const group = "6f1c2a3b-0000-4000-8000-000000000001"
	p, spec := dcPolicy(t, "branch", 10, "", DeviceRule{Match: anyRemovable, Action: DeviceBlock, DeviceGroup: group})

	// Unexpanded, the reference matches nothing: never a fleet-wide block.
	unexpanded := []Policy{p}
	ApplyDeviceControlOrder(unexpanded, map[string]DeviceRule{"branch": spec})
	if d := Evaluate(bundle(unexpanded...), stick("", "", "", "write", nil)); d.Matched {
		t.Fatal("an unexpanded device group matched")
	}

	if got := ReferencedDeviceGroups(p); len(got) != 1 || got[0] != group {
		t.Fatalf("referenced groups = %v", got)
	}
	ExpandDeviceGroups(&p, map[string][]string{group: {"dev-1", "dev-2"}})
	if got := ReferencedDeviceGroups(p); len(got) != 0 {
		t.Fatalf("expansion left references behind: %v", got)
	}
	b := bundle(p)
	if d := Evaluate(b, stick("", "", "", "write", nil)); d.Verdict != Block {
		t.Errorf("device in the group: %q, want block", d.Verdict)
	}
	in := stick("", "", "", "write", nil)
	in.DeviceID = "dev-9"
	if d := Evaluate(b, in); d.Matched {
		t.Error("a device outside the group matched")
	}
}

func TestADeviceGroupScopedAllowExemptsOnlyItsMembers(t *testing.T) {
	const group = "6f1c2a3b-0000-4000-8000-000000000002"
	allow, allowSpec := dcPolicy(t, "allow-finance", 10, "", DeviceRule{
		Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "S1"}, Action: DeviceAllow, DeviceGroup: group})
	block, blockSpec := dcPolicy(t, "block-all", 20, "", DeviceRule{Match: anyRemovable, Action: DeviceBlock})
	ps := []Policy{allow, block}
	ApplyDeviceControlOrder(ps, map[string]DeviceRule{"allow-finance": allowSpec, "block-all": blockSpec})
	for i := range ps {
		ExpandDeviceGroups(&ps[i], map[string][]string{group: {"dev-finance"}})
	}
	b := bundle(ps...)
	in := stick("S1", "", "", "write", nil)
	in.DeviceID = "dev-finance"
	if d := Evaluate(b, in); d.Verdict != Allow {
		t.Errorf("finance laptop: %q, want allow", d.Verdict)
	}
	in.DeviceID = "dev-sales"
	if d := Evaluate(b, in); d.Verdict != Block {
		t.Errorf("sales laptop with the same stick: %q, want block", d.Verdict)
	}
}

func TestDeviceRuleValidation(t *testing.T) {
	bad := []struct {
		rule DeviceRule
		want string
	}{
		{DeviceRule{Match: anyRemovable}, "action is required"},
		{DeviceRule{Match: anyRemovable, Action: "erase"}, "not an action"},
		{DeviceRule{Action: DeviceBlock}, "kind is required"},
		{DeviceRule{Match: DeviceMatch{Kind: DeviceMatchClass, Class: DeviceClassPhone}, Action: DeviceBlock}, "MTP"},
		{DeviceRule{Match: DeviceMatch{Kind: DeviceMatchClass, Class: DeviceClassBluetooth}, Action: DeviceReadOnly}, "Bluetooth"},
		{DeviceRule{Match: DeviceMatch{Kind: DeviceMatchClass, Class: DeviceClassPrinter}, Action: DeviceReadOnly}, "printer"},
		{DeviceRule{Match: DeviceMatch{Kind: DeviceMatchVIDPID, VID: "SanDisk"}, Action: DeviceBlock}, "vendor id"},
		{DeviceRule{Match: DeviceMatch{Kind: DeviceMatchVIDPID, VID: "0781", PID: "55"}, Action: DeviceBlock}, "product id"},
		{DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial}, Action: DeviceAllow}, "serial is required"},
		{DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "6&2C5B1E&0"}, Action: DeviceAllow}, "port"},
		{DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: " S1"}, Action: DeviceAllow}, "spaces"},
		{DeviceRule{Match: anyRemovable, Action: DeviceBlock, DeviceGroup: "branch"}, "device group"},
	}
	for _, c := range bad {
		err := c.rule.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: err %v, want one mentioning %q", c.rule, err, c.want)
		}
	}
	if err := (DeviceRule{Match: DeviceMatch{Kind: DeviceMatchClass, Class: DeviceClassMassStorage}, Action: DeviceEncryptedOnly}).Validate(); err != nil {
		t.Errorf("mass storage encrypted-only refused: %v", err)
	}
}

func TestCompiledRuleRoundTripsAndNormalises(t *testing.T) {
	doc, err := DeviceRule{Match: DeviceMatch{Kind: DeviceMatchVIDPID, VID: "0x0781", PID: "55A3"}, Action: DeviceReadOnly}.Compile("Vendor")
	if err != nil {
		t.Fatal(err)
	}
	if doc.DeviceControl.Match.VID != "0781" || doc.DeviceControl.Match.PID != "55a3" {
		t.Errorf("ids not normalised: %+v", doc.DeviceControl.Match)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var back PolicyDocument
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.DeviceControl == nil || back.DeviceControl.Action != DeviceReadOnly {
		t.Fatalf("device_control did not round-trip: %s", raw)
	}
	if !strings.Contains(string(raw), `"operation":["create","modify","file_copy","rename","delete","write"]`) {
		t.Errorf("read-only does not name the writes: %s", raw)
	}
}

func TestEncryptedQualifierAlone(t *testing.T) {
	sel := DestinationSel{Encrypted: boolp(true)}
	if !sel.matchesEncrypted(stick("", "", "", "write", boolp(true))) {
		t.Error("encrypted:true did not match an encrypted volume")
	}
	if sel.matchesEncrypted(stick("", "", "", "write", nil)) {
		t.Error("encrypted:true matched unknown")
	}
	if (DestinationSel{Encrypted: boolp(false)}).matchesEncrypted(stick("", "", "", "write", nil)) {
		t.Error("encrypted:false matched unknown")
	}
	// Beside a kind it narrows rather than widens.
	narrowed := DestinationSel{Kinds: []string{"share"}, Encrypted: boolp(true)}
	if narrowed.matchesEncrypted(stick("", "", "", "write", boolp(true))) {
		t.Error("encrypted beside a kind widened the selector to any encrypted destination")
	}
}

func TestEncryptionChangesTheCacheFingerprint(t *testing.T) {
	a := stick("", "", "", "write", nil).CacheFingerprint()
	b := stick("", "", "", "write", boolp(false)).CacheFingerprint()
	c := stick("", "", "", "write", boolp(true)).CacheFingerprint()
	if a == b || b == c || a == c {
		t.Error("unknown, unencrypted and encrypted share a cache key")
	}
}

// An Allow with an end date stops applying at that moment on the endpoint,
// by the endpoint's own decision time -- no publish in between -- and the
// later rule it had taken the device away from gets it back at the same
// moment.
func TestAnExpiredAllowNoLongerApplies(t *testing.T) {
	expires := time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)
	b := dcBundle(t, nil,
		dcSpec{"allow-for-a-day", "", DeviceRule{
			Match:     DeviceMatch{Kind: DeviceMatchSerial, Serial: "4C530001"},
			Action:    DeviceAllow,
			ExpiresAt: &expires,
		}},
		dcSpec{"block-all", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}},
	)
	at := func(when time.Time) Input {
		in := stick("4C530001", "0781", "5583", "write", nil)
		in.At = when
		return in
	}
	for _, c := range []struct {
		name   string
		when   time.Time
		want   Verdict
		policy string
	}{
		{"a day before", expires.Add(-24 * time.Hour), Allow, "allow-for-a-day"},
		{"a second before", expires.Add(-time.Second), Allow, "allow-for-a-day"},
		{"at the moment it expires", expires, Block, "block-all"},
		{"an hour after", expires.Add(time.Hour), Block, "block-all"},
	} {
		if d := Evaluate(b, at(c.when)); d.Verdict != c.want || d.PolicyID != c.policy {
			t.Errorf("%s: %q from %q, want %q from %q", c.name, d.Verdict, d.PolicyID, c.want, c.policy)
		}
	}
	// An input with no time is not before anything: the allow does not apply.
	if d := Evaluate(b, at(time.Time{})); d.Verdict != Block {
		t.Errorf("no time: %q, want block", d.Verdict)
	}
}

// A rule with no end date is unchanged: it carries no "before" at all.
func TestAnAllowWithoutExpiryNeverExpires(t *testing.T) {
	b := dcBundle(t, nil,
		dcSpec{"allow", "", DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "S1"}, Action: DeviceAllow}},
		dcSpec{"block-all", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}},
	)
	in := stick("S1", "", "", "write", nil)
	in.At = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	if d := Evaluate(b, in); d.Verdict != Allow {
		t.Errorf("far future: %q, want allow", d.Verdict)
	}
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), `"before"`) {
		t.Errorf("a rule with no expiry compiled a before node: %s", raw)
	}
}

// What the agent gets is the signed JSON: the expiry survives it, and an
// agent that predates the field -- which decodes the node as an empty
// condition -- applies the allow nowhere, so it exempts nothing.
func TestExpiryOnTheWireAndOnAnOlderAgent(t *testing.T) {
	expires := time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)
	b := dcBundle(t, nil,
		dcSpec{"allow", "", DeviceRule{
			Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "S1"}, Action: DeviceAllow, ExpiresAt: &expires,
		}},
		dcSpec{"block-all", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}},
	)
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	before := stick("S1", "", "", "write", nil)
	before.At = expires.Add(-time.Minute)

	var decoded Bundle
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if d := Evaluate(&decoded, before); d.Verdict != Allow {
		t.Errorf("decoded bundle, before expiry: %q, want allow", d.Verdict)
	}

	older := strings.ReplaceAll(string(raw), `"before":`, `"unknown_to_this_agent":`)
	var old Bundle
	if err := json.Unmarshal([]byte(older), &old); err != nil {
		t.Fatal(err)
	}
	if d := Evaluate(&old, before); d.Verdict != Block || d.PolicyID != "block-all" {
		t.Errorf("older agent: %q from %q, want block from block-all", d.Verdict, d.PolicyID)
	}
}

func TestAZeroExpiryIsRefused(t *testing.T) {
	var zero time.Time
	r := DeviceRule{Match: DeviceMatch{Kind: DeviceMatchSerial, Serial: "S1"}, Action: DeviceAllow, ExpiresAt: &zero}
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "expires_at") {
		t.Errorf("zero expiry: %v, want an expires_at error", err)
	}
}

// Only an allow can expire. An agent that predates the expiry reads it as a
// condition matching nothing, so a block, read-only or encrypted-only rule
// carrying one would never apply on that agent: "block USB until Friday"
// would block nothing there. Refused rather than stored.
func TestOnlyAnAllowCanExpire(t *testing.T) {
	expires := time.Date(2026, 11, 27, 18, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		action DeviceAction
		ok     bool
	}{
		{DeviceAllow, true},
		{DeviceBlock, false},
		{DeviceReadOnly, false},
		{DeviceEncryptedOnly, false},
	} {
		r := DeviceRule{Match: anyRemovable, Action: c.action, ExpiresAt: &expires}
		err := r.Validate()
		if c.ok && err != nil {
			t.Errorf("%s with an expiry: %v, want accepted", c.action, err)
		}
		if !c.ok && (err == nil || !strings.Contains(err.Error(), "only an allow rule can expire")) {
			t.Errorf("%s with an expiry: %v, want refused", c.action, err)
		}
		if _, err := r.Compile("r"); (err == nil) != c.ok {
			t.Errorf("%s with an expiry compiles: %v", c.action, err)
		}
		// Without the expiry every one of them is fine.
		r.ExpiresAt = nil
		if err := r.Validate(); err != nil {
			t.Errorf("%s without an expiry: %v", c.action, err)
		}
	}
}

// An allow scoped to one person or one computer exempts the stick only there;
// everyone else still meets the block below it.
func TestAnAllowScopedToAPersonOrDeviceExemptsOnlyThem(t *testing.T) {
	serial := DeviceMatch{Kind: DeviceMatchSerial, Serial: "S1"}
	for _, tc := range []struct {
		name  string
		scope DeviceRule
		hit   func(*Input)
		miss  func(*Input)
	}{
		{"person", DeviceRule{User: "ACME\\sanjay.b"},
			func(in *Input) { in.User = "acme\\Sanjay.B" }, func(in *Input) { in.User = "acme\\neha.s" }},
		{"device", DeviceRule{Device: "0193a8b2-0000-7000-8000-000000000001"},
			func(in *Input) { in.DeviceID = "0193a8b2-0000-7000-8000-000000000001" },
			func(in *Input) { in.DeviceID = "0193a8b2-0000-7000-8000-000000000002" }},
	} {
		allow := tc.scope
		allow.Match, allow.Action = serial, DeviceAllow
		b := dcBundle(t, nil,
			dcSpec{"allow", "", allow},
			dcSpec{"blk", "", DeviceRule{Match: anyRemovable, Action: DeviceBlock}})
		in := stick("S1", "0781", "5583", "file_copy", nil)
		tc.hit(&in)
		if d := Evaluate(b, in); d.Verdict == Block {
			t.Errorf("%s: the scoped allow did not exempt the stick: %+v", tc.name, d)
		}
		in = stick("S1", "0781", "5583", "file_copy", nil)
		tc.miss(&in)
		if d := Evaluate(b, in); d.Verdict != Block {
			t.Errorf("%s: outside the scope the block should apply, got %+v", tc.name, d)
		}
	}
}

func TestADeviceRuleTakesOneScopeOnly(t *testing.T) {
	r := DeviceRule{Match: anyRemovable, Action: DeviceAllow, User: "a", Device: "0193a8b2-0000-7000-8000-000000000001"}
	if err := r.Validate(); err == nil {
		t.Fatal("a rule scoped to a person and a device was accepted")
	}
	r = DeviceRule{Match: anyRemovable, Action: DeviceAllow, Device: "laptop-7"}
	if err := r.Validate(); err == nil {
		t.Fatal("a device scope that is not a device id was accepted")
	}
	r = DeviceRule{Match: anyRemovable, Action: DeviceAllow, User: " a"}
	if err := r.Validate(); err == nil {
		t.Fatal("a person with leading spaces was accepted")
	}
}
