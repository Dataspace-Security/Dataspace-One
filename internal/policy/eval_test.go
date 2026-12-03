package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func aadhaarToUSB() Policy {
	return Policy{
		ID: "pol_usb_003", Version: 1, Name: "Block Aadhaar to removable media",
		Enabled: true, Severity: "high", Order: 100,
		Match: Condition{All: []Condition{
			{Channel: []Channel{USB}},
			{Data: &DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
		}},
		Action: Action{Verdict: Block, CreateIncident: true, NotifyUser: true},
	}
}

func usbInput() Input {
	return Input{
		At:          time.Date(2026, 9, 9, 15, 32, 0, 0, time.UTC),
		Channel:     USB,
		Label:       "RESTRICTED",
		Counts:      map[string]int{"aadhaar": 412},
		Confidence:  map[string]float64{"aadhaar": 0.95},
		User:        "samiran@bank.example",
		Groups:      []string{"retail-ops"},
		DeviceID:    "dev_01",
		Destination: Destination{Kind: "removable", USBVID: "0781"},
	}
}

func bundle(p ...Policy) *Bundle {
	return &Bundle{Version: 1, Policies: p, DefaultVerdict: Log, FailOpen: true}
}

func TestAPolicyMatchesATenantLabelByName(t *testing.T) {
	p := Policy{
		ID: "pol_board", Version: 1, Name: "Board pack",
		Enabled: true, Severity: "high",
		Match:  Condition{Data: &DataCondition{Label: "BOARD"}},
		Action: Action{Verdict: Block},
	}
	in := usbInput()
	in.Label = "board"
	if d := Evaluate(bundle(p), in); d.Verdict != Block || !d.Matched {
		t.Fatalf("a tenant label did not match by name: %+v", d)
	}
	in.Label = "RESTRICTED"
	if d := Evaluate(bundle(p), in); d.Matched {
		t.Fatal("a built-in label matched a tenant label condition")
	}
}

func TestBlocksOnMatch(t *testing.T) {
	d := Evaluate(bundle(aadhaarToUSB()), usbInput())

	if d.Verdict != Block {
		t.Fatalf("verdict = %q, want block", d.Verdict)
	}
	if !d.Matched || d.PolicyID != "pol_usb_003" || d.PolicyVersion != 1 {
		t.Errorf("decision does not identify the deciding policy: %+v", d)
	}
}

func TestFallsThroughToDefault(t *testing.T) {
	in := usbInput()
	in.Channel = Print // policy is USB-only

	if d := Evaluate(bundle(aadhaarToUSB()), in); d.Verdict != Log || d.Matched {
		t.Errorf("verdict = %q matched = %v, want log and no match", d.Verdict, d.Matched)
	}
}

func TestConfidenceFloorIsEnforced(t *testing.T) {
	in := usbInput()
	in.Confidence["aadhaar"] = 0.6 // below the policy's 0.8

	if d := Evaluate(bundle(aadhaarToUSB()), in); d.Verdict != Log {
		t.Errorf("verdict = %q, want log — a low-confidence match must not block", d.Verdict)
	}
}

func TestDisabledPolicyIsSkipped(t *testing.T) {
	p := aadhaarToUSB()
	p.Enabled = false

	if d := Evaluate(bundle(p), usbInput()); d.Verdict != Log {
		t.Errorf("verdict = %q, want log for a disabled policy", d.Verdict)
	}
}

// When several policies match, the most restrictive verdict decides. Order
// used to decide, and a lenient rule placed earlier silently overrode a
// strict one -- found end to end: a Block on patient health IDs never ran
// because an older Justify rule on "customer records to personal cloud"
// matched first. Order now only breaks ties.
func TestTheStrictestMatchingPolicyDecides(t *testing.T) {
	lenientFirst := Policy{
		ID: "pol_justify", Version: 1, Enabled: true, Order: 10, Severity: "medium",
		Match:  Condition{Channel: []Channel{USB}},
		Action: Action{Verdict: Justify, CreateIncident: false},
	}
	d := Evaluate(bundle(lenientFirst, aadhaarToUSB()), usbInput())
	if d.Verdict != Block || d.PolicyID != "pol_usb_003" {
		t.Errorf("verdict = %q from %q, want block from pol_usb_003: the stricter rule must not be shadowed",
			d.Verdict, d.PolicyID)
	}
}

// An allow rule cannot override a stricter one. A deliberate carve-out is
// an exception on the strict policy, which is scoped, ticketed and expires.
func TestAnAllowRuleDoesNotOverrideABlock(t *testing.T) {
	allowFirst := Policy{
		ID: "pol_allow", Version: 1, Enabled: true, Order: 10,
		Match:  Condition{Subject: &Subject{Groups: []string{"retail-ops"}}},
		Action: Action{Verdict: Allow},
	}
	if d := Evaluate(bundle(aadhaarToUSB(), allowFirst), usbInput()); d.Verdict != Block {
		t.Errorf("verdict = %q from %q, want block", d.Verdict, d.PolicyID)
	}
}

// Between equally strict policies, order still decides which is credited.
func TestOrderBreaksATie(t *testing.T) {
	early := aadhaarToUSB()
	early.ID, early.Order = "pol_early", 5
	late := aadhaarToUSB()
	late.ID, late.Order = "pol_late", 50
	if d := Evaluate(bundle(late, early), usbInput()); d.PolicyID != "pol_early" {
		t.Errorf("credited %q, want pol_early (lower order wins a tie)", d.PolicyID)
	}
}

// An incident is opened if any matching rule asks for one, at the highest
// severity among the matches, even when a different rule decides the verdict.
func TestAnyMatchingRuleCanOpenTheIncident(t *testing.T) {
	strictQuiet := aadhaarToUSB()
	strictQuiet.Action.CreateIncident = false
	strictQuiet.Severity = "medium"
	lenientLoud := Policy{
		ID: "pol_warn", Version: 1, Enabled: true, Order: 200, Severity: "critical",
		Match:  Condition{Channel: []Channel{USB}},
		Action: Action{Verdict: Warn, CreateIncident: true},
	}
	d := Evaluate(bundle(strictQuiet, lenientLoud), usbInput())
	if d.Verdict != Block || !d.Incident || d.Severity != "critical" {
		t.Errorf("verdict %q incident %v severity %q, want block, an incident, critical", d.Verdict, d.Incident, d.Severity)
	}
}

// An exception takes its own policy out of the running and nothing else:
// another matching rule still applies.
func TestAnExceptionDoesNotWaiveOtherPolicies(t *testing.T) {
	strict := aadhaarToUSB()
	expiry := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	strict.Exceptions = []Exception{{
		Subject: Subject{Users: []string{"samiran@bank.example"}},
		Expires: &expiry, Ticket: "GRC-4471",
	}}
	warnAll := Policy{
		ID: "pol_warn", Version: 1, Enabled: true, Order: 200,
		Match:  Condition{Channel: []Channel{USB}},
		Action: Action{Verdict: Warn},
	}
	if d := Evaluate(bundle(strict, warnAll), usbInput()); d.Verdict != Warn || d.PolicyID != "pol_warn" {
		t.Errorf("verdict = %q from %q, want warn from pol_warn", d.Verdict, d.PolicyID)
	}
}

func TestExceptionSuppressesAndIsRecorded(t *testing.T) {
	p := aadhaarToUSB()
	expiry := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	p.Exceptions = []Exception{{
		Subject: Subject{Users: []string{"samiran@bank.example"}},
		Expires: &expiry, Ticket: "GRC-4471",
	}}

	d := Evaluate(bundle(p), usbInput())
	if d.Verdict != Log {
		t.Errorf("verdict = %q, want log — the exception should suppress the block", d.Verdict)
	}
	if d.ExceptionTicket != "GRC-4471" {
		t.Errorf("ExceptionTicket = %q, want GRC-4471 — suppressions must be auditable", d.ExceptionTicket)
	}
}

func TestExpiredExceptionDoesNotSuppress(t *testing.T) {
	p := aadhaarToUSB()
	expiry := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // before the input time
	p.Exceptions = []Exception{{
		Subject: Subject{Users: []string{"samiran@bank.example"}},
		Expires: &expiry, Ticket: "GRC-0001",
	}}

	if d := Evaluate(bundle(p), usbInput()); d.Verdict != Block {
		t.Errorf("verdict = %q, want block — the exception has expired", d.Verdict)
	}
}

func TestNotCondition(t *testing.T) {
	p := aadhaarToUSB()
	p.Match.All = append(p.Match.All, Condition{
		Not: &Condition{Subject: &Subject{Groups: []string{"kyc-operations"}}},
	})

	if d := Evaluate(bundle(p), usbInput()); d.Verdict != Block {
		t.Errorf("verdict = %q, want block for a user outside kyc-operations", d.Verdict)
	}

	in := usbInput()
	in.Groups = []string{"kyc-operations"}
	if d := Evaluate(bundle(p), in); d.Verdict != Block && d.Verdict != Log {
		t.Fatalf("unexpected verdict %q", d.Verdict)
	} else if d.Verdict == Block {
		t.Errorf("verdict = block, want log — kyc-operations is excluded by the NOT")
	}
}

func TestEmptyConditionMatchesNothing(t *testing.T) {
	p := Policy{ID: "pol_empty", Version: 1, Enabled: true, Action: Action{Verdict: Block}}

	if d := Evaluate(bundle(p), usbInput()); d.Verdict != Log {
		t.Errorf("verdict = %q, want log — an empty condition must never match everything", d.Verdict)
	}
}

func TestDomainMatch(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"*.example.com", "upload.example.com", true},
		{"*.example.com", "example.com", true},
		{"*.example.com", "notexample.com", false},
		{"*.example.com", "example.com.evil.net", false},
		{"example.com", "example.com", true},
		{"example.com", "sub.example.com", false},
	}
	for _, c := range cases {
		if got := domainMatch(c.pattern, c.host); got != c.want {
			t.Errorf("domainMatch(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

// --- Code signature -------------------------------------------------------
//
// The most dangerous shape of this whole class of bug. Input.Signed was a plain
// bool and nothing ever set it, so every observation arrived asserting "this
// process is unsigned" -- and `application.signed: false` is exactly how an
// administrator writes "block unsigned applications". The rule matched Excel.

// A signature nobody checked is not a signature that failed.
func TestAnUncheckedSignatureDoesNotSatisfyAnUnsignedRule(t *testing.T) {
	blockUnsigned := Policy{
		ID: "pol_unsigned", Version: 1, Name: "Block unsigned applications",
		Enabled: true, Order: 100,
		Match:  Condition{Application: &ApplicationSel{Signed: ptr(false)}},
		Action: Action{Verdict: Block},
	}

	in := usbInput()
	in.Process = "excel.exe"
	in.Signed = nil // nothing on this endpoint can tell

	if d := Evaluate(bundle(blockUnsigned), in); d.Verdict == Block {
		t.Fatal("a rule naming unsigned applications blocked a process whose signature " +
			"was never checked; in enforce mode on a real fleet that rule blocks every " +
			"application there is, starting with the ones people work in")
	}
}

// And the other direction, which was merely dead rather than dangerous.
func TestAnUncheckedSignatureDoesNotSatisfyASignedRule(t *testing.T) {
	in := usbInput()
	in.Signed = nil

	if (ApplicationSel{Signed: ptr(true)}).matches(in) {
		t.Fatal("an unchecked signature satisfied a rule requiring a signed process")
	}
}

// When something does check, both answers work. This is what keeps the fix from
// being "the selector never matches", which would be a different silent failure.
func TestACheckedSignatureMatchesTheRuleThatNamesIt(t *testing.T) {
	in := usbInput()
	in.Process = "tool.exe"

	for _, tc := range []struct {
		name   string
		actual bool
		rule   bool
		want   bool
	}{
		{"unsigned process, unsigned rule", false, false, true},
		{"signed process, signed rule", true, true, true},
		{"signed process, unsigned rule", true, false, false},
		{"unsigned process, signed rule", false, true, false},
	} {
		in.Signed = ptr(tc.actual)
		if got := (ApplicationSel{Signed: ptr(tc.rule)}).matches(in); got != tc.want {
			t.Errorf("%s: matched = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A rule that names executables and says nothing about signatures is unaffected
// by any of this. application.processes is fed and has always worked.
func TestNamingAProcessStillWorksWithoutASignature(t *testing.T) {
	in := usbInput()
	in.Process = "chrome.exe"
	in.Signed = nil

	if !(ApplicationSel{Processes: []string{"chrome.exe"}}).matches(in) {
		t.Fatal("naming an executable stopped working")
	}
}

// --- Operating system -----------------------------------------------------

// "Apply this rule only on Windows" is the ordinary way to scope a rule in a
// mixed fleet, and Input.OS was filled by nothing, so it matched no endpoint.
// TestOperationSelectorDistinguishesReadFromWrite is the "granular
// device-control mode" docs/features/02-data-channels.md names as missing: a
// USB drive read from but not written to. Two policies on the same channel,
// distinguished only by operation, must produce different verdicts for the
// same device and the same content.
func TestOperationSelectorDistinguishesReadFromWrite(t *testing.T) {
	readOnlyUSB := []Policy{
		{
			ID: "pol_usb_write", Version: 1, Name: "Block USB writes", Enabled: true, Order: 100,
			Match:  Condition{All: []Condition{{Channel: []Channel{USB}}, {Operation: []string{"file_copy", "create", "modify"}}}},
			Action: Action{Verdict: Block},
		},
		{
			ID: "pol_usb_read", Version: 1, Name: "Allow USB reads", Enabled: true, Order: 200,
			Match:  Condition{All: []Condition{{Channel: []Channel{USB}}, {Operation: []string{"read"}}}},
			Action: Action{Verdict: Allow},
		},
	}
	b := bundle(readOnlyUSB...)

	write := usbInput()
	write.Operation = "file_copy"
	if d := Evaluate(b, write); d.Verdict != Block {
		t.Errorf("write verdict = %s, want block", d.Verdict)
	}

	read := usbInput()
	read.Operation = "read"
	if d := Evaluate(b, read); d.Verdict != Allow {
		t.Errorf("read verdict = %s, want allow -- a read-only device policy must let reads through", d.Verdict)
	}
}

func TestOperationSelectorIsCaseInsensitive(t *testing.T) {
	p := Policy{
		ID: "pol_op_case", Version: 1, Name: "Block reads", Enabled: true, Order: 100,
		Match:  Condition{Operation: []string{"READ"}},
		Action: Action{Verdict: Block},
	}
	in := usbInput()
	in.Operation = "read"
	if d := Evaluate(bundle(p), in); d.Verdict != Block {
		t.Errorf("verdict = %s, want block: operation matching should be case-insensitive, matching every other string selector in this evaluator", d.Verdict)
	}
}

func TestOperationSelectorDoesNotMatchAnUnlistedOperation(t *testing.T) {
	p := Policy{
		ID: "pol_op_narrow", Version: 1, Name: "Block deletes", Enabled: true, Order: 100,
		Match:  Condition{Operation: []string{"delete"}},
		Action: Action{Verdict: Block},
	}
	in := usbInput()
	in.Operation = "read"
	if d := Evaluate(bundle(p), in); d.Verdict == Block {
		t.Error("a rule scoped to delete fired on a read")
	}
}

func TestAPolicyScopedToAnOperatingSystemMatches(t *testing.T) {
	windowsOnly := Policy{
		ID: "pol_win", Version: 1, Name: "Windows endpoints only",
		Enabled: true, Order: 100,
		Match:  Condition{Device: &DeviceSel{OS: []string{"windows"}}},
		Action: Action{Verdict: Block},
	}

	in := usbInput()
	in.OS = "windows"
	if d := Evaluate(bundle(windowsOnly), in); d.Verdict != Block {
		t.Fatalf("verdict %s, want block: a rule scoped to an operating system did not "+
			"fire on that operating system", d.Verdict)
	}

	other := usbInput()
	other.OS = "darwin"
	if d := Evaluate(bundle(windowsOnly), other); d.Verdict == Block {
		t.Fatal("a rule scoped to Windows fired on a Mac")
	}
}

// fingerprint-condition tests: docs/features/01-detection-classification.md's
// own gap -- "no policy condition selects a fingerprint by name" -- so a
// tenant can now write "block only if this specific memo leaves via
// ai_prompt" instead of only ever getting the unconditional Restricted raise
// matchFingerprints already applies regardless of any policy.

func blockMergerMemoOverAIPrompt() Policy {
	return Policy{
		ID: "pol_memo_001", Version: 1, Name: "Block the merger memo over ai_prompt",
		Enabled: true, Severity: "high", Order: 100,
		Match: Condition{All: []Condition{
			{Channel: []Channel{AIPrompt}},
			{Data: &DataCondition{Fingerprint: "merger-memo", MinSimilarity: 0.5}},
		}},
		Action: Action{Verdict: Block, CreateIncident: true},
	}
}

func TestAFingerprintConditionSelectsByName(t *testing.T) {
	in := usbInput()
	in.Channel = AIPrompt
	in.Fingerprints = map[string]FingerprintHit{
		"merger-memo": {Matched: 40, Total: 40, Similarity: 1.0},
	}

	d := Evaluate(bundle(blockMergerMemoOverAIPrompt()), in)
	if d.Verdict != Block {
		t.Fatalf("verdict = %q, want block: a policy naming a fingerprint did not fire on a hit", d.Verdict)
	}
}

// A fingerprint condition must be specific to its own name -- a hit on a
// differently-named fingerprint is not this reference document, and the map
// being merely non-empty must not be read as "something matched".
func TestAFingerprintConditionDoesNotFireOnADifferentFingerprint(t *testing.T) {
	in := usbInput()
	in.Channel = AIPrompt
	in.Fingerprints = map[string]FingerprintHit{
		"unrelated-doc": {Matched: 40, Total: 40, Similarity: 1.0},
	}

	if d := Evaluate(bundle(blockMergerMemoOverAIPrompt()), in); d.Verdict == Block {
		t.Error("a policy naming one fingerprint fired on a hit for a different one")
	}
}

func TestAFingerprintConditionDoesNotFireWithNoHitAtAll(t *testing.T) {
	in := usbInput()
	in.Channel = AIPrompt
	// Fingerprints left nil: the common case, nothing matched.

	if d := Evaluate(bundle(blockMergerMemoOverAIPrompt()), in); d.Verdict == Block {
		t.Error("a policy naming a fingerprint fired with no scan hit at all")
	}
}

// MinSimilarity is a floor, the same role MinConfidence plays for a
// detector and MinRecords plays for a dataset: a policy can ask for a
// closer match than the bare "it matched at all" the unconditional label
// raise already gives.
func TestFingerprintMinSimilarityIsEnforced(t *testing.T) {
	strict := Policy{
		ID: "pol_memo_002", Version: 1, Name: "Block only a near-exact match",
		Enabled: true, Order: 100,
		Match: Condition{All: []Condition{
			{Channel: []Channel{AIPrompt}},
			{Data: &DataCondition{Fingerprint: "merger-memo", MinSimilarity: 0.9}},
		}},
		Action: Action{Verdict: Block},
	}

	in := usbInput()
	in.Channel = AIPrompt
	in.Fingerprints = map[string]FingerprintHit{
		"merger-memo": {Matched: 20, Total: 40, Similarity: 0.5},
	}
	if d := Evaluate(bundle(strict), in); d.Verdict == Block {
		t.Error("a rule requiring 0.9 similarity fired on a 0.5 hit")
	}

	in.Fingerprints["merger-memo"] = FingerprintHit{Matched: 38, Total: 40, Similarity: 0.95}
	if d := Evaluate(bundle(strict), in); d.Verdict != Block {
		t.Error("a rule requiring 0.9 similarity did not fire on a 0.95 hit")
	}
}

// A MinSimilarity of zero defaults to internal/fingerprint's own
// DefaultMinSimilarity floor, the same "zero means the package default"
// contract MinRecords and MinCount already follow for their own fields.
func TestFingerprintConditionWithNoMinSimilarityUsesThePackageDefault(t *testing.T) {
	lenient := Policy{
		ID: "pol_memo_003", Version: 1, Name: "Block on any reportable match",
		Enabled: true, Order: 100,
		Match: Condition{All: []Condition{
			{Channel: []Channel{AIPrompt}},
			{Data: &DataCondition{Fingerprint: "merger-memo"}},
		}},
		Action: Action{Verdict: Block},
	}

	in := usbInput()
	in.Channel = AIPrompt
	// Below fingerprint.DefaultMinSimilarity (0.5).
	in.Fingerprints = map[string]FingerprintHit{"merger-memo": {Matched: 10, Total: 40, Similarity: 0.25}}
	if d := Evaluate(bundle(lenient), in); d.Verdict == Block {
		t.Error("an unset min_similarity accepted a hit below the package default floor")
	}

	in.Fingerprints["merger-memo"] = FingerprintHit{Matched: 30, Total: 40, Similarity: 0.75}
	if d := Evaluate(bundle(lenient), in); d.Verdict != Block {
		t.Error("an unset min_similarity refused a hit above the package default floor")
	}
}

// Encrypt is in the schema and no agent can encrypt yet. A rule that said
// "encrypt" used to let the data through in the clear -- the opposite of
// what its author asked for. Until encryption exists it stops the operation.
func TestEncryptFailsClosed(t *testing.T) {
	if !Encrypt.Blocks() {
		t.Error("Encrypt does not block: an encrypt rule would let the data through unencrypted")
	}
}

// A Justify rule's reasons reach the decision, and a bundle compiled before
// reasons existed marshals exactly as it did: the field is omitted when empty,
// which is what keeps every signature already in the fleet verifying.
func TestJustifyReasonsReachTheDecisionAndStayOptional(t *testing.T) {
	p := aadhaarToUSB()
	p.Action = Action{Verdict: Justify, Reasons: []string{"Business need", "False positive"}}
	d := Evaluate(bundle(p), usbInput())
	if d.Verdict != Justify || len(d.Reasons) != 2 || d.Reasons[1] != "False positive" {
		t.Fatalf("decision = %+v, want justify carrying both reasons in order", d)
	}

	raw, err := json.Marshal(Action{Verdict: Justify})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "reasons") {
		t.Fatalf("an action with no reasons marshals a reasons key: %s", raw)
	}
}

// --- destination.account and data.source_domains -------------------------

func personalDriveUpload() Policy {
	return Policy{
		ID: "pol_personal_drive", Version: 3, Name: "No customer data to personal Drive",
		Enabled: true, Order: 10,
		Match: Condition{All: []Condition{
			{Channel: []Channel{BrowserUpload}},
			{Data: &DataCondition{Detector: "aadhaar"}},
			{Destination: &DestinationSel{Domains: []string{"drive.google.com"}, Account: AccountPersonal}},
		}},
		Action: Action{Verdict: Block, Instead: "Use the approved file share",
			ApprovedAITool: "https://ai.bank.example"},
	}
}

func driveInput(account string) Input {
	return Input{
		Channel: BrowserUpload, Counts: map[string]int{"aadhaar": 1},
		Destination: Destination{Kind: "external", Domain: "drive.google.com", Account: account},
	}
}

func TestAccountQualifiesTheDomainItSitsBeside(t *testing.T) {
	b := bundle(personalDriveUpload())
	if d := Evaluate(b, driveInput(AccountPersonal)); d.Verdict != Block {
		t.Errorf("personal account on drive: verdict = %q, want block", d.Verdict)
	}
	if d := Evaluate(b, driveInput(AccountCorporate)); d.Verdict != Log {
		t.Errorf("corporate account on drive: verdict = %q, want the default", d.Verdict)
	}
	// Unknown is neither: a rule about personal accounts must not fire on a
	// page the browser could not read, and nor must one about corporate.
	if d := Evaluate(b, driveInput("")); d.Verdict != Log {
		t.Errorf("unknown account on drive: verdict = %q, want the default", d.Verdict)
	}
	// Account beside a domain is "and", not "or": a personal account on a
	// different site is not this rule's business.
	in := driveInput(AccountPersonal)
	in.Destination.Domain = "mail.google.com"
	if d := Evaluate(b, in); d.Verdict != Log {
		t.Errorf("personal account on another site: verdict = %q, want the default", d.Verdict)
	}
}

func TestAccountAloneMatchesOnTheAccountKind(t *testing.T) {
	p := Policy{ID: "p", Enabled: true, Name: "corporate only",
		Match:  Condition{Destination: &DestinationSel{Account: AccountCorporate}},
		Action: Action{Verdict: Warn}}
	if d := Evaluate(bundle(p), driveInput(AccountCorporate)); d.Verdict != Warn {
		t.Errorf("verdict = %q, want warn", d.Verdict)
	}
	for _, other := range []string{AccountPersonal, ""} {
		if d := Evaluate(bundle(p), driveInput(other)); d.Verdict != Log {
			t.Errorf("account %q: verdict = %q, want the default", other, d.Verdict)
		}
	}
}

// A destination group inlines to its host list plus, beside it, its kind tag.
// The tag is a *narrowing* requirement, not an OR-widener: the "GenAI
// services" group must catch its named hosts, not every external site the
// administrator never named.
func TestAKindTagBesideAHostListNarrowsRatherThanWidens(t *testing.T) {
	sel := DestinationSel{Domains: []string{"chatgpt.com", "*.openai.com"}, Kinds: []string{"external"}}
	p := Policy{ID: "g", Name: "genai", Enabled: true,
		Match: Condition{Destination: &sel}, Action: Action{Verdict: Block}}

	// A named host of the tagged kind: matched.
	in := Input{Channel: BrowserUpload, Destination: Destination{Kind: "external", Domain: "chatgpt.com"}}
	if d := Evaluate(bundle(p), in); d.Verdict != Block {
		t.Fatalf("a named GenAI host of the tagged kind: verdict = %q, want block", d.Verdict)
	}
	// An external site nobody named: the widening the review found.
	in.Destination.Domain = "mail.othercorp.example"
	if d := Evaluate(bundle(p), in); d.Verdict != Log {
		t.Errorf("an unnamed external site: verdict = %q, want the default -- the group is its hosts, not the internet", d.Verdict)
	}
	// A named host that does not carry the tag: the tag is required.
	in = Input{Channel: BrowserUpload, Destination: Destination{Kind: "internal", Domain: "chatgpt.com"}}
	if d := Evaluate(bundle(p), in); d.Verdict != Log {
		t.Errorf("a named host without the tagged kind: verdict = %q, want the default", d.Verdict)
	}
}

// A selector that names no host patterns is a kind-only rule and matches on
// the kind alone: "block removable media" names no host at all, and must
// keep working alongside the narrowing rule.
func TestAKindOnlySelectorStillMatchesOnTheKind(t *testing.T) {
	sel := DestinationSel{Kinds: []string{"removable"}}
	p := Policy{ID: "r", Name: "usb", Enabled: true,
		Match: Condition{Destination: &sel}, Action: Action{Verdict: Block}}
	in := Input{Channel: USB, Destination: Destination{Kind: "removable", USBVID: "0781"}}
	if d := Evaluate(bundle(p), in); d.Verdict != Block {
		t.Fatalf("kind-only selector on its kind: verdict = %q, want block", d.Verdict)
	}
	if d := Evaluate(bundle(p), Input{Channel: USB, Destination: Destination{Kind: "external", Domain: "x.example"}}); d.Verdict != Log {
		t.Errorf("kind-only selector on another kind: verdict = %q, want the default", d.Verdict)
	}
}

func TestDecisionCarriesWhatThePersonIsShown(t *testing.T) {
	d := Evaluate(bundle(personalDriveUpload()), driveInput(AccountPersonal))
	if d.PolicyName != "No customer data to personal Drive" {
		t.Errorf("PolicyName = %q", d.PolicyName)
	}
	if d.Instead != "Use the approved file share" || d.ApprovedAITool != "https://ai.bank.example" {
		t.Errorf("Instead/ApprovedAITool = %q / %q", d.Instead, d.ApprovedAITool)
	}
	if len(d.Detectors) != 1 || d.Detectors[0] != "aadhaar" {
		t.Errorf("Detectors = %v, want [aadhaar]", d.Detectors)
	}
}

func TestDetectorsIgnoresWhatARuleExcludes(t *testing.T) {
	c := Condition{All: []Condition{
		{Data: &DataCondition{Detector: "pan"}},
		{Any: []Condition{{Data: &DataCondition{Detector: "aadhaar"}}, {Data: &DataCondition{Detector: "pan"}}}},
		{Not: &Condition{Data: &DataCondition{Detector: "email"}}},
	}}
	got := c.Detectors()
	if len(got) != 2 || got[0] != "aadhaar" || got[1] != "pan" {
		t.Errorf("Detectors() = %v, want [aadhaar pan]", got)
	}
}

func TestClassifyAccount(t *testing.T) {
	corp := []string{"bank.example", "*.bank-group.example", "bankcorp.onmicrosoft.com"}
	cases := []struct {
		domain    string
		consumer  bool
		corporate []string
		want      string
	}{
		{"bank.example", false, corp, AccountCorporate},
		{"BANK.example", false, corp, AccountCorporate},
		{"eu.bank.example", false, corp, AccountCorporate}, // subdomain of a bare corporate domain
		{"in.bank-group.example", false, corp, AccountCorporate},
		{"bankcorp.onmicrosoft.com", false, corp, AccountCorporate},
		{"gmail.com", false, corp, AccountPersonal},
		{"partner.example", false, corp, AccountPersonal}, // not ours
		{"notbank.example", false, corp, AccountPersonal}, // a suffix, not a subdomain
		{"", false, corp, ""},
		{"not a domain", false, corp, ""},
		{"bank.example", true, corp, AccountPersonal}, // consumer site wins: outlook.live.com with a work address
		// With nothing configured, only what is personal by definition is known.
		{"gmail.com", false, nil, AccountPersonal},
		{"bank.example", false, nil, ""},
		{"", true, nil, AccountPersonal},
	}
	for _, tc := range cases {
		if got := ClassifyAccount(tc.domain, tc.consumer, tc.corporate); got != tc.want {
			t.Errorf("ClassifyAccount(%q, %v, %v) = %q, want %q", tc.domain, tc.consumer, tc.corporate, got, tc.want)
		}
	}
}

func TestSourceDomainsMatchesWhereAFileCameFrom(t *testing.T) {
	p := Policy{ID: "p", Enabled: true, Name: "downloads from the CRM",
		Match: Condition{All: []Condition{
			{Channel: []Channel{USB}},
			{Data: &DataCondition{SourceDomains: []string{"*.crm.example"}}},
		}},
		Action: Action{Verdict: Block}}
	in := Input{Channel: USB, SourceDomains: []string{"cdn.other.example", "eu.crm.example"}}
	if d := Evaluate(bundle(p), in); d.Verdict != Block {
		t.Errorf("file from the CRM: verdict = %q, want block", d.Verdict)
	}
	in.SourceDomains = []string{"cdn.other.example"}
	if d := Evaluate(bundle(p), in); d.Verdict != Log {
		t.Errorf("file from elsewhere: verdict = %q, want the default", d.Verdict)
	}
	// No recorded origin -- every file on Linux -- is not a match.
	in.SourceDomains = nil
	if d := Evaluate(bundle(p), in); d.Verdict != Log {
		t.Errorf("file with no origin: verdict = %q, want the default", d.Verdict)
	}
}

func TestSourceDomainsComposesWithADetector(t *testing.T) {
	p := Policy{ID: "p", Enabled: true,
		Match:  Condition{Data: &DataCondition{Detector: "aadhaar", SourceDomains: []string{"crm.example"}}},
		Action: Action{Verdict: Block}}
	in := Input{Channel: USB, Counts: map[string]int{"aadhaar": 2}, SourceDomains: []string{"crm.example"}}
	if d := Evaluate(bundle(p), in); d.Verdict != Block {
		t.Errorf("verdict = %q, want block", d.Verdict)
	}
	in.Counts = nil
	if d := Evaluate(bundle(p), in); d.Verdict != Log {
		t.Errorf("source without the data: verdict = %q, want the default", d.Verdict)
	}
}

func TestAccountAndSourceAreInTheCacheFingerprint(t *testing.T) {
	a, b := driveInput(AccountPersonal), driveInput(AccountCorporate)
	if a.CacheFingerprint() == b.CacheFingerprint() {
		t.Error("personal and corporate accounts share a cache key, so one would be served the other's verdict")
	}
	c, d := driveInput(""), driveInput("")
	d.SourceDomains = []string{"crm.example"}
	if c.CacheFingerprint() == d.CacheFingerprint() {
		t.Error("a file's origin is not in the cache key")
	}
}
