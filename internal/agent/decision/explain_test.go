package decision

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
)

type staticBundle struct{ b *policy.Bundle }

func (s staticBundle) Bundle() *policy.Bundle { return s.b }

func TestRedactTypedNumbersPerTypeAndRepeatsAValue(t *testing.T) {
	raw := "card 4111111111111111 paid card 5500005555555559, then 4111111111111111 again; aadhaar 234567890124"
	matches := []detection.Match{
		{Detector: "payment_card", Offset: 5, Length: 16, Redacted: "XXXX-XXXX-XXXX-1111"},
		{Detector: "payment_card", Offset: 32, Length: 16},
		{Detector: "payment_card", Offset: 55, Length: 16},
		{Detector: "aadhaar", Offset: 87, Length: 12},
	}
	got := redactTyped(raw, matches)
	want := "card [CARD-1] paid card [CARD-2], then [CARD-1] again; aadhaar [AADHAAR-1]"
	if got != want {
		t.Errorf("redactTyped() =\n  %q\nwant\n  %q", got, want)
	}
}

func TestRedactTypedNamesAnUnknownDetectorFromItsID(t *testing.T) {
	raw := "customer CUST-0042 is late"
	got := redactTyped(raw, []detection.Match{{Detector: "custom_customer_id", Offset: 9, Length: 9}})
	if got != "customer [CUSTOMER-ID-1] is late" {
		t.Errorf("redactTyped() = %q", got)
	}
}

func TestRedactTypedSkipsStaleSpansLikeRedactContent(t *testing.T) {
	raw := "short"
	got := redactTyped(raw, []detection.Match{{Detector: "pan", Offset: 3, Length: 50}, {Detector: "pan", Offset: 0, Length: 0}})
	if got != raw {
		t.Errorf("redactTyped() = %q, want the input unchanged", got)
	}
}

func TestPlaceholderTagsAreNeverEmpty(t *testing.T) {
	for _, id := range []string{"aadhaar", "payment_card", "custom_", "custom___", "", "x"} {
		tag := detection.PlaceholderTag(id)
		if tag == "" || strings.ContainsAny(tag, "[] ") {
			t.Errorf("PlaceholderTag(%q) = %q", id, tag)
		}
	}
}

func TestExplainNamesWhatThePolicyWasAbout(t *testing.T) {
	d := policy.Decision{Matched: true, PolicyID: "p1", PolicyName: "PII to AI",
		Detectors: []string{"aadhaar", "pan"}, Instead: "Use the approved assistant",
		ApprovedAITool: "https://ai.bank.example"}
	found := detection.Result{Counts: map[string]int{"aadhaar": 2, "email": 9}}
	got := explain(d, found, nil, nil)
	want := Explanation{PolicyID: "p1", PolicyName: "PII to AI", DataTypes: []string{"Aadhaar number"},
		Instead: "Use the approved assistant", ApprovedAITool: "https://ai.bank.example",
		detectors: []string{"aadhaar"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("explain() = %+v, want %+v", got, want)
	}
}

func TestExplainFallsBackToWhatWasFound(t *testing.T) {
	d := policy.Decision{Matched: true, PolicyName: "Restricted to USB"} // a label rule: no detector named
	found := detection.Result{Counts: map[string]int{"email": 1, "pan": 5, "in_mobile": 3, "ifsc": 2}}
	got := explain(d, found, map[string]policy.DatasetHit{"customers": {Records: 1}}, nil)
	want := []string{"PAN", "Indian mobile number", "IFSC code"}
	if !reflect.DeepEqual(got.DataTypes, want) {
		t.Errorf("DataTypes = %q, want %q (most found first, capped)", got.DataTypes, want)
	}
	if got := explain(policy.Decision{}, found, nil, nil); !reflect.DeepEqual(got, Explanation{}) {
		t.Errorf("no matched policy explained as %+v", got)
	}
}

func TestEnrichClassifiesTheAccountAgainstTheBundle(t *testing.T) {
	b := &policy.Bundle{CorporateDomains: []string{"bank.example"}}
	obs := collector.Observation{Channel: collector.ChannelBrowserUpload, Inline: []byte("x"),
		Destination: collector.Destination{Domain: "drive.google.com", AccountDomain: "bank.example"}}
	if got := enrich(b, obs).Destination.Account; got != policy.AccountCorporate {
		t.Errorf("corporate account classified as %q", got)
	}
	obs.Destination.AccountDomain = "gmail.com"
	if got := enrich(b, obs).Destination.Account; got != policy.AccountPersonal {
		t.Errorf("gmail account classified as %q", got)
	}
	obs.Destination.AccountDomain = ""
	if got := enrich(b, obs).Destination.Account; got != "" {
		t.Errorf("no account hint classified as %q", got)
	}
	if got := enrich(nil, collector.Observation{Destination: collector.Destination{AccountDomain: "bank.example"}}).Destination.Account; got != "" {
		t.Errorf("no bundle: corporate domain classified as %q", got)
	}
}

// TestASourceDomainsRuleFiresOnTheFilesOrigin runs the loop end to end with
// the platform's mark stood in for, since the real one is an NTFS stream or
// a macOS attribute this test cannot write portably.
func TestASourceDomainsRuleFiresOnTheFilesOrigin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.csv")
	if err := os.WriteFile(path, []byte("name,city\nA Sharma,Pune\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	marks := map[string][]string{path: {"dl.crm.example", "crm.example"}}
	saved := sourceDomainsOf
	sourceDomainsOf = func(p string) []string { return marks[p] }
	t.Cleanup(func() { sourceDomainsOf = saved })

	loop := New(staticBundle{&policy.Bundle{Version: 1, DefaultVerdict: policy.Log, Policies: []policy.Policy{{
		ID: "p", Version: 1, Name: "CRM exports stay off USB", Enabled: true,
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Data: &policy.DataCondition{SourceDomains: []string{"*.crm.example"}}},
		}},
		Action: policy.Action{Verdict: policy.Block},
	}}}}, Options{DeviceID: "dev-1", Now: func() time.Time { return time.Now().UTC() }})

	obs := collector.Observation{Channel: collector.ChannelUSB, Operation: collector.OpCreate,
		Object:      collector.Object{Path: path, Size: 26},
		Destination: collector.Destination{Kind: "removable"}}
	got, err := loop.Evaluate(obs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block {
		t.Errorf("file from the CRM: verdict = %q, want block", got.Verdict)
	}
	if got.Explain.PolicyName != "CRM exports stay off USB" {
		t.Errorf("Explain = %+v", got.Explain)
	}

	// Same bytes, no mark: the cache must not hand it the marked file's verdict.
	delete(marks, path)
	got, err = loop.Evaluate(obs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Log {
		t.Errorf("file with no origin: verdict = %q, want log", got.Verdict)
	}
}

// TestCoachingNotesFollowTheBundle runs the loop end to end: a card number
// typed into an AI assistant chooses the payment note and the AI note, the
// tenant's own wording wins where it has one, and a tenant that switched
// coaching off gets none.
func TestCoachingNotesFollowTheBundle(t *testing.T) {
	bundle := &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, Policies: []policy.Policy{{
		ID: "p", Version: 1, Name: "No cards to AI", Enabled: true,
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.AIPrompt}},
			{Data: &policy.DataCondition{Detector: "payment_card"}},
		}},
		Action: policy.Action{Verdict: policy.Block},
	}}}
	obs := collector.Observation{Channel: collector.ChannelAIPrompt, Operation: "prompt",
		Inline:      []byte("please check why card 4111 1111 1111 1111 was declined"),
		Destination: collector.Destination{Kind: "web", Domain: "chat.assistant.example"}}
	evaluate := func() Explanation {
		t.Helper()
		loop := New(staticBundle{bundle}, Options{DeviceID: "dev-1", Now: func() time.Time { return time.Now().UTC() }})
		got, err := loop.Evaluate(obs)
		if err != nil {
			t.Fatal(err)
		}
		if got.Verdict != policy.Block {
			t.Fatalf("verdict = %q, want block", got.Verdict)
		}
		return got.Explain
	}

	ex := evaluate()
	if len(ex.Coaching) != 2 || ex.Coaching[0].Topic != "payment-cards" || ex.Coaching[1].Topic != "ai-assistants" {
		t.Fatalf("Coaching = %+v", ex.Coaching)
	}

	bundle.Coaching = &policy.CoachingSettings{Overrides: map[string]coaching.Override{
		"payment-cards": {HI: "कार्ड नंबर केवल कोर बैंकिंग में।"},
	}}
	ex = evaluate()
	if ex.Coaching[0].HI.Body != "कार्ड नंबर केवल कोर बैंकिंग में।" {
		t.Errorf("the tenant's Hindi did not win: %q", ex.Coaching[0].HI.Body)
	}
	if ex.Coaching[0].EN.Body == "" {
		t.Error("the English the tenant left alone must keep the default")
	}

	bundle.Coaching.Off = true
	if ex = evaluate(); len(ex.Coaching) != 0 {
		t.Errorf("coaching switched off still chose %+v", ex.Coaching)
	}
}

func TestNoticeLinkFollowsTheBundle(t *testing.T) {
	bundle := &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, Policies: []policy.Policy{{
		ID: "p", Version: 1, Name: "No cards to AI", Enabled: true,
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.AIPrompt}},
			{Data: &policy.DataCondition{Detector: "payment_card"}},
		}},
		Action: policy.Action{Verdict: policy.Block},
	}}}
	card := collector.Observation{Channel: collector.ChannelAIPrompt, Operation: "prompt",
		Inline:      []byte("please check why card 4111 1111 1111 1111 was declined"),
		Destination: collector.Destination{Kind: "web", Domain: "chat.assistant.example"}}
	evaluate := func(obs collector.Observation) Explanation {
		t.Helper()
		loop := New(staticBundle{bundle}, Options{DeviceID: "dev-1", Now: func() time.Time { return time.Now().UTC() }})
		got, err := loop.Evaluate(obs)
		if err != nil {
			t.Fatal(err)
		}
		return got.Explain
	}

	if ex := evaluate(card); ex.NoticeURL != "" {
		t.Errorf("no notice published, yet NoticeURL = %q", ex.NoticeURL)
	}

	for raw, want := range map[string]string{
		"https://console.example/notice/acme": "https://console.example/notice/acme",
		"http://localhost:8080/notice/acme":   "http://localhost:8080/notice/acme",
		"http://console.example/notice/acme":  "",
		"javascript:alert(1)":                 "",
		"https://user:pw@console.example/x":   "",
		"data:text/html,hi":                   "",
	} {
		bundle.NoticeURL = raw
		if got := evaluate(card).NoticeURL; got != want {
			t.Errorf("bundle NoticeURL %q: explanation carries %q, want %q", raw, got, want)
		}
	}

	bundle.NoticeURL = "https://console.example/notice/acme"
	plain := card
	plain.Inline = []byte("nothing sensitive here")
	if ex := evaluate(plain); ex.NoticeURL != "" {
		t.Errorf("no deciding policy, yet NoticeURL = %q", ex.NoticeURL)
	}
}
