package policy

import (
	"fmt"
	"reflect"
	"testing"
)

func TestClassifyRecipients(t *testing.T) {
	corp := []string{"bank.example"}
	cases := []struct {
		name      string
		domains   []string
		sender    string
		corporate []string
		kind      string
		account   string
		first     string
	}{
		{"all inside", []string{"bank.example", "eu.bank.example"}, "", corp, "internal", AccountCorporate, "bank.example"},
		{"one outside", []string{"bank.example", "partner.example"}, "", corp, "external", AccountPersonal, "partner.example"},
		{"consumer outside", []string{"gmail.com"}, "", corp, "external", AccountPersonal, "gmail.com"},
		{"no recipients yet", nil, "", corp, "external", "", ""},
		{"sender stands in for corporate", []string{"bank.example"}, "bank.example", nil, "internal", AccountCorporate, "bank.example"},
		{"sender stands in, outside", []string{"other.example"}, "bank.example", nil, "external", AccountPersonal, "other.example"},
		{"consumer sender is not the organisation", []string{"gmail.com"}, "gmail.com", nil, "external", AccountPersonal, "gmail.com"},
		{"nothing known", []string{"other.example"}, "", nil, "external", "", "other.example"},
		{"addresses are cut to domains", []string{"Someone@Partner.Example"}, "", corp, "external", AccountPersonal, "partner.example"},
		{"junk dropped", []string{"not a domain", "<script>"}, "", corp, "external", "", ""},
		{"the cap does not call it internal", corporateCapAndGmail(corp), "", corp, "external", AccountPersonal, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ClassifyRecipients(c.domains, c.sender, c.corporate)
			if got.Kind != c.kind || got.Account != c.account || got.First != c.first {
				t.Errorf("got kind=%q account=%q first=%q, want %q %q %q",
					got.Kind, got.Account, got.First, c.kind, c.account, c.first)
			}
			for _, d := range got.Domains {
				if !plausibleDomain(d) {
					t.Errorf("kept %q, which is not a domain", d)
				}
			}
		})
	}
}

// corporateCapAndGmail is MaxRecipientDomains corporate subdomains followed by
// one outside domain: the shape that used to read as "internal" because the cap
// filled up before the classifier saw the outside one.
func corporateCapAndGmail(corp []string) []string {
	out := make([]string, 0, MaxRecipientDomains+1)
	for i := 0; i < MaxRecipientDomains; i++ {
		out = append(out, fmt.Sprintf("svc%02d.%s", i, corp[0]))
	}
	out = append(out, "gmail.com")
	return out
}

func TestNormaliseRecipientDomainsKeepsOnlyDomains(t *testing.T) {
	got := NormaliseRecipientDomains([]string{"a@x.example", "X.example", "y.example.", "nope", ""})
	if want := []string{"x.example", "y.example"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// No cap here: the cap is a classification decision (ClassifyRecipients),
	// and a boundary that truncated would hand the classifier a list it cannot
	// tell was cut.
	many := make([]string, 0, 200)
	for i := 0; i < 200; i++ {
		many = append(many, string(rune('a'+i%26))+string(rune('a'+i/26))+".example")
	}
	if n := len(NormaliseRecipientDomains(many)); n != 200 {
		t.Errorf("kept %d, want all %d", n, 200)
	}
}

// The truncation itself: fifty corporate subdomains + gmail.com must classify
// as containing an external recipient, not as internal.
func TestTruncatedRecipientsClassifyAsExternal(t *testing.T) {
	corp := []string{"bank.example"}
	r := ClassifyRecipients(corporateCapAndGmail(corp), "", corp)
	if !r.Truncated {
		t.Fatalf("truncation was not marked: %+v", r)
	}
	if r.Kind != "external" {
		t.Errorf("kind = %q, want external: a cap full of the tenant's own domains is not proof every recipient is inside", r.Kind)
	}
	// An outside domain past the cap cannot be named (First stays empty);
	// the account kind still says "not one of ours".
	if r.First != "" {
		t.Errorf("first = %q, want empty -- no kept recipient is outside", r.First)
	}
	if r.Account != AccountPersonal {
		t.Errorf("account = %q, want %q", r.Account, AccountPersonal)
	}
	// And the cap still applies at classification: more than the cap in,
	// at most the cap out.
	if len(r.Domains) > MaxRecipientDomains {
		t.Errorf("kept %d domains, want at most %d", len(r.Domains), MaxRecipientDomains)
	}
	// Exactly at the cap, with no outside recipient, is still internal.
	r = ClassifyRecipients(capFull(corp), "", corp)
	if r.Truncated || r.Kind != "internal" {
		t.Errorf("cap full of own domains: %+v, want internal, not truncated", r)
	}
}

func capFull(corp []string) []string {
	out := make([]string, 0, MaxRecipientDomains)
	for i := 0; i < MaxRecipientDomains; i++ {
		out = append(out, fmt.Sprintf("svc%02d.%s", i, corp[0]))
	}
	return out
}

// An "external recipient" rule is channel email plus destination kind
// external; a rule naming a partner's domain matches any recipient in it.
func TestEmailRulesMatchOnRecipients(t *testing.T) {
	b := &Bundle{Policies: []Policy{
		{ID: "ext", Enabled: true, Match: Condition{All: []Condition{
			{Channel: []Channel{Email}},
			{Destination: &DestinationSel{Kinds: []string{"external"}}},
		}}, Action: Action{Verdict: Block}},
		{ID: "partner", Enabled: true, Match: Condition{All: []Condition{
			{Channel: []Channel{Email}},
			{Destination: &DestinationSel{Domains: []string{"*.partner.example"}}},
		}}, Action: Action{Verdict: Warn}},
	}}
	r := ClassifyRecipients([]string{"bank.example", "mail.partner.example"}, "", []string{"bank.example"})
	in := Input{Channel: Email, Destination: Destination{Kind: r.Kind, Domain: r.First, Recipients: r.Domains, Account: r.Account}}
	if d := Evaluate(b, in); d.Verdict != Block || d.PolicyID != "ext" {
		t.Errorf("external recipient: got %s from %s", d.Verdict, d.PolicyID)
	}
	r = ClassifyRecipients([]string{"bank.example"}, "", []string{"bank.example"})
	in = Input{Channel: Email, Destination: Destination{Kind: r.Kind, Domain: r.First, Recipients: r.Domains}}
	if d := Evaluate(b, in); d.Matched {
		t.Errorf("internal mail matched %s", d.PolicyID)
	}
	// The partner rule matches the second recipient, not only the first.
	in = Input{Channel: Email, Destination: Destination{Kind: "internal", Domain: "bank.example",
		Recipients: []string{"bank.example", "x.partner.example"}}}
	if d := Evaluate(b, in); d.PolicyID != "partner" {
		t.Errorf("partner domain among recipients: got %q", d.PolicyID)
	}
}
