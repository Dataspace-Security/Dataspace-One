package api

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
)

func aiPromptMatch() policy.Condition {
	return policy.Condition{All: []policy.Condition{
		{Channel: []policy.Channel{policy.AIPrompt}},
		{Data: &policy.DataCondition{Detector: "aadhaar"}},
	}}
}

func TestInsteadAndApprovedToolAreAccepted(t *testing.T) {
	r := policyDocument(aiPromptMatch(), policy.Block)
	r.Document.Action.Instead = "Use the approved assistant"
	r.Document.Action.ApprovedAITool = "https://ai.bank.example/chat"
	if err := r.validate(); err != nil {
		t.Fatalf("validate() = %v", err)
	}
}

func TestInsteadIsOneShortLine(t *testing.T) {
	r := policyDocument(aiPromptMatch(), policy.Block)
	r.Document.Action.Instead = strings.Repeat("x", 301)
	if err := r.validate(); err == nil || !strings.Contains(err.Error(), "action.instead") {
		t.Errorf("a 301-character line: validate() = %v", err)
	}
	r.Document.Action.Instead = "first line\nsecond line"
	if err := r.validate(); err == nil || !strings.Contains(err.Error(), "action.instead") {
		t.Errorf("two lines: validate() = %v", err)
	}
}

func TestApprovedToolMustBeHTTPS(t *testing.T) {
	for _, bad := range []string{
		"http://ai.bank.example", "javascript:alert(1)", "ai.bank.example",
		"https://user:pass@ai.bank.example", "https:///nohost",
	} {
		r := policyDocument(aiPromptMatch(), policy.Block)
		r.Document.Action.ApprovedAITool = bad
		if err := r.validate(); err == nil || !strings.Contains(err.Error(), "approved_ai_tool") {
			t.Errorf("%q: validate() = %v", bad, err)
		}
	}
}

func TestApprovedToolNeedsARuleThatCanReachAnAIPrompt(t *testing.T) {
	r := policyDocument(policy.Condition{All: []policy.Condition{
		{Channel: []policy.Channel{policy.USB}},
		{Data: &policy.DataCondition{Detector: "aadhaar"}},
	}}, policy.Block)
	r.Document.Action.ApprovedAITool = "https://ai.bank.example"
	if err := r.validate(); err == nil || !strings.Contains(err.Error(), "ai_prompt") {
		t.Errorf("a USB rule with an approved AI tool: validate() = %v", err)
	}
}

func TestDestinationAccountVocabulary(t *testing.T) {
	for _, ok := range []string{policy.AccountPersonal, policy.AccountCorporate} {
		r := policyDocument(policy.Condition{Destination: &policy.DestinationSel{Account: ok}}, policy.Block)
		if err := r.validate(); err != nil {
			t.Errorf("account %q: validate() = %v", ok, err)
		}
	}
	r := policyDocument(policy.Condition{Destination: &policy.DestinationSel{Account: "work"}}, policy.Block)
	if err := r.validate(); err == nil || !strings.Contains(err.Error(), "destination.account") {
		t.Errorf("account \"work\": validate() = %v", err)
	}
	// Account alone is a whole selector: not refused as an empty destination.
	r = policyDocument(policy.Condition{All: []policy.Condition{
		{Channel: []policy.Channel{policy.BrowserUpload}},
		{Destination: &policy.DestinationSel{Domains: []string{"drive.google.com"}, Account: policy.AccountPersonal}},
	}}, policy.Block)
	if err := r.validate(); err != nil {
		t.Errorf("domains with account: validate() = %v", err)
	}
}

func TestSourceDomainsAreDomains(t *testing.T) {
	ok := policyDocument(policy.Condition{Data: &policy.DataCondition{
		SourceDomains: []string{"crm.example", "*.sharepoint.com"}}}, policy.Block)
	if err := ok.validate(); err != nil {
		t.Errorf("valid source domains: validate() = %v", err)
	}
	bad := policyDocument(policy.Condition{Data: &policy.DataCondition{
		SourceDomains: []string{"https://crm.example/path"}}}, policy.Block)
	if err := bad.validate(); err == nil || !strings.Contains(err.Error(), "data.source_domains") {
		t.Errorf("a URL as a source domain: validate() = %v", err)
	}
}

func TestNormaliseCorporateDomains(t *testing.T) {
	got, err := normaliseCorporateDomains([]string{" Bank.Example ", "*.bank-group.example", "bank.example", ""})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "*.bank-group.example,bank.example" {
		t.Errorf("normaliseCorporateDomains = %v", got)
	}
	for _, bad := range []string{"gmail.com", "not a domain", "bank", "https://bank.example"} {
		if _, err := normaliseCorporateDomains([]string{bad}); err == nil {
			t.Errorf("%q was accepted as a corporate domain", bad)
		} else if strings.Contains(err.Error(), "corporate_domains") {
			// The message reaches people on Welcome and in Settings; no field names.
			t.Errorf("%q: the error names an internal field: %v", bad, err)
		}
	}
}
