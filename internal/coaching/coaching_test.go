package coaching

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCatalogueIsCompleteInBothLanguages(t *testing.T) {
	want := []string{TopicIdentity, TopicPayment, TopicHealth, TopicSecrets, TopicCustomer,
		TopicAIAssistant, TopicPersonal, TopicUSB}
	got := Catalogue()
	if len(got) != len(want) {
		t.Fatalf("catalogue has %d notes, want %d", len(got), len(want))
	}
	for i, n := range got {
		if n.Topic != want[i] {
			t.Errorf("note %d is %q, want %q", i, n.Topic, want[i])
		}
		for lang, text := range map[string]Text{"en": n.EN, "hi": n.HI} {
			if text.Title == "" || text.Body == "" {
				t.Errorf("%s/%s is missing a title or text", n.Topic, lang)
			}
			if c := utf8.RuneCountInString(text.Body); c > MaxTextChars {
				t.Errorf("%s/%s is %d characters; a note is two or three sentences", n.Topic, lang, c)
			}
			// Two or three sentences: count the full stops of either script.
			stops := strings.Count(text.Body, ". ") + strings.Count(text.Body, "। ") + 1
			if stops < 2 || stops > 4 {
				t.Errorf("%s/%s has %d sentences", n.Topic, lang, stops)
			}
		}
		if !strings.ContainsAny(n.HI.Body, "अआइईउएओकखगघचछजझटठडढणतथदधनपफबभमयरलवशसह") {
			t.Errorf("%s: the Hindi note is not in Devanagari", n.Topic)
		}
	}
}

func TestTopicsChoosesOneDataAndOneSituation(t *testing.T) {
	cases := []struct {
		name      string
		detectors []string
		ownData   bool
		s         Situation
		want      []string
	}{
		{"aadhaar into an assistant", []string{"aadhaar", "pan"}, false,
			Situation{Channel: "ai_prompt"}, []string{TopicIdentity, TopicAIAssistant}},
		{"card to a personal drive", []string{"payment_card"}, false,
			Situation{Channel: "browser_upload", PersonalAccount: true}, []string{TopicPayment, TopicPersonal}},
		{"secret to usb", []string{"aws_access_key"}, false,
			Situation{Channel: "usb"}, []string{TopicSecrets, TopicUSB}},
		{"own records, no detector", nil, true, Situation{Channel: "browser_upload"}, []string{TopicCustomer}},
		{"an unknown custom detector chooses nothing", []string{"custom_project_x"}, false,
			Situation{Channel: "browser_upload"}, nil},
		{"the first known detector wins", []string{"custom_x", "abha_number", "aadhaar"}, false,
			Situation{}, []string{TopicHealth}},
	}
	for _, c := range cases {
		got := Topics(c.detectors, c.ownData, c.s)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestResolveOverridePrecedence(t *testing.T) {
	overrides := map[string]Override{
		TopicIdentity: {HI: "  हमारी नीति:   आधार केवल CRM में।  "},
		TopicUSB:      {EN: "Ask the service desk for an encrypted drive."},
	}
	notes := Resolve([]string{TopicIdentity, TopicUSB, "no-such-topic"}, false, overrides)
	if len(notes) != 2 {
		t.Fatalf("got %d notes, want 2 (unknown topics are skipped)", len(notes))
	}
	def, _ := lookup(TopicIdentity)
	if notes[0].EN.Body != def.EN.Body {
		t.Error("a language the tenant did not override must keep the default")
	}
	if notes[0].HI.Body != "हमारी नीति: आधार केवल CRM में।" {
		t.Errorf("the tenant's Hindi must win, whitespace collapsed: %q", notes[0].HI.Body)
	}
	if notes[0].HI.Title != def.HI.Title {
		t.Error("an override replaces the text, not the title")
	}
	if notes[1].EN.Body != "Ask the service desk for an encrypted drive." {
		t.Errorf("the tenant's English must win: %q", notes[1].EN.Body)
	}

	if Resolve([]string{TopicIdentity}, true, overrides) != nil {
		t.Error("coaching switched off must choose no note")
	}

	long := map[string]Override{TopicIdentity: {EN: strings.Repeat("x", MaxTextChars+1)}}
	if got := Resolve([]string{TopicIdentity}, false, long); got[0].EN.Body != def.EN.Body {
		t.Error("an over-long override must fall back to the default")
	}
}
