package coaching

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

// scripts is the Unicode block each regional language is written in; a note
// whose text is mostly outside it was pasted into the wrong language.
var scripts = map[string][2]rune{
	"mr": {0x0900, 0x097F}, "ta": {0x0B80, 0x0BFF}, "te": {0x0C00, 0x0C7F},
	"bn": {0x0980, 0x09FF}, "kn": {0x0C80, 0x0CFF}, "gu": {0x0A80, 0x0AFF},
}

func TestEveryNoteIsInEveryLanguageAndScript(t *testing.T) {
	for _, info := range Catalogue() {
		for _, lang := range Languages {
			txt := info.TextFor(lang)
			if txt.Title == "" || txt.Body == "" {
				t.Fatalf("%s/%s: empty", info.Topic, lang)
			}
			if n := utf8.RuneCountInString(txt.Body); n > MaxTextChars {
				t.Errorf("%s/%s: %d characters, over %d", info.Topic, lang, n, MaxTextChars)
			}
			r, ok := scripts[lang]
			if !ok {
				continue
			}
			if _, has := info.More[lang]; !has {
				t.Fatalf("%s: no %s text", info.Topic, lang)
			}
			var in, letters int
			for _, c := range txt.Title + txt.Body {
				if c > 0x7F {
					letters++
					if c >= r[0] && c <= r[1] {
						in++
					}
				}
			}
			if letters == 0 || in*10 < letters*9 {
				t.Errorf("%s/%s: only %d of %d letters are in the language's script", info.Topic, lang, in, letters)
			}
		}
		if _, ok := LanguageNames[Languages[len(Languages)-1]]; !ok {
			t.Fatal("a language has no name")
		}
	}
}

func TestTextForFallsBackByBaseThenEnglish(t *testing.T) {
	n, _ := lookup(TopicUSB)
	if n.TextFor("ta-IN").Title != n.More["ta"].Title {
		t.Error("ta-IN did not fall back to ta")
	}
	if n.TextFor("HI").Title != n.HI.Title {
		t.Error("case was not ignored")
	}
	if n.TextFor("fr-FR").Title != n.EN.Title || n.TextFor("").Title != n.EN.Title {
		t.Error("an unknown language did not fall back to English")
	}
}

// The wire form keeps en and hi where an older extension looks for them,
// and adds the rest under i18n.
func TestRegionalNotesTravelBesideEnglishAndHindi(t *testing.T) {
	notes := Resolve([]string{TopicIdentity}, false, map[string]Override{TopicIdentity: {EN: "Our own words."}})
	raw, err := json.Marshal(notes[0])
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	_ = json.Unmarshal(raw, &wire)
	if wire["en"] == nil || wire["hi"] == nil {
		t.Fatalf("wire = %s", raw)
	}
	more := wire["i18n"].(map[string]any)
	if len(more) != 6 {
		t.Fatalf("i18n has %d languages", len(more))
	}
	if notes[0].EN.Body != "Our own words." {
		t.Fatal("the override was lost")
	}
	// Editing a resolved note does not edit the catalogue.
	notes[0].More["mr"] = Text{Title: "x", Body: "x"}
	again, _ := lookup(TopicIdentity)
	if again.More["mr"].Title == "x" {
		t.Fatal("the catalogue was edited through a resolved note")
	}
}
