package fingerprint_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/fingerprint"
)

func passageDoc(n int) (doc string, first, last string) {
	var b strings.Builder
	var head, tail strings.Builder
	for p := 0; p < n; p++ {
		for w := 0; w < fingerprint.PassageWords; w++ {
			word := fmt.Sprintf("p%dw%d ", p, w)
			b.WriteString(word)
			if p == 0 {
				head.WriteString(word)
			}
			if p == n-1 {
				tail.WriteString(word)
			}
		}
	}
	return b.String(), head.String(), tail.String()
}

func TestTwoPassagesMatchWhenMostOfTheDocumentDoesNot(t *testing.T) {
	doc, first, last := passageDoc(fingerprint.MaxPassages + 40)
	b, err := fingerprint.NewBuilder("board-pack", 1000, newSalt(t))
	if err != nil {
		t.Fatal(err)
	}
	b.AddText(doc)
	ix := b.Build()
	if len(ix.Passages) != fingerprint.MaxPassages*32 {
		t.Fatalf("passages = %d bytes, want %d hashes", len(ix.Passages), fingerprint.MaxPassages)
	}
	for _, word := range []string{"p0w0", "p2000w3"} {
		if bytes.Contains(ix.Passages, []byte(word)) {
			t.Fatalf("passage index contains %q", word)
		}
	}

	// The opening and the close are both kept by the sample. Together they
	// are two passages, far under half of the document.
	excerpt := first + "unrelated weekly status that shares nothing. " + last
	res := ix.Scan(excerpt, fingerprint.Options{MinSimilarity: 0.99, MaxBytes: -1})
	if res.Similarity >= 0.5 {
		t.Fatalf("similarity = %v, the excerpt is not most of the document", res.Similarity)
	}
	if !res.IsMatch {
		t.Fatal("two verbatim passages were not a match")
	}

	one := ix.Scan(first+"unrelated weekly status.", fingerprint.Options{MinSimilarity: 0.99, MaxBytes: -1})
	if one.IsMatch {
		t.Fatal("a single passage matched")
	}
}

func TestAPassagePastTheByteCapIsNotAMatch(t *testing.T) {
	doc, first, last := passageDoc(4)
	b, err := fingerprint.NewBuilder("short-pack", 100, newSalt(t))
	if err != nil {
		t.Fatal(err)
	}
	b.AddText(doc)
	ix := b.Build()
	excerpt := first + last
	full := ix.Scan(excerpt, fingerprint.Options{MinSimilarity: 0.99, MaxBytes: -1})
	if !full.IsMatch {
		t.Fatal("expected the two passages to match when the scan is not cut")
	}
	cut := ix.Scan(excerpt, fingerprint.Options{MinSimilarity: 0.99, MaxBytes: len(first) / 2})
	if cut.IsMatch {
		t.Fatal("a passage past the byte cap still matched")
	}
}
