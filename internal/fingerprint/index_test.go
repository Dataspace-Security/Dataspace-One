package fingerprint_test

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/fingerprint"
)

func newSalt(t *testing.T) []byte {
	t.Helper()
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	return salt
}

// memo is a synthetic reference document, long enough to produce a real
// number of shingles.
const memo = `This confidential internal memorandum describes the proposed merger terms
between Acme Corporation and Globex Industries scheduled for the third
quarter of next year. The board of directors has approved a preliminary
valuation of four hundred million dollars subject to due diligence review by
outside counsel and the audit committee before any public announcement is
made to shareholders or regulatory authorities in either jurisdiction. Every
member of the negotiating team has signed a separate non disclosure
agreement covering this document and its contents until the transaction
either closes or is formally abandoned by either party to the discussions.`

func buildMemo(t *testing.T) fingerprint.Index {
	t.Helper()
	b, err := fingerprint.NewBuilder("merger-memo", 200, newSalt(t))
	if err != nil {
		t.Fatal(err)
	}
	b.AddText(memo)
	if b.Shingles() == 0 {
		t.Fatal("expected at least one shingle from the reference memo")
	}
	return b.Build()
}

// --- The privacy property --------------------------------------------------

// TestTheIndexDoesNotContainTheDocument mirrors internal/edm's own privacy
// test: the whole point of building on edm.Index is that the document's
// words never survive into the artefact, only salted hashes of its shingles.
func TestTheIndexDoesNotContainTheDocument(t *testing.T) {
	ix := buildMemo(t)

	for _, word := range []string{"merger", "Globex", "million", "counsel", "disclosure"} {
		if bytes.Contains(ix.Bits, []byte(word)) {
			t.Fatalf("the raw word %q is present in the index bits", word)
		}
		if bytes.Contains(ix.Bits, []byte(strings.ToLower(word))) {
			t.Fatalf("the raw word %q (lowercased) is present in the index bits", word)
		}
	}
}

// --- Matching properties ----------------------------------------------------

// TestExactTextMatchesCompletely: scanning the document an index was built
// from must find every one of its own shingles -- a real bit set by a real
// shingle always tests positive when probed with that same shingle, so
// nothing less than 1.0 is correct here.
func TestExactTextMatchesCompletely(t *testing.T) {
	ix := buildMemo(t)
	res := ix.Scan(memo, fingerprint.DefaultOptions())

	if res.Matched != res.Total {
		t.Fatalf("matched = %d, want %d (the full document)", res.Matched, res.Total)
	}
	if res.Similarity != 1.0 {
		t.Fatalf("similarity = %v, want 1.0", res.Similarity)
	}
	if !res.IsMatch {
		t.Fatal("IsMatch = false for the exact reference document")
	}
	if res.Name != "merger-memo" {
		t.Errorf("Name = %q, want %q", res.Name, "merger-memo")
	}
}

// TestReformattingDoesNotBreakTheMatch: the feature exists specifically for
// "a leaked document, recognised by its content rather than its shape" --
// whitespace, casing and line breaks are shape, not content.
func TestReformattingDoesNotBreakTheMatch(t *testing.T) {
	ix := buildMemo(t)

	reformatted := strings.ToUpper(strings.ReplaceAll(memo, "\n", "   \n\n\n  "))
	res := ix.Scan(reformatted, fingerprint.DefaultOptions())

	if res.Similarity != 1.0 {
		t.Fatalf("similarity after reformatting = %v, want 1.0", res.Similarity)
	}
	if !res.IsMatch {
		t.Fatal("IsMatch = false after only whitespace and case changed")
	}
}

// TestUnrelatedTextDoesNotMatch: the false-positive floor. A Bloom filter
// sized at internal/edm's default 0.1% rate over a few hundred shingles
// should see, at most, a couple of accidental single-shingle collisions --
// nowhere near DefaultMinSimilarity.
func TestUnrelatedTextDoesNotMatch(t *testing.T) {
	ix := buildMemo(t)

	unrelated := strings.Repeat(
		"The quick brown fox jumps over the lazy dog near the riverbank every "+
			"single morning before breakfast is served to the guests staying at "+
			"the inn down by the old stone bridge. ", 20)
	res := ix.Scan(unrelated, fingerprint.DefaultOptions())

	if res.IsMatch {
		t.Fatalf("IsMatch = true for unrelated text (similarity %v)", res.Similarity)
	}
	if res.Similarity > 0.1 {
		t.Fatalf("similarity = %v for unrelated text, want near 0", res.Similarity)
	}
}

// TestAnExcerptEmbeddedInUnrelatedTextStillMatches is the property the whole
// package exists for: containment, not symmetric similarity. A small piece
// of the reference document buried in a much longer, unrelated message must
// still be found, even though it is a small fraction of the scanned text.
func TestAnExcerptEmbeddedInUnrelatedTextStillMatches(t *testing.T) {
	ix := buildMemo(t)

	sentences := strings.Split(memo, ". ")
	if len(sentences) < 3 {
		t.Fatal("fixture memo needs at least three sentences")
	}
	// Two of the three sentences -- comfortably over DefaultMinSimilarity's
	// 0.5 on its own, while still leaving the third sentence's shingles
	// unmatched so the "not every shingle" assertion below stays meaningful.
	excerpt := sentences[1] + ". " + sentences[2]

	surrounding := "Hey team, quick reminder about tomorrow's all-hands meeting. " +
		"Also, please see the note below forwarded from legal: " + excerpt + ". " +
		"Let me know if you have any questions before then. Thanks, HR. " +
		strings.Repeat("Unrelated filler content about the cafeteria menu and the parking garage closure. ", 30)

	res := ix.Scan(surrounding, fingerprint.DefaultOptions())
	if !res.IsMatch {
		t.Fatalf("an embedded excerpt did not match: similarity %v (matched %d/%d)",
			res.Similarity, res.Matched, res.Total)
	}
	if res.Matched == res.Total {
		t.Error("matched every shingle from an excerpt that was only part of the document -- fixture no longer exercises a partial match")
	}
}

// TestEmptyIndexNeverMatches: a document too short to produce any shingle
// (Builder.Shingles() == 0) must not silently claim every scan matches.
func TestEmptyIndexNeverMatches(t *testing.T) {
	b, err := fingerprint.NewBuilder("too-short", 10, newSalt(t))
	if err != nil {
		t.Fatal(err)
	}
	b.AddText("only three words")
	if got := b.Shingles(); got != 0 {
		t.Fatalf("Shingles() = %d, want 0 for text shorter than fingerprint.Words", got)
	}

	ix := b.Build()
	res := ix.Scan(memo, fingerprint.DefaultOptions())
	if res.IsMatch {
		t.Fatal("an empty index reported a match")
	}
	if res.Total != 0 {
		t.Errorf("Total = %d, want 0", res.Total)
	}
}

// TestMinSimilarityIsRespected: a caller asking for a stricter threshold than
// an excerpt clears must get IsMatch=false, proving the option is read
// rather than a hardcoded default silently governing every scan.
func TestMinSimilarityIsRespected(t *testing.T) {
	ix := buildMemo(t)

	sentences := strings.Split(memo, ". ")
	excerpt := sentences[1]
	surrounding := "Forwarded note: " + excerpt + ". End of forward."

	loose := ix.Scan(surrounding, fingerprint.Options{MinSimilarity: 0.01})
	if !loose.IsMatch {
		t.Fatalf("a 1%% threshold rejected a real excerpt (similarity %v)", loose.Similarity)
	}

	strict := ix.Scan(surrounding, fingerprint.Options{MinSimilarity: 0.99})
	if strict.IsMatch {
		t.Fatalf("a 99%% threshold accepted a partial excerpt (similarity %v)", strict.Similarity)
	}
	// Both scans must agree on the underlying similarity -- only the
	// pass/fail line should move with the threshold.
	if loose.Similarity != strict.Similarity {
		t.Errorf("similarity changed with the threshold: %v vs %v", loose.Similarity, strict.Similarity)
	}
}

// TestMaxBytesTruncatesTheScan: a scan bounded to fewer bytes than the
// excerpt's position in the document must not find it -- proving MaxBytes is
// actually applied to the scanned text, not merely accepted and ignored.
func TestMaxBytesTruncatesTheScan(t *testing.T) {
	ix := buildMemo(t)

	sentences := strings.Split(memo, ". ")
	lastSentence := sentences[len(sentences)-1]
	padded := strings.Repeat("filler word here and more filler text too. ", 200) + lastSentence

	full := ix.Scan(padded, fingerprint.Options{MinSimilarity: 0.01, MaxBytes: -1})
	if full.Matched == 0 {
		t.Fatal("fixture did not produce any match with an unbounded scan")
	}

	truncated := ix.Scan(padded, fingerprint.Options{MinSimilarity: 0.01, MaxBytes: 100})
	if truncated.Matched >= full.Matched {
		t.Fatalf("truncated scan matched %d, want fewer than the unbounded scan's %d",
			truncated.Matched, full.Matched)
	}
}
